// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/vm_supervisor.hpp"

#include <poll.h>
#include <sys/wait.h>

#include <algorithm>
#include <array>
#include <csignal>
#include <string_view>

#include "proto/iscsi_boot.hpp"

namespace ak::hull {

namespace mb = helm::mailbox;

namespace {

// The fw_cfg file of a firmware payload's iSCSI boot settings, in each
// VM's run directory, and the storage target's IPv4 address
// (proto::storage_target_ipv4_text) it names.
constexpr std::string_view iscsi_boot_file_name = "iscsi-boot";
constexpr std::array<std::uint8_t, 4> storage_target_ipv4{169, 254, 169, 252};

}  // namespace

auto exit_report(int wait_status) noexcept -> std::pair<mb::ExitReason, std::uint32_t> {
    if (WIFEXITED(wait_status)) {
        const auto code = static_cast<std::uint32_t>(WEXITSTATUS(wait_status));
        return {code == 0 ? mb::ExitReason::guest_shutdown : mb::ExitReason::vmm_failure, code};
    }
    if (WIFSIGNALED(wait_status)) {
        return {mb::ExitReason::vmm_failure,
                128U + static_cast<std::uint32_t>(WTERMSIG(wait_status))};
    }
    return {mb::ExitReason::vmm_failure, 0xFFFF'FFFFU};
}

auto VmSupervisor::create(const mb::CreateVm& cmd) -> mb::Status {
    if (is_helm_guest_vm_id(cmd.vm_id) || (_start_gate && !_start_gate())) {
        return mb::Status::conflict;
    }
    if (_vms.contains(cmd.vm_id)) {
        return mb::Status::conflict;
    }
    // Direct drives (storage-vm-nvme Requirement 20.2): each a ready
    // nvme_drive of the inventory, held by no VM.
    std::vector<const InventoryEntry*> drives;
    if (!cmd.drives.empty() && _drives == nullptr) {
        return mb::Status::unsupported;
    }
    for (const auto& ref : cmd.drives) {
        const auto* entry = _inventory->find(ref);
        if (entry == nullptr || ref.type != mb::DeviceType::nvme_drive ||
            entry->kind != FunctionKind::pci) {
            return mb::Status::unknown_device;
        }
        if (holder_of(ref) != nullptr || !_drives->ready(*entry)) {
            return mb::Status::conflict;
        }
        drives.push_back(entry);
    }
    auto allocation = _allocator->allocate(cmd.vm_id, cmd.vcpus, cmd.memory_mib);
    if (!allocation) {
        return allocation.error() == AllocError::already_allocated
                   ? mb::Status::conflict
                   : (allocation.error() == AllocError::invalid_request
                          ? mb::Status::malformed
                          : mb::Status::insufficient_resources);
    }
    auto vmm = _launcher->launch(*allocation);
    if (!vmm) {
        ++_stats.launch_failures;
        (void)_allocator->release(cmd.vm_id);
        _failure = std::string{"create: launching the VMM failed: "} +
                   to_string(vmm.error().error) +
                   (vmm.error().detail.empty() ? "" : " " + vmm.error().detail);
        return mb::Status::internal_error;
    }
    std::vector<MemoryZone> zones;
    auto extras = _extras;
    if (_storage != nullptr) {
        zones = tenant_memory_plan(_mem_dir, cmd.vm_id, allocation->memory_bytes());
        if (!create_tenant_memory(zones, (*vmm)->uid(), (*vmm)->gid())) {
            vmm->reset();
            (void)_allocator->release(cmd.vm_id);
            return mb::Status::internal_error;
        }
        extras.memory_zones = zones;
    }
    // A firmware payload's fw_cfg file of iSCSI boot settings (storage-vm-
    // nvme task 17d): empty until iscsi_boot() fills it, because Cloud
    // Hypervisor takes the path at vm.create and reads the file at boot.
    std::optional<std::filesystem::path> iscsi_file;
    if (!_payload.firmware.empty()) {
        iscsi_file = (*vmm)->write_run_file(iscsi_boot_file_name, {});
        extras.iscsi_boot_file = iscsi_file;
    }
    if (auto r = (*vmm)->api().create(vm_config_json(*allocation, _payload, extras)); !r) {
        ++_stats.api_failures;
        vmm->reset();  // kills and reaps the VMM, frees its cgroup and UID
        remove_tenant_memory(zones);
        (void)_allocator->release(cmd.vm_id);
        _failure = "create: vm.create " + describe(r.error());
        return mb::Status::internal_error;
    }
    // Cold-plugged: the VM has not booted, so the VMM only records them.
    // A drive the VM never ran with needs no sanitize, so a failure here
    // leaves every drive ready.
    std::vector<mb::DeviceRef> plugged;
    for (const auto* entry : drives) {
        const auto id = device_id(entry->ref);
        const bool granted = (*vmm)->grant_group(entry->iommu_group);
        auto added = granted ? (*vmm)->api().add_device(id, pci_device_path("/sys", entry->bdf))
                             : std::expected<void, VmmApiFailure>{};
        if (!granted || !added) {
            if (granted) {
                ++_stats.api_failures;
            }
            for (const auto* e : drives) {
                (void)(*vmm)->revoke_group(e->iommu_group);
            }
            _failure = "create: drive " + id +
                       (granted ? ": add-device " + describe(added.error())
                                : std::string{": granting it to the VM's UID failed"});
            vmm->reset();
            remove_tenant_memory(zones);
            (void)_allocator->release(cmd.vm_id);
            return mb::Status::internal_error;
        }
        plugged.push_back(entry->ref);
    }
    for (const auto* entry : drives) {
        _drives->taken(*entry, cmd.vm_id);
    }
    _vms.emplace(cmd.vm_id, Vm{.vmm = std::move(*vmm),
                               .allocation = std::move(*allocation),
                               .state = mb::VmRunState::created,
                               .devices = std::move(plugged),
                               .pending = {},
                               .replugs = {},
                               .zones = std::move(zones),
                               .awaiting = {},
                               .boot_waiting = false,
                               .iscsi_boot_file = std::move(iscsi_file),
                               .iscsi_boot_volume = std::nullopt});
    ++_stats.created;
    return mb::Status::ok;
}

auto VmSupervisor::destroy(const mb::DestroyVm& cmd) -> mb::Status {
    const auto it = _vms.find(cmd.vm_id);
    if (it == _vms.end()) {
        return mb::Status::unknown_vm;
    }
    // persist_volumes is helm's business (whether it destroys the volume
    // keys); for hull every function is reset the same way.
    auto& vm = it->second;
    vm.vmm->kill();
    (void)vm.vmm->wait();
    release_vm(cmd.vm_id, vm);  // also ends any pending detach
    _vms.erase(it);
    ++_stats.destroyed;
    return mb::Status::ok;
}

auto VmSupervisor::stop_all() -> std::size_t {
    const auto n = _vms.size();
    for (auto& [id, vm] : _vms) {
        vm.vmm->kill();
        (void)vm.vmm->wait();
        release_vm(id, vm);
        ++_stats.destroyed;
    }
    _vms.clear();
    return n;
}

auto VmSupervisor::release_vm(std::uint64_t vm_id, Vm& vm) -> void {
    while (!vm.devices.empty()) {
        release_function(vm_id, vm, vm.devices.front());
    }
    vm.vmm.reset();  // cgroup, run directory, UID
    // Only now: no VMM maps the files any more, and every storage VM
    // window of the tenant's was closed with its functions.
    remove_tenant_memory(vm.zones);
    (void)_allocator->release(vm_id);
}

auto VmSupervisor::release_function(std::uint64_t vm_id, Vm& vm, const mb::DeviceRef& ref) -> void {
    const auto* entry = _inventory->find(ref);
    if (entry != nullptr && vm.vmm) {
        if (entry->kind == FunctionKind::pci) {
            (void)vm.vmm->revoke_group(entry->iommu_group);
        } else {
            (void)vm.vmm->revoke_socket(socket_of(*entry));
        }
    }
    if (entry != nullptr && ref.type == mb::DeviceType::nvme_drive && _drives != nullptr) {
        // A direct drive's DEVICE_RELEASED waits for its sanitize and
        // firmware check (storage-vm-nvme Requirement 20.3).
        const bool reset = _resetter->reset(*entry);
        if (!reset) {
            ++_stats.reset_failures;
        }
        _drives->released(*entry, vm_id, reset);
        std::erase(vm.devices, ref);
        return;
    }
    bool ok = false;
    if (entry != nullptr && entry->kind == FunctionKind::storage_vm) {
        // The relay's controller is the function: closing it ends the
        // tenant's session, and the storage VM's controller is reset by
        // helm before the next attach (prepare_function).
        if (_storage != nullptr) {
            _storage->close(*entry, vm_id);
            ok = true;
        }
    } else {
        ok = entry != nullptr && _resetter->reset(*entry);
    }
    if (!ok) {
        ++_stats.reset_failures;
    }
    queue_event(mb::DeviceReleased{.vm_id = vm_id,
                                   .device = ref,
                                   .reset = ok ? mb::ResetResult::ok : mb::ResetResult::failed});
    std::erase(vm.devices, ref);
    std::erase(vm.replugs, ref);
    std::erase(vm.awaiting, ref);
    std::erase_if(vm.pending, [&](const PendingDetach& p) { return p.ref == ref; });
}

auto VmSupervisor::kill_vm(std::map<std::uint64_t, Vm>::iterator it) -> void {
    auto& vm = it->second;
    vm.vmm->kill();
    (void)vm.vmm->wait();
    // The agent ended the VM, but helm learns of it the way it learns of
    // any VM that died: there is no other event for it.
    const auto [reason, code] = exit_report(SIGKILL);
    queue_event(mb::VmExited{.vm_id = it->first, .exit_status = code, .reason = reason});
    release_vm(it->first, vm);
    _vms.erase(it);
}

auto VmSupervisor::poll_drives() -> bool {
    if (_drives == nullptr) {
        return false;
    }
    const bool any = _drives->poll();
    for (auto& e : _drives->take_events()) {
        queue_event(std::move(e));
    }
    return any;
}

auto VmSupervisor::resend_drive_states() -> void {
    if (_drives == nullptr) {
        return;
    }
    _drives->resend_states();
    for (auto& e : _drives->take_events()) {
        queue_event(std::move(e));
    }
}

auto VmSupervisor::storage_serving(const Vm& vm) const -> bool {
    return std::ranges::all_of(vm.devices, [&](const mb::DeviceRef& ref) {
        const auto* entry = _inventory->find(ref);
        return entry == nullptr || entry->kind != FunctionKind::storage_vm ||
               (_storage != nullptr && _storage->serving(*entry));
    });
}

auto VmSupervisor::holder_of(const mb::DeviceRef& ref) const -> const Vm* {
    for (const auto& [id, vm] : _vms) {
        if (std::ranges::find(vm.devices, ref) != vm.devices.end()) {
            return &vm;
        }
    }
    return nullptr;
}

namespace {

// After a call that failed in a way that leaves the outcome unknown (a
// timeout, a dropped connection), whether the VMM lists `id`.
auto lists_device(VmmApi& api, const std::string& id) -> std::optional<bool> {
    const auto info = api.info();
    if (!info) {
        return std::nullopt;
    }
    return std::ranges::find(info->device_ids, id) != info->device_ids.end();
}

}  // namespace

auto VmSupervisor::attach(std::uint64_t vm_id, const mb::DeviceRef& ref) -> mb::Status {
    const auto it = _vms.find(vm_id);
    if (it == _vms.end()) {
        return mb::Status::unknown_vm;
    }
    const auto* entry = _inventory->find(ref);
    if (entry == nullptr) {
        return mb::Status::unknown_device;
    }
    // A direct drive comes only with CREATE_VM (storage-vm-nvme
    // Requirement 20.2); the mailbox refuses the type, and so does this.
    if (ref.type == mb::DeviceType::nvme_drive) {
        return mb::Status::unsupported;
    }
    if (entry->kind == FunctionKind::storage_vm && _storage == nullptr) {
        return mb::Status::unsupported;
    }
    if (holder_of(ref) != nullptr) {
        return mb::Status::conflict;
    }
    auto& vm = it->second;
    const bool storage = entry->kind == FunctionKind::storage_vm;
    if (storage) {
        if (vm.zones.empty()) {
            return mb::Status::unsupported;  // created before storage VMs were set
        }
        if (auto opened = _storage->open(*entry, vm_id, vm.zones); !opened) {
            return opened.error();
        }
    }
    auto& api = vm.vmm->api();
    const auto id = device_id(ref);
    const bool pci = entry->kind == FunctionKind::pci;
    const auto revoke = [&] {
        if (pci) {
            (void)vm.vmm->revoke_group(entry->iommu_group);
        } else {
            (void)vm.vmm->revoke_socket(socket_of(*entry));
        }
        if (storage) {
            _storage->close(*entry, vm_id);
        }
    };
    if (pci ? !vm.vmm->grant_group(entry->iommu_group) : !vm.vmm->grant_socket(socket_of(*entry))) {
        revoke();
        _failure = "attach " + id + ": granting it to the VM's UID failed";
        return mb::Status::internal_error;
    }
    // A storage function whose controller is not serving yet: a running
    // VM's VMM would wait on the relay for it, so it is hot-added later
    // (poll_storage).
    const bool unserved = storage && !_storage->serving(*entry);
    if (unserved && vm.state != mb::VmRunState::created) {
        vm.devices.push_back(ref);
        vm.awaiting.push_back(ref);
        ++_stats.attached;
        return mb::Status::ok;
    }
    auto added = pci ? api.add_device(id, pci_device_path("/sys", entry->bdf))
                     : api.add_user_device(id, socket_of(*entry));
    if (!added) {
        ++_stats.api_failures;
        // A refusal is a refusal; after a timeout the VMM may have added
        // it anyway, and a function the VMM holds must stay booked to it.
        const bool ambiguous = added.error().error != VmmApiError::refused;
        if (!ambiguous || lists_device(api, id) != std::optional<bool>{true}) {
            revoke();
            _failure = "attach " + id + ": add-device " + describe(added.error());
            return mb::Status::internal_error;
        }
    }
    vm.devices.push_back(ref);
    // A kernel payload (harbor) has no boot volume: its first function
    // boots it. A VM waiting for its iSCSI boot volume's logins boots at
    // iscsi_boot() instead.
    if (vm.state == mb::VmRunState::created && !vm.iscsi_boot_volume &&
        (ref.type == mb::DeviceType::blk_fn || !_payload.kernel.empty())) {
        // A created VM's VMM only records the function, but its boot
        // opens every one: that waits for their controllers.
        if (!storage_serving(vm)) {
            vm.boot_waiting = true;
            ++_stats.attached;
            return mb::Status::ok;
        }
        if (auto booted = api.boot(); !booted) {
            ++_stats.api_failures;
            // Not booted, so the VMM only drops it from the configuration.
            if (api.remove_device(id) || lists_device(api, id) == std::optional<bool>{false}) {
                std::erase(vm.devices, ref);
                revoke();
            }
            _failure = "attach " + id + ": boot " + describe(booted.error());
            return mb::Status::internal_error;
        }
        vm.state = mb::VmRunState::running;
    }
    ++_stats.attached;
    return mb::Status::ok;
}

auto VmSupervisor::attach_target(const mb::AttachVolume& cmd) -> mb::Status {
    const auto it = _vms.find(cmd.vm_id);
    if (it == _vms.end()) {
        return mb::Status::unknown_vm;
    }
    auto& vm = it->second;
    const bool first_storage = std::ranges::none_of(
        vm.devices, [](const auto& d) { return d.type == mb::DeviceType::blk_fn; });
    if (cmd.interface == mb::volume_interface_iscsi && vm.state == mb::VmRunState::created &&
        vm.iscsi_boot_file && !vm.iscsi_boot_volume && first_storage) {
        vm.iscsi_boot_volume = cmd.volume_id;
    }
    ++_stats.attached;
    return mb::Status::ok;
}

auto VmSupervisor::detach_target(const mb::DetachVolume& cmd) -> mb::Status {
    const auto it = _vms.find(cmd.vm_id);
    if (it == _vms.end()) {
        return mb::Status::unknown_vm;
    }
    auto& vm = it->second;
    if (vm.iscsi_boot_volume == cmd.volume_id) {
        vm.iscsi_boot_volume.reset();
    }
    return mb::Status::ok;
}

auto VmSupervisor::iscsi_boot(const mb::IScsiBoot& cmd) -> mb::Status {
    const auto it = _vms.find(cmd.vm_id);
    if (it == _vms.end()) {
        return mb::Status::unknown_vm;
    }
    auto& vm = it->second;
    if (vm.state != mb::VmRunState::created || vm.boot_waiting ||
        vm.iscsi_boot_volume != cmd.volume_id || !vm.iscsi_boot_file) {
        return mb::Status::conflict;
    }
    const std::string_view secret{cmd.secret.data(), cmd.secret.size()};
    const std::string_view peer_secret{cmd.peer_secret.data(), cmd.peer_secret.size()};
    auto settings = proto::encode_guest_iscsi_boot(cmd.vm_id, cmd.volume_id, secret, peer_secret,
                                                   storage_target_ipv4);
    if (!settings) {
        return mb::Status::malformed;
    }
    const auto written = vm.vmm->write_run_file(iscsi_boot_file_name, *settings);
    std::ranges::fill(*settings, std::byte{0});
    if (!written || *written != *vm.iscsi_boot_file) {
        _failure =
            "iSCSI boot of VM " + std::to_string(cmd.vm_id) + ": writing its settings failed";
        return mb::Status::internal_error;
    }
    vm.iscsi_boot_volume.reset();
    if (auto booted = boot_or_wait(vm); !booted) {
        ++_stats.api_failures;
        // Empty again: nothing of the logins stays behind for a retry.
        (void)vm.vmm->write_run_file(iscsi_boot_file_name, {});
        vm.iscsi_boot_volume = cmd.volume_id;
        _failure =
            "iSCSI boot of VM " + std::to_string(cmd.vm_id) + ": boot " + describe(booted.error());
        return mb::Status::internal_error;
    }
    return mb::Status::ok;
}

auto VmSupervisor::boot_or_wait(Vm& vm) -> std::expected<void, VmmApiFailure> {
    if (!storage_serving(vm)) {
        vm.boot_waiting = true;
        return {};
    }
    if (auto booted = vm.vmm->api().boot(); !booted) {
        return std::unexpected(booted.error());
    }
    vm.state = mb::VmRunState::running;
    return {};
}

auto VmSupervisor::detach(std::uint64_t vm_id, const mb::DeviceRef& ref, std::uint16_t timeout_s,
                          mb::DetachPolicy policy) -> mb::Status {
    const auto it = _vms.find(vm_id);
    if (it == _vms.end()) {
        return mb::Status::unknown_vm;
    }
    // A direct drive leaves only with its VM (storage-vm-nvme Requirement
    // 20.2).
    if (ref.type == mb::DeviceType::nvme_drive) {
        return mb::Status::unsupported;
    }
    auto& vm = it->second;
    if (std::ranges::find(vm.devices, ref) == vm.devices.end()) {
        return mb::Status::unknown_device;
    }
    if (std::ranges::any_of(vm.pending, [&](const PendingDetach& p) { return p.ref == ref; })) {
        return mb::Status::conflict;  // already being detached
    }
    if (std::ranges::find(vm.awaiting, ref) != vm.awaiting.end()) {
        // Never hot-added: the VMM does not have it.
        release_function(vm_id, vm, ref);
        ++_stats.detached;
        return mb::Status::ok;
    }
    auto& api = vm.vmm->api();
    const auto id = device_id(ref);
    if (auto removed = api.remove_device(id); !removed) {
        ++_stats.api_failures;
        const auto listed = lists_device(api, id);
        if (listed != std::optional<bool>{false}) {
            return mb::Status::internal_error;
        }
        // Not listed: it is already gone (a guest-initiated eject raced
        // the command); fall through and release it.
    }
    if (vm.state == mb::VmRunState::created) {
        // Never booted: vm.remove-device dropped it from the configuration
        // and the VMM never opened it.
        release_function(vm_id, vm, ref);
        ++_stats.detached;
        return mb::Status::ok;
    }
    PendingDetach pending{.ref = ref, .deadline = std::nullopt, .policy = policy, .forced = false};
    if (policy == mb::DetachPolicy::force || policy == mb::DetachPolicy::destroy_vm) {
        pending.deadline = _now() + std::chrono::seconds{timeout_s};
    }
    vm.pending.push_back(pending);
    return mb::Status::accepted;
}

auto VmSupervisor::has_pending_detaches() const noexcept -> bool {
    return std::ranges::any_of(_vms, [](const auto& e) { return !e.second.pending.empty(); });
}

auto VmSupervisor::poll_detaches() -> std::size_t {
    std::size_t released = 0;
    const auto now = _now();
    for (auto it = _vms.begin(); it != _vms.end();) {
        auto& vm = it->second;
        if (vm.pending.empty()) {
            ++it;
            continue;
        }
        const auto info = vm.vmm->api().info();
        if (!info) {
            // A VMM that stopped answering is either exiting (poll_exits
            // handles it) or wedged; the deadlines below still apply.
            ++_stats.api_failures;
        }
        bool killed = false;
        for (const auto& p : std::vector<PendingDetach>{vm.pending}) {
            const bool gone = info && std::ranges::find(info->device_ids, device_id(p.ref)) ==
                                          info->device_ids.end();
            if (gone) {
                release_function(it->first, vm, p.ref);
                ++_stats.detached;
                ++released;
                continue;
            }
            if (!p.deadline || now < *p.deadline) {
                continue;
            }
            ++_stats.detach_timeouts;
            if (p.policy == mb::DetachPolicy::destroy_vm) {
                released += vm.devices.size();
                kill_vm(it++);
                killed = true;
                break;
            }
            // force: take the device's state away from the guest now; the
            // function itself is released when the VMM lets go of it.
            const auto* entry = _inventory->find(p.ref);
            if (entry == nullptr || !_resetter->reset(*entry)) {
                ++_stats.reset_failures;
            }
            ++_stats.forced_in_place;
            for (auto& q : vm.pending) {
                if (q.ref == p.ref) {
                    q.deadline.reset();
                    q.forced = true;
                }
            }
        }
        if (!killed) {
            ++it;
        }
    }
    return released;
}

auto VmSupervisor::list() const -> CommandOutcome {
    std::vector<std::uint64_t> ids;
    ids.reserve(_vms.size());
    for (const auto& [id, vm] : _vms) {
        ids.push_back(id);  // std::map: ascending
    }
    return {.status = mb::Status::ok, .payload = mb::encode_vm_list_payload(ids)};
}

auto VmSupervisor::status(const mb::VmStatus& cmd) const -> CommandOutcome {
    const auto it = _vms.find(cmd.vm_id);
    if (it == _vms.end()) {
        return {.status = mb::Status::unknown_vm, .payload = {}};
    }
    const auto& vm = it->second;
    return {
        .status = mb::Status::ok,
        .payload = mb::encode_vm_status_payload({
            .vm_id = cmd.vm_id,
            .state = vm.state,
            .devices = static_cast<std::uint8_t>(std::min<std::size_t>(vm.devices.size(), 0xFF)),
            .vcpus = vm.allocation.vcpus,
            .hugepages = vm.allocation.hugepages,
        })};
}

auto VmSupervisor::census(const mb::VmCensus& cmd) const -> CommandOutcome {
    std::vector<mb::CensusVm> vms;
    for (auto it = _vms.lower_bound(cmd.from_vm); it != _vms.end(); ++it) {
        vms.push_back({.vm_id = it->first,
                       .vcpus = it->second.allocation.vcpus,
                       .hugepages = it->second.allocation.hugepages});
        if (vms.size() > mb::max_census_vms) {
            break;  // one more than a page says there is more
        }
    }
    return {.status = mb::Status::ok,
            .payload = mb::encode_vm_census_page(mb::census_page(vms, cmd.from_vm))};
}

auto VmSupervisor::poll_exits() -> std::size_t {
    std::size_t found = 0;
    for (auto it = _vms.begin(); it != _vms.end();) {
        auto& vm = it->second;
        const int fd = vm.vmm->pidfd();
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        if (fd < 0 || ::poll(&p, 1, 0) <= 0) {
            ++it;
            continue;
        }
        const auto status = vm.vmm->wait();
        const auto [reason, code] = exit_report(status.value_or(SIGKILL));
        queue_event(mb::VmExited{.vm_id = it->first, .exit_status = code, .reason = reason});
        release_vm(it->first, vm);
        it = _vms.erase(it);
        ++_stats.exited;
        ++found;
    }
    return found;
}

auto VmSupervisor::exit_fds() const -> std::vector<int> {
    std::vector<int> fds;
    for (const auto& [id, vm] : _vms) {
        if (vm.vmm->pidfd() >= 0) {
            fds.push_back(vm.vmm->pidfd());
        }
    }
    return fds;
}

auto VmSupervisor::take_events() -> std::vector<mb::Body> {
    std::vector<mb::Body> out{std::make_move_iterator(_events.begin()),
                              std::make_move_iterator(_events.end())};
    _events.clear();
    return out;
}

auto VmSupervisor::socket_of(const InventoryEntry& e) const -> std::filesystem::path {
    if (e.kind == FunctionKind::storage_vm && _storage != nullptr) {
        return _storage->socket(e);
    }
    return vfio_user_socket(_user_dir, e.board, e.board_function);
}

auto VmSupervisor::replug_board(proto::SoftwareBoard board) -> std::size_t {
    std::size_t asked = 0;
    for (auto& [vm_id, vm] : _vms) {
        for (const auto& ref : vm.devices) {
            const auto* entry = _inventory->find(ref);
            if (entry == nullptr || entry->kind != FunctionKind::vfio_user ||
                entry->board != board || std::ranges::find(vm.replugs, ref) != vm.replugs.end()) {
                continue;
            }
            // A running guest is asked to eject it; a created VM drops it
            // at once. Either way poll_replugs() waits for the VMM to stop
            // listing it.
            (void)vm.vmm->api().remove_device(device_id(ref));
            vm.replugs.push_back(ref);
            ++asked;
        }
    }
    return asked;
}

auto VmSupervisor::has_pending_replugs() const noexcept -> bool {
    return std::ranges::any_of(_vms, [](const auto& kv) { return !kv.second.replugs.empty(); });
}

auto VmSupervisor::poll_replugs() -> std::size_t {
    std::size_t added = 0;
    for (auto& [vm_id, vm] : _vms) {
        if (vm.replugs.empty()) {
            continue;
        }
        auto& api = vm.vmm->api();
        const auto info = api.info();
        if (!info) {
            ++_stats.api_failures;
            continue;
        }
        const auto waiting = vm.replugs;
        for (const auto& ref : waiting) {
            const auto id = device_id(ref);
            if (std::ranges::find(info->device_ids, id) != info->device_ids.end()) {
                continue;  // the guest has not ejected it yet
            }
            std::erase(vm.replugs, ref);
            // The restarted board made its sockets afresh, owned by itself:
            // the VM gets this one again before the VMM reconnects.
            const auto* entry = _inventory->find(ref);
            if (entry != nullptr && vm.vmm->grant_socket(socket_of(*entry)) &&
                api.add_user_device(id, socket_of(*entry))) {
                ++added;
                continue;
            }
            ++_stats.api_failures;
            release_function(vm_id, vm, ref);
        }
    }
    return added;
}

auto VmSupervisor::has_pending_storage() const noexcept -> bool {
    return std::ranges::any_of(
        _vms, [](const auto& kv) { return kv.second.boot_waiting || !kv.second.awaiting.empty(); });
}

auto VmSupervisor::poll_storage() -> std::size_t {
    if (_storage == nullptr) {
        return 0;
    }
    std::size_t finished = 0;
    for (auto it = _vms.begin(); it != _vms.end();) {
        auto& [vm_id, vm] = *it;
        auto& api = vm.vmm->api();
        const auto waiting = vm.awaiting;
        for (const auto& ref : waiting) {
            const auto* entry = _inventory->find(ref);
            if (entry != nullptr && !_storage->serving(*entry)) {
                continue;
            }
            std::erase(vm.awaiting, ref);
            const auto id = device_id(ref);
            if (entry != nullptr) {
                auto added = api.add_user_device(id, socket_of(*entry));
                if (added) {
                    ++finished;
                    continue;
                }
                _failure = "attach " + id + ": add-device " + describe(added.error());
            }
            ++_stats.api_failures;
            release_function(vm_id, vm, ref);
        }
        if (vm.boot_waiting && storage_serving(vm)) {
            vm.boot_waiting = false;
            if (auto booted = api.boot(); !booted) {
                ++_stats.api_failures;
                _failure = "boot of VM " + std::to_string(vm_id) + ": " + describe(booted.error());
                const auto next = std::next(it);
                kill_vm(it);
                it = next;
                continue;
            }
            vm.state = mb::VmRunState::running;
            ++finished;
        }
        ++it;
    }
    return finished;
}

}  // namespace ak::hull
