// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_vm_supervisor.hpp"

#include <poll.h>

#include <array>
#include <bit>
#include <cstdio>
#include <iterator>
#include <utility>

#include "hull/device_inventory.hpp"

namespace ak::hull {

namespace {

namespace fs = std::filesystem;

class JailedStorageVm final : public StorageVm {
public:
    JailedStorageVm(std::unique_ptr<VmmHandle> vmm, fs::path socket,
                    std::vector<HelmFunction> functions)
        : _vmm{std::move(vmm)}, _socket{std::move(socket)}, _functions{std::move(functions)} {}

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _vmm->pidfd(); }

    [[nodiscard]] auto booted() -> bool override {
        const auto info = _vmm->api().info();
        return info && info->state == VmmState::running;
    }

    [[nodiscard]] auto add_window(const std::string& id, const fs::path& file, std::uint64_t size)
        -> bool override {
        return _vmm->api().add_ivshmem(id, file, size).has_value();
    }

    [[nodiscard]] auto remove_window(const std::string& id) -> bool override {
        return _vmm->api().remove_device(id).has_value();
    }

    [[nodiscard]] auto vsock_socket() const -> fs::path override { return _socket; }

    auto revoke_all() -> void override {
        for (const auto& f : _functions) {
            (void)_vmm->revoke_group(f.iommu_group);
        }
    }

    auto kill() -> void override { _vmm->kill(); }
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return _vmm->wait(); }

private:
    std::unique_ptr<VmmHandle> _vmm;
    fs::path _socket;
    std::vector<HelmFunction> _functions;
};

auto exited(std::string detail) -> std::unexpected<LaunchFailure> {
    return std::unexpected(
        LaunchFailure{.error = LaunchError::exited, .detail = std::move(detail), .sys_errno = 0});
}

}  // namespace

auto verify_storage_vm_image(std::span<const std::byte> descriptor,
                             std::span<const std::byte> image, const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError> {
    return verify_host_image(proto::HostImageKind::storage_vm, descriptor, image, image_keys);
}

auto load_storage_vm_image(const fs::path& image, const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError> {
    return load_host_image(proto::HostImageKind::storage_vm, image, image_keys);
}

auto window_device_id(VmId tenant) -> std::string {
    std::array<char, 24> buf{};
    std::snprintf(buf.data(), buf.size(), "ak-win-%016llx",
                  static_cast<unsigned long long>(tenant));
    return buf.data();
}

auto storage_vm_allocation(const StorageVmRule& rule) -> Allocation {
    return Allocation{.vm_id = storage_vm_vm_id(rule.number),
                      .vcpus = static_cast<std::uint16_t>(rule.cpus.size()),
                      .cpus = rule.cpus,
                      .hugepages = (rule.memory_mib + mib_per_hugepage - 1) / mib_per_hugepage};
}

auto JailedStorageVmLauncher::launch(const StorageVmRule& rule,
                                     std::span<const HelmFunction> functions)
    -> std::expected<std::unique_ptr<StorageVm>, LaunchFailure> {
    const auto payload = _payloads.find(rule.number);
    if (payload == _payloads.end()) {
        return exited("no verified image");
    }
    const auto allocation = storage_vm_allocation(rule);
    auto vmm = _vmm->launch(allocation);
    if (!vmm) {
        return std::unexpected(vmm.error());
    }
    const auto dir = _run_dir / ("vm-" + std::to_string(allocation.vm_id));
    auto socket = dir / "vsock";
    const VmExtras extras{.vsock = VsockDevice{.cid = storage_vm_cid, .socket = socket},
                          .prefault = true};
    auto& api = (*vmm)->api();
    if (!api.create(vm_config_json(allocation, payload->second, extras))) {
        return exited("vm.create");
    }
    // Drives and the network function before boot, so the guest finds
    // them at enumeration and their BARs are placed before any window.
    std::vector<HelmFunction> granted;
    for (const auto& f : functions) {
        if (!(*vmm)->grant_group(f.iommu_group)) {
            for (const auto& g : granted) {
                (void)(*vmm)->revoke_group(g.iommu_group);
            }
            return exited("grant " + f.bdf);
        }
        granted.push_back(f);
        if (!api.add_device(f.device_id, pci_device_path("/sys", f.bdf))) {
            // The VMM is killed when `vmm` goes; the groups come back after.
            (*vmm)->kill();
            (void)(*vmm)->wait();
            for (const auto& g : granted) {
                (void)(*vmm)->revoke_group(g.iommu_group);
            }
            return exited("add " + f.bdf);
        }
    }
    if (!api.boot()) {
        (*vmm)->kill();
        (void)(*vmm)->wait();
        for (const auto& g : granted) {
            (void)(*vmm)->revoke_group(g.iommu_group);
        }
        return exited("vm.boot");
    }
    return std::make_unique<JailedStorageVm>(std::move(*vmm), std::move(socket),
                                             std::move(granted));
}

StorageVmSupervisor::StorageVmSupervisor(StorageVmSupervisorConfig config,
                                         StorageVmLauncher& launcher)
    : _launcher{&launcher}, _retry{config.retry} {
    for (auto& p : config.vms) {
        Vm v;
        v.plan = std::move(p);
        _vms.push_back(std::move(v));
    }
}

auto StorageVmSupervisor::find(std::uint8_t number) -> Vm* {
    for (auto& v : _vms) {
        if (v.plan.rule.number == number) {
            return &v;
        }
    }
    return nullptr;
}

auto StorageVmSupervisor::find(std::uint8_t number) const -> const Vm* {
    for (const auto& v : _vms) {
        if (v.plan.rule.number == number) {
            return &v;
        }
    }
    return nullptr;
}

auto StorageVmSupervisor::reap(Vm& v) -> void {
    v.vm->kill();
    (void)v.vm->wait();
    // Only now, with the VMM gone, may the drives' groups go back.
    v.vm->revoke_all();
    v.vm.reset();
    v.booted = false;
    std::erase_if(v.windows, [](const auto& kv) { return kv.second.holders == 0; });
    for (auto& [_, w] : v.windows) {
        w.added = false;
    }
    v.retry_at = _now() + _retry;
    ++_stats.exits;
    _events.emplace_back(StorageVmLost{.number = v.plan.rule.number});
}

auto StorageVmSupervisor::add_windows(Vm& v) -> void {
    for (auto& [tenant, w] : v.windows) {
        if (!w.added) {
            w.added = v.vm->add_window(window_device_id(tenant), w.file, w.size);
            if (!w.added) {
                ++_stats.window_failures;
            }
        }
    }
}

auto StorageVmSupervisor::poll() -> bool {
    bool changed = false;
    const auto now = _now();
    for (auto& v : _vms) {
        if (v.vm) {
            if (!v.booted) {
                // An exit is seen by pidfd; a VM that is up answers info.
                if (v.vm->booted()) {
                    v.booted = true;
                    v.recovering = v.ever_up;
                    _events.emplace_back(StorageVmUp{.number = v.plan.rule.number,
                                                     .restarted = v.ever_up,
                                                     .vsock_socket = v.vm->vsock_socket()});
                    v.ever_up = true;
                    add_windows(v);
                    changed = true;
                }
            }
            pollfd p{.fd = v.vm->pidfd(), .events = POLLIN, .revents = 0};
            if (::poll(&p, 1, 0) == 1 && (p.revents & POLLIN) != 0) {
                reap(v);
                changed = true;
            }
            continue;
        }
        if (v.retry_at && now < *v.retry_at) {
            continue;
        }
        auto vm = _launcher->launch(v.plan.rule, v.plan.functions);
        ++_stats.launched;
        if (!vm) {
            ++_stats.launch_failures;
            v.retry_at = now + _retry;
            continue;
        }
        v.vm = std::move(*vm);
        v.retry_at.reset();
        changed = true;
    }
    return changed;
}

auto StorageVmSupervisor::open_window(std::uint8_t number, VmId tenant, const fs::path& file,
                                      std::uint64_t size) -> std::expected<void, WindowError> {
    Vm* v = find(number);
    if (v == nullptr) {
        return std::unexpected(WindowError::unknown_storage_vm);
    }
    if (size == 0 || !std::has_single_bit(size)) {
        return std::unexpected(WindowError::bad_size);
    }
    const auto it = v->windows.find(tenant);
    if (it != v->windows.end()) {
        if (it->second.file != file || it->second.size != size) {
            return std::unexpected(WindowError::mismatch);
        }
        ++it->second.holders;
        return {};
    }
    Window w{.file = file, .size = size, .holders = 1, .added = false};
    if (v->vm && v->booted) {
        if (!v->vm->add_window(window_device_id(tenant), file, size)) {
            ++_stats.window_failures;
            return std::unexpected(WindowError::vmm);
        }
        w.added = true;
    }
    v->windows.emplace(tenant, std::move(w));
    return {};
}

auto StorageVmSupervisor::close_window(std::uint8_t number, VmId tenant)
    -> std::expected<void, WindowError> {
    Vm* v = find(number);
    if (v == nullptr) {
        return std::unexpected(WindowError::unknown_storage_vm);
    }
    const auto it = v->windows.find(tenant);
    if (it == v->windows.end()) {
        return std::unexpected(WindowError::not_open);
    }
    if (it->second.holders == 0) {
        return std::unexpected(WindowError::not_open);
    }
    if (--it->second.holders > 0) {
        return {};
    }
    if (!it->second.added || !v->vm) {
        v->windows.erase(it);
        return {};
    }
    if (!v->vm->remove_window(window_device_id(tenant))) {
        // The VMM still has it (the guest has not let go). It stays, with
        // no holder: a later open for the same file reuses it, and a
        // restart drops it.
        ++_stats.window_failures;
        return std::unexpected(WindowError::vmm);
    }
    v->windows.erase(it);
    return {};
}

auto StorageVmSupervisor::window_holders(std::uint8_t number, VmId tenant) const -> std::uint32_t {
    const Vm* v = find(number);
    if (v == nullptr) {
        return 0;
    }
    const auto it = v->windows.find(tenant);
    return it == v->windows.end() ? 0 : it->second.holders;
}

auto StorageVmSupervisor::state(std::uint8_t number) const -> std::optional<proto::StorageVmState> {
    const Vm* v = find(number);
    if (v == nullptr || !v->vm || !v->booted) {
        return std::nullopt;
    }
    return v->recovering ? proto::StorageVmState::recovering : proto::StorageVmState::running;
}

auto StorageVmSupervisor::note_recovered(std::uint8_t number) -> void {
    if (Vm* v = find(number); v != nullptr) {
        v->recovering = false;
    }
}

auto StorageVmSupervisor::exit_fds() const -> std::vector<int> {
    std::vector<int> out;
    for (const auto& v : _vms) {
        if (v.vm) {
            out.push_back(v.vm->pidfd());
        }
    }
    return out;
}

auto StorageVmSupervisor::retry_deadline() const -> std::optional<Clock::time_point> {
    std::optional<Clock::time_point> soonest;
    for (const auto& v : _vms) {
        if (!v.vm && v.retry_at && (!soonest || *v.retry_at < *soonest)) {
            soonest = v.retry_at;
        }
    }
    return soonest;
}

auto StorageVmSupervisor::take_events() -> std::vector<StorageVmEvent> {
    std::vector<StorageVmEvent> out{std::make_move_iterator(_events.begin()),
                                    std::make_move_iterator(_events.end())};
    _events.clear();
    return out;
}

}  // namespace ak::hull
