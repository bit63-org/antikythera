// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_vm_supervisor.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <iterator>
#include <string>
#include <utility>

#include "common/build_options.hpp"
#include "hull/device_inventory.hpp"
#include "hull/host_setup.hpp"
#if AK_CARDLESS_HOSTS
#include "hull/software_board.hpp"
#endif
#include "hull/storage_relay/window_table.hpp"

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

    [[nodiscard]] auto add_window(std::uint32_t window, const fs::path& file, std::uint64_t size)
        -> bool override {
        const auto at = window_address(window);
        const auto r =
            _vmm->api().add_ivshmem(window_device_id(window), file, size, at.segment, at.device);
        if (!r) {
            _failure = "add-ivshmem " + file.string() + " (" + std::to_string(size) +
                       " bytes) at " + std::to_string(at.segment) + ":" +
                       std::to_string(at.device) + ": " + describe(r.error());
            return false;
        }
        return true;
    }

    [[nodiscard]] auto remove_window(std::uint32_t window) -> bool override {
        return _vmm->api().remove_device(window_device_id(window)).has_value();
    }

    [[nodiscard]] auto set_memlock(std::uint64_t bytes) -> bool override {
        if (!_vmm->set_memlock(bytes)) {
            _failure = "memlock " + std::to_string(bytes) + " bytes: " + std::strerror(errno);
            return false;
        }
        return true;
    }

    [[nodiscard]] auto last_failure() const -> std::string override { return _failure; }

    [[nodiscard]] auto notify_set(std::uint32_t slot, int fd) -> bool override {
        return _vmm->api().notify_set(proto::storage_vm_notify_id, slot, fd).has_value();
    }

    [[nodiscard]] auto gid() const noexcept -> gid_t override { return _vmm->gid(); }

    [[nodiscard]] auto vsock_socket() const -> fs::path override { return _socket; }

    auto revoke_all() -> void override {
        for (const auto& f : _functions) {
            if (f.socket.empty()) {
                (void)_vmm->revoke_group(f.iommu_group);
            } else {
                (void)_vmm->revoke_socket(f.socket);
            }
        }
    }

    auto kill() -> void override { _vmm->kill(); }
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return _vmm->wait(); }

private:
    std::string _failure;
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

auto to_string(StorageVmLostReason r) noexcept -> const char* {
    switch (r) {
        case StorageVmLostReason::exited:
            return "exited";
        case StorageVmLostReason::fenced:
            return "fenced";
        case StorageVmLostReason::planned:
            return "planned restart";
    }
    return "unknown";
}

auto storage_vm_payload(const StorageVmRule& rule, std::optional<std::uint64_t> server_id)
    -> BootPayload {
    return BootPayload{
        .firmware = {},
        .kernel = rule.image,
        .cmdline = proto::format_storage_vm_cmdline({.number = rule.number,
                                                     .slot = rule.slot,
                                                     .functions = rule.functions,
                                                     .queues = std::nullopt,
                                                     .server_id = server_id,
                                                     .ips = rule.net.ips,
                                                     .format_blank = rule.format_blank_drives,
                                                     .target = rule.target,
                                                     .ether_sideband = rule.ether_sideband},
                                                    rule.memory_mib),
        .initramfs = {}};
}

auto window_device_id(std::uint32_t window) -> std::string {
    return "ak-win-" + std::to_string(window);
}

auto window_address(std::uint32_t window) -> WindowAddress {
    const auto slot = proto::storage_vm_window_slot(window);
    return WindowAddress{.segment = slot.segment, .device = slot.device};
}

auto doorbell_device_id(std::uint16_t function) -> std::string {
    return "ak-db-" + std::to_string(function);
}

auto doorbell_address(std::uint16_t function) -> WindowAddress {
    const auto slot = proto::storage_vm_doorbell_slot(function);
    return WindowAddress{.segment = slot.segment, .device = slot.device};
}

auto doorbell_file(const fs::path& dir, std::uint8_t number, std::uint16_t function) -> fs::path {
    return dir / ("sv-" + std::to_string(number)) / ("fn-" + std::to_string(function));
}

auto record_file(const fs::path& dir, std::uint8_t number) -> fs::path {
    return dir / ("sv-" + std::to_string(number)) / "records";
}

namespace {

// Opens `file` (creating it 0600 if missing), sizes it to `size` if it is
// not (an existing one keeps its contents), and gives it group `gid`, 0660.
auto prepare_shared_file(const fs::path& file, std::uint64_t size, gid_t gid) -> int {
    const int fd = ::open(file.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return errno;
    }
    struct stat st{};
    int err = ::fstat(fd, &st) != 0 ? errno : 0;
    if (err == 0 && !S_ISREG(st.st_mode)) {
        err = EINVAL;
    }
    // ftruncate only a new or wrong-sized file: an existing doorbell file
    // holds a tenant's live doorbells, an existing record table the
    // records of controllers that outlive a storage VM restart.
    if (err == 0 && ((static_cast<std::uint64_t>(st.st_size) != size &&
                      ::ftruncate(fd, static_cast<off_t>(size)) != 0) ||
                     ::fchown(fd, static_cast<uid_t>(-1), gid) != 0 || ::fchmod(fd, 0660) != 0)) {
        err = errno;
    }
    ::close(fd);
    return err;
}

}  // namespace

auto prepare_doorbells(const fs::path& dir, const StorageVmRule& rule, gid_t gid)
    -> std::expected<std::vector<IvshmemDevice>, int> {
    const auto vm_dir = dir / ("sv-" + std::to_string(rule.number));
    if (::mkdir(vm_dir.c_str(), 0711) != 0 && errno != EEXIST) {
        return std::unexpected(errno);
    }
    if (::chmod(vm_dir.c_str(), 0711) != 0) {
        return std::unexpected(errno);
    }
    std::vector<IvshmemDevice> out;
    for (std::uint16_t f = 0; f < rule.functions; ++f) {
        auto file = doorbell_file(dir, rule.number, f);
        if (const int err = prepare_shared_file(file, storage_vm_doorbell_size, gid); err != 0) {
            return std::unexpected(err);
        }
        const auto at = doorbell_address(f);
        out.push_back(IvshmemDevice{.id = doorbell_device_id(f),
                                    .file = std::move(file),
                                    .size = storage_vm_doorbell_size,
                                    .segment = at.segment,
                                    .device = at.device});
    }
    auto records = record_file(dir, rule.number);
    if (const int err = prepare_shared_file(records, proto::storage_vm_record_table_size, gid);
        err != 0) {
        return std::unexpected(err);
    }
    out.push_back(IvshmemDevice{.id = std::string{record_device_id},
                                .file = std::move(records),
                                .size = proto::storage_vm_record_table_size,
                                .segment = proto::storage_vm_record_slot.segment,
                                .device = proto::storage_vm_record_slot.device});
    return out;
}

auto to_string(WindowError e) noexcept -> const char* {
    switch (e) {
        case WindowError::unknown_storage_vm:
            return "unknown storage VM";
        case WindowError::bad_size:
            return "bad memory zones";
        case WindowError::mismatch:
            return "windows open with other zones";
        case WindowError::full:
            return "no free window IDs";
        case WindowError::not_open:
            return "window not open";
        case WindowError::vmm:
            return "VMM refused the window";
    }
    return "unknown";
}

#if AK_CARDLESS_HOSTS
auto storage_net_socket(const fs::path& board_dir, std::uint8_t number) -> fs::path {
    return board_storage_socket(board_dir, number);
}
#endif

auto storage_vm_plans(std::span<const StorageVmRule> rules, const fs::path& sysfs,
                      [[maybe_unused]] const fs::path& board_dir)
    -> std::expected<std::vector<StorageVmPlan>, std::string> {
    std::vector<StorageVmPlan> out;
    for (const auto& rule : rules) {
        const auto prefix = "ak-sv" + std::to_string(rule.number);
        const auto pci = [&sysfs](
                             std::string id,
                             const std::string& bdf) -> std::expected<HelmFunction, std::string> {
            const auto group = isolated_group(bdf, sysfs);
            if (!group) {
                return std::unexpected(id + " " + bdf + ": " + group.error().detail);
            }
            return HelmFunction{.device_id = std::move(id), .bdf = bdf, .iommu_group = *group};
        };
        StorageVmPlan plan{.rule = rule, .functions = {}};
        for (std::size_t i = 0; i < rule.drives.size(); ++i) {
            auto drive = pci(prefix + "-drive-" + std::to_string(i), rule.drives[i]);
            if (!drive) {
                return std::unexpected(drive.error());
            }
            plan.functions.push_back(std::move(*drive));
        }
        if (rule.net.kind == StorageNetKind::pci) {
            auto net = pci(prefix + "-net", rule.net.bdf);
            if (!net) {
                return std::unexpected(net.error());
            }
            plan.functions.push_back(std::move(*net));
        } else {
#if AK_CARDLESS_HOSTS
            plan.functions.push_back(
                HelmFunction{.device_id = prefix + "-net",
                             .bdf = {},
                             .iommu_group = 0,
                             .socket = storage_net_socket(board_dir, rule.number)});
#else
            return std::unexpected(
                prefix + "-net: storage-vm-net oar-net: " + std::string{cardless_hosts_off});
#endif
        }
        out.push_back(std::move(plan));
    }
    return out;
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
    auto doorbells = prepare_doorbells(_doorbell_dir, rule, (*vmm)->gid());
    if (!doorbells) {
        return std::unexpected(LaunchFailure{
            .error = LaunchError::run_dir, .detail = "doorbells", .sys_errno = doorbells.error()});
    }
    const VmExtras extras{.vsock = VsockDevice{.cid = storage_vm_cid, .socket = socket},
                          .prefault = true,
                          .pci_segments = storage_vm_pci_segments,
                          .ivshmem = std::move(*doorbells),
                          .notify = NotifyDevice{.id = std::string{proto::storage_vm_notify_id},
                                                 .slots = proto::storage_vm_notify_slots,
                                                 .segment = proto::storage_vm_notify_device.segment,
                                                 .device = proto::storage_vm_notify_device.device},
                          .serial_tty = _serial_tty};
    auto& api = (*vmm)->api();
    if (!api.create(vm_config_json(allocation, payload->second, extras))) {
        return exited("vm.create");
    }
    // Drives and the network function before boot, so the guest finds
    // them at enumeration and their BARs are placed before any window.
    std::vector<HelmFunction> granted;
    const auto give_back = [&] {
        for (const auto& g : granted) {
            if (g.socket.empty()) {
                (void)(*vmm)->revoke_group(g.iommu_group);
            } else {
                (void)(*vmm)->revoke_socket(g.socket);
            }
        }
    };
    for (const auto& f : functions) {
        // A PCI function by its VFIO group, oar-net's by its socket.
        const bool user = !f.socket.empty();
        if (user ? !(*vmm)->grant_socket(f.socket) : !(*vmm)->grant_group(f.iommu_group)) {
            give_back();
            return exited("grant " + f.device_id);
        }
        granted.push_back(f);
        const auto added = user ? api.add_user_device(f.device_id, f.socket)
                                : api.add_device(f.device_id, pci_device_path("/sys", f.bdf));
        if (!added) {
            // Only once the VMM is gone may the functions go back.
            (*vmm)->kill();
            (void)(*vmm)->wait();
            give_back();
            return exited("add " + f.device_id);
        }
    }
    if (!api.boot()) {
        (*vmm)->kill();
        (void)(*vmm)->wait();
        give_back();
        return exited("vm.boot");
    }
    return std::make_unique<JailedStorageVm>(std::move(*vmm), std::move(socket),
                                             std::move(granted));
}

StorageVmSupervisor::StorageVmSupervisor(StorageVmSupervisorConfig config,
                                         StorageVmLauncher& launcher)
    : _launcher{&launcher},
      _retry{config.retry},
      _heartbeat_interval{config.heartbeat_interval},
      _heartbeat_misses{std::max<std::uint32_t>(config.heartbeat_misses, 1)},
      _heartbeat_grace{config.heartbeat_grace} {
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

auto StorageVmSupervisor::reap(Vm& v, StorageVmLostReason reason) -> void {
    v.vm->kill();
    const auto waited = v.vm->wait();
    // Only now, with the VMM gone, may the drives' groups go back.
    v.vm->revoke_all();
    v.vm.reset();
    v.booted = false;
    std::erase_if(v.windows, [](const auto& kv) { return kv.second.holders == 0; });
    for (auto& [_, w] : v.windows) {
        std::ranges::fill(w.in_vm, false);
    }
    v.retry_at = reason == StorageVmLostReason::planned ? _now() : _now() + _retry;
    ++_stats.exits;
    _events.emplace_back(StorageVmLost{.number = v.plan.rule.number,
                                       .slot = v.plan.rule.slot,
                                       .reason = reason,
                                       .wait_status = waited ? *waited : -waited.error()});
}

auto StorageVmSupervisor::memlock_for(const Vm& v, std::uint64_t extra) const -> std::uint64_t {
    std::uint64_t bytes =
        (std::uint64_t{v.plan.rule.memory_mib} << 20U) + storage_vm_memlock_margin + extra;
    for (const auto& [_, w] : v.windows) {
        for (std::size_t i = 0; i < w.zones.size(); ++i) {
            if (w.in_vm[i]) {
                bytes += w.zones[i].size;
            }
        }
    }
    return bytes;
}

auto StorageVmSupervisor::free_ids(const Vm& v, std::size_t count) const
    -> std::optional<std::vector<std::uint32_t>> {
    std::vector<bool> used(max_storage_vm_windows + 1, false);
    for (const auto& [_, w] : v.windows) {
        for (const auto id : w.ids) {
            used[id] = true;
        }
    }
    std::vector<std::uint32_t> out;
    for (std::uint32_t id = 1; id <= max_storage_vm_windows && out.size() < count; ++id) {
        if (!used[id]) {
            out.push_back(id);
        }
    }
    if (out.size() < count) {
        return std::nullopt;
    }
    return out;
}

auto StorageVmSupervisor::add(Vm& v, Window& w) -> bool {
    std::uint64_t missing = 0;
    for (std::size_t i = 0; i < w.zones.size(); ++i) {
        if (!w.in_vm[i]) {
            missing += w.zones[i].size;
        }
    }
    // The limit first: the VMM pins a window's pages as it maps it.
    if (!v.vm->set_memlock(memlock_for(v, missing))) {
        ++_stats.window_failures;
        _window_failure = v.vm->last_failure();
        return false;
    }
    std::vector<std::size_t> added;
    for (std::size_t i = 0; i < w.zones.size(); ++i) {
        if (w.in_vm[i]) {
            continue;
        }
        if (!v.vm->add_window(w.ids[i], w.zones[i].file, w.zones[i].size)) {
            ++_stats.window_failures;
            _window_failure = "window " + std::to_string(w.ids[i]) + ": " + v.vm->last_failure();
            for (const auto j : added) {
                if (v.vm->remove_window(w.ids[j])) {
                    w.in_vm[j] = false;
                }
            }
            (void)v.vm->set_memlock(memlock_for(v, 0));
            return false;
        }
        w.in_vm[i] = true;
        added.push_back(i);
    }
    return true;
}

auto StorageVmSupervisor::add_windows(Vm& v) -> void {
    for (auto& [_, w] : v.windows) {
        if (!w.added()) {
            (void)add(v, w);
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
                    v.beat_due = now + _heartbeat_grace;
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
                reap(v, StorageVmLostReason::exited);
                changed = true;
            } else if (v.booted && now > v.beat_due) {
                ++_stats.fences;
                reap(v, StorageVmLostReason::fenced);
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
            _launches.push_back({.number = v.plan.rule.number, .failure = vm.error()});
            v.retry_at = now + _retry;
            continue;
        }
        _launches.push_back({.number = v.plan.rule.number, .failure = std::nullopt});
        v.vm = std::move(*vm);
        v.retry_at.reset();
        changed = true;
    }
    return changed;
}

auto StorageVmSupervisor::notify_set(std::uint8_t number, std::uint32_t slot, int fd) -> bool {
    Vm* v = find(number);
    return v != nullptr && v->vm && v->booted && v->vm->notify_set(slot, fd);
}

auto StorageVmSupervisor::open_window(std::uint8_t number, VmId tenant,
                                      std::span<const MemoryZone> zones)
    -> std::expected<std::vector<std::uint32_t>, WindowError> {
    Vm* v = find(number);
    if (v == nullptr) {
        return std::unexpected(WindowError::unknown_storage_vm);
    }
    if (zones.empty() || zones.size() > storage_relay::max_windows ||
        std::ranges::any_of(zones, [](const auto& z) { return !std::has_single_bit(z.size); })) {
        return std::unexpected(WindowError::bad_size);
    }
    const auto it = v->windows.find(tenant);
    if (it != v->windows.end()) {
        if (!std::ranges::equal(it->second.zones, zones, [](const auto& a, const auto& b) {
                return a.file == b.file && a.size == b.size;
            })) {
            return std::unexpected(WindowError::mismatch);
        }
        // Windows left in the VM by a close it refused are reused; any it
        // did let go are added again.
        if (v->vm && v->booted && !it->second.added() && !add(*v, it->second)) {
            return std::unexpected(WindowError::vmm);
        }
        ++it->second.holders;
        return it->second.ids;
    }
    auto ids = free_ids(*v, zones.size());
    if (!ids) {
        return std::unexpected(WindowError::full);
    }
    Window w{.zones = {zones.begin(), zones.end()},
             .ids = std::move(*ids),
             .in_vm = std::vector<bool>(zones.size(), false),
             .holders = 1};
    if (v->vm && v->booted && !add(*v, w)) {
        return std::unexpected(WindowError::vmm);
    }
    auto out = w.ids;
    v->windows.emplace(tenant, std::move(w));
    return out;
}

auto StorageVmSupervisor::memory_gid(std::uint8_t number) const -> std::optional<gid_t> {
    const Vm* v = find(number);
    if (v == nullptr || !v->vm) {
        return std::nullopt;
    }
    return v->vm->gid();
}

auto StorageVmSupervisor::close_window(std::uint8_t number, VmId tenant)
    -> std::expected<void, WindowError> {
    Vm* v = find(number);
    if (v == nullptr) {
        return std::unexpected(WindowError::unknown_storage_vm);
    }
    const auto it = v->windows.find(tenant);
    if (it == v->windows.end() || it->second.holders == 0) {
        return std::unexpected(WindowError::not_open);
    }
    if (--it->second.holders > 0) {
        return {};
    }
    auto& w = it->second;
    if (!v->vm) {
        v->windows.erase(it);
        return {};
    }
    bool all = true;
    for (std::size_t i = w.zones.size(); i-- > 0;) {
        if (!w.in_vm[i]) {
            continue;
        }
        if (v->vm->remove_window(w.ids[i])) {
            w.in_vm[i] = false;
        } else {
            all = false;
        }
    }
    (void)v->vm->set_memlock(memlock_for(*v, 0));
    if (!all) {
        // The VMM still has some (the guest has not let go). They stay,
        // with no holder and their IDs kept: a later open for the same
        // zones reuses them, and a restart drops them.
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

auto StorageVmSupervisor::note_heartbeat(std::uint8_t number) -> void {
    Vm* v = find(number);
    if (v == nullptr || !v->vm || !v->booted) {
        return;
    }
    ++_stats.heartbeats;
    v->beat_due = _now() + _heartbeat_interval * _heartbeat_misses;
}

auto StorageVmSupervisor::restart(std::uint8_t number) -> bool {
    Vm* v = find(number);
    if (v == nullptr || !v->vm) {
        return false;
    }
    ++_stats.planned_restarts;
    reap(*v, StorageVmLostReason::planned);
    return true;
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
        const auto at = !v.vm && v.retry_at ? v.retry_at
                        : v.vm && v.booted
                            ? std::optional{v.beat_due + std::chrono::milliseconds{1}}
                            : std::nullopt;
        if (at && (!soonest || *at < *soonest)) {
            soonest = at;
        }
    }
    return soonest;
}

auto StorageVmSupervisor::take_launches() -> std::vector<LaunchAttempt> {
    return std::exchange(_launches, {});
}

auto StorageVmSupervisor::take_events() -> std::vector<StorageVmEvent> {
    std::vector<StorageVmEvent> out{std::make_move_iterator(_events.begin()),
                                    std::make_move_iterator(_events.end())};
    _events.clear();
    return out;
}

}  // namespace ak::hull
