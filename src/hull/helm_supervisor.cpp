// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/helm_supervisor.hpp"

#include <poll.h>

#include <algorithm>
#include <array>
#include <fstream>
#include <iterator>
#include <utility>

#include "hull/device_inventory.hpp"
#include "hull/host_setup.hpp"
#include "hull/measured_boot.hpp"
#include "hull/software_board.hpp"

namespace ak::hull {

namespace {

namespace fs = std::filesystem;

class JailedHelmGuest final : public HelmGuestVm {
public:
    JailedHelmGuest(std::unique_ptr<VmmHandle> vmm, fs::path socket, std::unique_ptr<TpmProxy> tpm)
        : _vmm{std::move(vmm)}, _socket{std::move(socket)}, _tpm{std::move(tpm)} {}

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _vmm->pidfd(); }

    [[nodiscard]] auto booted() -> bool override {
        const auto info = _vmm->api().info();
        return info && info->state == VmmState::running;
    }

    [[nodiscard]] auto attach(const HelmFunction& f) -> bool override {
        if (!f.socket.empty()) {
            if (!_vmm->grant_socket(f.socket)) {
                return false;
            }
            if (!_vmm->api().add_user_device(f.device_id, f.socket)) {
                (void)_vmm->revoke_socket(f.socket);
                return false;
            }
            return true;
        }
        if (!_vmm->grant_group(f.iommu_group)) {
            return false;
        }
        if (!_vmm->api().add_device(f.device_id, pci_device_path("/sys", f.bdf))) {
            (void)_vmm->revoke_group(f.iommu_group);
            return false;
        }
        return true;
    }

    auto revoke(const HelmFunction& f) -> void override {
        if (!f.socket.empty()) {
            (void)_vmm->revoke_socket(f.socket);
        } else {
            (void)_vmm->revoke_group(f.iommu_group);
        }
    }

    [[nodiscard]] auto vsock_socket() const -> fs::path override { return _socket; }

    auto kill() -> void override { _vmm->kill(); }

    [[nodiscard]] auto wait() -> std::expected<int, int> override { return _vmm->wait(); }

    [[nodiscard]] auto tpm() noexcept -> TpmProxy* override { return _tpm.get(); }
    [[nodiscard]] auto tpm() const noexcept -> const TpmProxy* override { return _tpm.get(); }

private:
    std::unique_ptr<VmmHandle> _vmm;
    fs::path _socket;
    std::unique_ptr<TpmProxy> _tpm;
};

}  // namespace

auto helm_functions(const KvmConfig& config, const fs::path& sysfs, const fs::path& board_dir)
    -> std::expected<std::vector<HelmFunction>, std::string> {
    const auto pci = [&sysfs](std::string_view id,
                              const std::string& bdf) -> std::expected<HelmFunction, std::string> {
        const auto group = isolated_group(bdf, sysfs);
        if (!group) {
            return std::unexpected(std::string{id} + " " + bdf + ": " + group.error().detail);
        }
        return HelmFunction{.device_id = std::string{id}, .bdf = bdf, .iommu_group = *group};
    };
    std::vector<HelmFunction> out;
    auto disk = pci(helm_disk_device, config.helm_disk);
    if (!disk) {
        return std::unexpected(disk.error());
    }
    out.push_back(std::move(*disk));
    if (config.control_port.kind == ControlPortKind::pci) {
        auto control = pci(helm_control_device, config.control_port.bdf);
        if (!control) {
            return std::unexpected(control.error());
        }
        out.push_back(std::move(*control));
    } else {
        out.push_back(HelmFunction{.device_id = std::string{helm_control_device},
                                   .bdf = {},
                                   .iommu_group = 0,
                                   .socket = board_control_socket(board_dir)});
    }
    return out;
}

auto helm_seat_allocation(std::uint8_t guest, const HelmSeat& seat) -> Allocation {
    return Allocation{.vm_id = helm_guest_vm_id(guest),
                      .vcpus = static_cast<std::uint16_t>(seat.cpus.size()),
                      .cpus = seat.cpus,
                      .hugepages = (seat.memory_mib + mib_per_hugepage - 1) / mib_per_hugepage};
}

auto JailedHelmGuestLauncher::launch(std::uint8_t guest, const HelmSeat& seat,
                                     const fs::path& image)
    -> std::expected<std::unique_ptr<HelmGuestVm>, LaunchFailure> {
    const auto allocation = helm_seat_allocation(guest, seat);
    auto vmm = _vmm->launch(allocation);
    if (!vmm) {
        return std::unexpected(vmm.error());
    }
    // Beside the API socket, in the one directory the jail lets the VMM
    // create sockets in.
    const auto dir = _run_dir / ("vm-" + std::to_string(allocation.vm_id));
    auto socket = dir / "vsock";
    VmExtras extras{.vsock = VsockDevice{.cid = helm_guest_cid, .socket = socket},
                    .prefault = true,
                    .serial_tty = _serial_tty};
    // The TPM proxy listens before the VM is created: the VMM connects to
    // it while it builds the device.
    std::unique_ptr<TpmProxy> tpm;
    if (_tpm) {
        auto proxy = TpmProxy::listen(dir / "tpm", _tpm->policy,
                                      [device = _tpm->device] { return open_tpm_backend(device); });
        if (!proxy || !(*vmm)->grant_socket((*proxy)->socket())) {
            return std::unexpected(LaunchFailure{.error = LaunchError::exited,
                                                 .detail = "tpm proxy",
                                                 .sys_errno = proxy ? 0 : proxy.error()});
        }
        tpm = std::move(*proxy);
        extras.tpm = tpm->socket();
    }
    auto& api = (*vmm)->api();
    // A staged image (task 5b) in place of the boot image: the same
    // initrd and the same (empty) command line, only another kernel. Its
    // directory is among the helm VMMs' read-only paths (hull-agent).
    auto payload = _payload;
    if (!image.empty()) {
        payload.kernel = image;
    }
    if (auto r = api.create(vm_config_json(allocation, payload, extras)); !r) {
        return std::unexpected(
            LaunchFailure{.error = LaunchError::exited, .detail = "vm.create", .sys_errno = 0});
    }
    // The VMM builds the TPM device inside vm.boot and waits on the proxy
    // for it (TpmProxyServer).
    const bool booted = [&] {
        const TpmProxyServer serving{tpm.get()};
        return api.boot().has_value();
    }();
    if (!booted) {
        return std::unexpected(
            LaunchFailure{.error = LaunchError::exited, .detail = "vm.boot", .sys_errno = 0});
    }
    return std::make_unique<JailedHelmGuest>(std::move(*vmm), std::move(socket), std::move(tpm));
}

HelmSupervisor::HelmSupervisor(HelmSupervisorConfig config, HelmGuestLauncher& launcher)
    : _config{std::move(config)},
      _launcher{&launcher},
      _guests(_config.seats.size()),
      _active_image{_config.measured_image} {}

namespace {

auto is_zero(const proto::ImageDigest& d) -> bool {
    return std::ranges::all_of(d, [](std::byte b) { return b == std::byte{0}; });
}

}  // namespace

auto HelmSupervisor::holds(const proto::ImageDigest& image) const -> bool {
    return image == _config.measured_image || _staged.contains(image);
}

auto HelmSupervisor::group_image() const -> proto::ImageDigest {
    return is_zero(_standby_image) ? _active_image : _standby_image;
}

auto HelmSupervisor::next_image() const -> proto::ImageDigest {
    if (running() == 0) {
        return _active_image;  // a restart in place keeps the active guest's image
    }
    const auto want = group_image();
    return holds(want) ? want : _active_image;
}

auto HelmSupervisor::wanted_image() const -> std::optional<proto::ImageDigest> {
    if (is_zero(_standby_image) || holds(_standby_image)) {
        return std::nullopt;
    }
    return _standby_image;
}

auto HelmSupervisor::stage_image(const proto::ImageDigest& image, fs::path path) -> void {
    if (image == _config.measured_image || is_zero(image)) {
        return;
    }
    _staged[image] = std::move(path);
    ++_stats.images_staged;
}

auto HelmSupervisor::handover_asked() const -> std::optional<proto::ImageDigest> {
    if (!_handover_asked) {
        return std::nullopt;
    }
    return group_image();
}

auto HelmSupervisor::handover_ready(const proto::ImageDigest& image) -> helm::mailbox::Status {
    if (!_handover_asked || image != group_image()) {
        return helm::mailbox::Status::conflict;
    }
    _handover_ready = true;
    return helm::mailbox::Status::ok;
}

auto HelmSupervisor::active() const noexcept -> std::optional<std::uint8_t> {
    for (std::size_t i = 0; i < _guests.size(); ++i) {
        if (_guests[i].state == proto::HelmGuestState::active && _guests[i].vm) {
            return static_cast<std::uint8_t>(i + 1);
        }
    }
    return std::nullopt;
}

auto HelmSupervisor::state(std::uint8_t guest) const noexcept
    -> std::optional<proto::HelmGuestState> {
    if (guest == 0 || guest > _guests.size() || !_guests[guest - 1U].used) {
        return std::nullopt;
    }
    return _guests[guest - 1U].state;
}

auto HelmSupervisor::running() const noexcept -> std::size_t {
    return static_cast<std::size_t>(
        std::ranges::count_if(_guests, [](const Guest& g) { return g.vm != nullptr; }));
}

auto HelmSupervisor::exit_fds() const -> std::vector<int> {
    std::vector<int> fds;
    for (const auto& g : _guests) {
        if (g.vm) {
            fds.push_back(g.vm->pidfd());
        }
    }
    return fds;
}

auto helm_tpm(const KvmConfig& config) -> std::optional<HelmTpm> {
    if (!config.tpm) {
        return std::nullopt;
    }
    return HelmTpm{.device = config.tpm->device,
                   .policy = {.nv_first = config.tpm->nv_first, .nv_last = config.tpm->nv_last}};
}

auto HelmSupervisor::tpm_fds() const -> std::vector<int> {
    std::vector<int> fds;
    for (const auto& g : _guests) {
        if (const auto* t = g.vm ? std::as_const(*g.vm).tpm() : nullptr; t != nullptr) {
            const auto more = t->fds();
            fds.insert(fds.end(), more.begin(), more.end());
        }
    }
    return fds;
}

auto HelmSupervisor::pump_tpm() -> void {
    for (auto& g : _guests) {
        if (auto* t = g.vm ? g.vm->tpm() : nullptr; t != nullptr) {
            t->pump();
        }
    }
}

auto HelmSupervisor::take_events() -> std::vector<HelmEvent> {
    std::vector<HelmEvent> out{std::make_move_iterator(_events.begin()),
                               std::make_move_iterator(_events.end())};
    _events.clear();
    return out;
}

auto HelmSupervisor::reap(std::uint8_t guest, Guest& g) -> void {
    const bool was_active = g.state == proto::HelmGuestState::active;
    g.vm->kill();
    (void)g.vm->wait();
    // The VMM is gone: only now do its functions go back to root, and only
    // then may another guest be granted them.
    for (const auto* f : g.held) {
        g.vm->revoke(*f);
    }
    g.held.clear();
    g.vm.reset();
    g.state = proto::HelmGuestState::fenced;
    ++_stats.fenced;
    if (was_active) {
        ++_failovers;
        // With a guest still running, the next active is a standby that
        // took over; with none, the seat restarts in place.
        _next_change =
            running() == 0 ? proto::HelmGroupChange::restart : proto::HelmGroupChange::failover;
    }
    _events.emplace_back(HelmFenced{.guest = guest, .was_active = was_active});
}

auto HelmSupervisor::fence(std::uint8_t guest) -> bool {
    if (guest == 0 || guest > _guests.size() || !_guests[guest - 1U].vm) {
        return false;
    }
    reap(guest, _guests[guest - 1U]);
    return true;
}

auto HelmSupervisor::stop() -> std::size_t {
    _stopped = true;
    std::size_t n = 0;
    for (std::size_t i = 0; i < _guests.size(); ++i) {
        if (_guests[i].vm) {
            reap(static_cast<std::uint8_t>(i + 1), _guests[i]);
            ++n;
        }
    }
    return n;
}

auto HelmSupervisor::resize(std::uint8_t size) -> bool {
    if (_stopped || size == 0 || size > _guests.size()) {
        return false;
    }
    _size = size;
    for (std::size_t i = _guests.size(); i-- > 0 && running() > _size;) {
        auto& g = _guests[i];
        if (g.vm && g.state != proto::HelmGuestState::active) {
            reap(static_cast<std::uint8_t>(i + 1), g);
        }
    }
    return true;
}

auto HelmSupervisor::promote(std::uint8_t guest, Guest& g) -> bool {
    // The grants are free: no guest is active and every one that was has
    // been reaped (reap() clears `held` only after the VMM is gone).
    for (const auto& other : _guests) {
        if (!other.held.empty() || (other.vm && other.state == proto::HelmGuestState::active)) {
            return false;
        }
    }
    for (const auto& f : _config.functions) {
        if (!g.vm->attach(f)) {
            // A guest that cannot take its devices is no use as helm:
            // fence it (which gives back what it took) and let the group
            // start another.
            ++_stats.grant_failures;
            g.held.push_back(&f);  // reap() revokes even a half-done grant
            reap(guest, g);
            return true;
        }
        g.held.push_back(&f);
    }
    g.state = proto::HelmGuestState::active;
    _active_image = g.image;
    _change = _stats.promotions == 0 ? proto::HelmGroupChange::boot : _next_change;
    // It is fenced if nothing is heard by the end of its grace.
    _heard = _now() + _config.heartbeat_grace - (_config.heartbeat * _config.misses);
    ++_epoch;
    ++_stats.promotions;
    _events.emplace_back(
        HelmPromoted{.guest = guest, .epoch = _epoch, .vsock_socket = g.vm->vsock_socket()});
    return true;
}

auto HelmSupervisor::fill() -> bool {
    if (running() >= _size) {
        return false;
    }
    const auto now = _now();
    if (_retry_at && now < *_retry_at) {
        return false;
    }
    for (std::size_t i = 0; i < _guests.size(); ++i) {
        auto& g = _guests[i];
        if (g.vm) {
            continue;
        }
        const auto id = static_cast<std::uint8_t>(i + 1);
        const auto image = next_image();
        const auto staged = _staged.find(image);
        auto vm = _launcher->launch(id, _config.seats[i],
                                    staged == _staged.end() ? fs::path{} : staged->second);
        if (!vm) {
            ++_stats.launch_failures;
            _last_failure = vm.error();
            _retry_at = now + _config.retry;
            return false;
        }
        _retry_at.reset();
        if (g.used) {
            ++g.restarts;
        }
        g.used = true;
        g.vm = std::move(*vm);
        g.image = image;
        g.state = proto::HelmGuestState::starting;
        ++_stats.launched;
        return true;
    }
    return false;
}

auto HelmSupervisor::poll() -> bool {
    if (_stopped) {
        return false;
    }
    bool changed = false;
    // 1. Exits: a VMM whose pidfd is readable has exited.
    for (std::size_t i = 0; i < _guests.size(); ++i) {
        auto& g = _guests[i];
        if (!g.vm) {
            continue;
        }
        struct pollfd p{.fd = g.vm->pidfd(), .events = POLLIN, .revents = 0};
        if (p.fd >= 0 && ::poll(&p, 1, 0) == 1) {
            reap(static_cast<std::uint8_t>(i + 1), g);
            changed = true;
        }
    }
    // 2. Booted guests become standbys.
    for (auto& g : _guests) {
        if (g.vm && g.state == proto::HelmGuestState::starting && g.vm->booted()) {
            g.state = proto::HelmGuestState::standby;
            changed = true;
        }
    }
    // 3. The group's standby image and a planned handover (task 5b).
    changed = step_handover() || changed;
    // 4. A standby takes over when no guest is active: the lowest seat on
    // the group's image, else the lowest seat.
    if (!active()) {
        const auto want = group_image();
        std::optional<std::size_t> pick;
        for (std::size_t i = 0; i < _guests.size(); ++i) {
            const auto& g = _guests[i];
            if (g.vm && g.state == proto::HelmGuestState::standby &&
                (!pick || (g.image == want && _guests[*pick].image != want))) {
                pick = i;
            }
        }
        if (pick) {
            changed = promote(static_cast<std::uint8_t>(*pick + 1), _guests[*pick]) || changed;
        }
    }
    // 5. Fill free seats up to the group's size.
    while (fill()) {
        changed = true;
    }
    return changed;
}

auto HelmSupervisor::step_handover() -> bool {
    bool changed = false;
    const auto want = group_image();
    // Standbys follow the group's image once hull holds it: one on another
    // image is stopped (it holds nothing) and its seat refilled on it.
    if (holds(want)) {
        for (std::size_t i = 0; i < _guests.size(); ++i) {
            auto& g = _guests[i];
            if (g.vm && g.state != proto::HelmGuestState::active && g.image != want) {
                reap(static_cast<std::uint8_t>(i + 1), g);
                changed = true;
            }
        }
    }
    const auto current = active();
    if (!_handover || !current) {
        return changed;
    }
    auto& active_guest = _guests[*current - 1U];
    if (active_guest.image == want) {
        // Done (or the group named the active guest's own image).
        _handover = false;
        _handover_asked.reset();
        _handover_ready = false;
        return changed;
    }
    const bool standby_up = std::ranges::any_of(_guests, [&](const Guest& g) {
        return g.vm && g.state == proto::HelmGuestState::standby && g.image == want;
    });
    if (!standby_up) {
        // Not yet, or the standby went: ask again once one is up.
        _handover_asked.reset();
        _handover_ready = false;
        return changed;
    }
    const auto now = _now();
    if (!_handover_asked) {
        _handover_asked = now;
        return true;
    }
    if (!_handover_ready && now < *_handover_asked + _config.handover_timeout) {
        return changed;
    }
    ++_stats.handovers;
    if (!_handover_ready) {
        ++_stats.handover_timeouts;
    }
    _handover_asked.reset();
    _handover_ready = false;
    reap(*current, active_guest);
    _next_change = proto::HelmGroupChange::handover;
    return true;
}

auto HelmSupervisor::note_heartbeat() -> void {
    if (active()) {
        _heard = std::max(_heard, _now());
    }
}

auto HelmSupervisor::heartbeat_deadline() const -> std::optional<Clock::time_point> {
    if (!active()) {
        return std::nullopt;
    }
    return _heard + _config.heartbeat * _config.misses;
}

auto HelmSupervisor::check_heartbeats() -> bool {
    const auto deadline = heartbeat_deadline();
    if (!deadline || _now() < *deadline) {
        return false;
    }
    ++_stats.heartbeat_fences;
    return fence(*active());
}

auto HelmSupervisor::apply_group(const proto::HelmGroup& group) -> helm::mailbox::Status {
    namespace mb = helm::mailbox;
    if (group.group_version <= _group_version) {
        return mb::Status::stale_sequence;
    }
    if (group.guests == 0 || group.guests > _guests.size()) {
        return mb::Status::insufficient_resources;
    }
    if (!resize(group.guests)) {
        return mb::Status::internal_error;
    }
    // The images follow in poll() (task 5b): the stream for one hull does
    // not hold, then standbys on it, then the handover.
    _standby_image = group.standby_image;
    _handover = (group.flags & proto::helm_group_handover) != 0;
    _handover_asked.reset();
    _handover_ready = false;
    _group_version = group.group_version;
    _change = proto::HelmGroupChange::group;
    ++_stats.groups_applied;
    return mb::Status::ok;
}

auto HelmSupervisor::status(std::vector<proto::SoftwareBoardStatus> boards) const
    -> proto::HelmGroupStatus {
    proto::HelmGroupStatus s;
    s.group_version = _group_version;
    s.boards = std::move(boards);
    s.epoch = _epoch;
    s.failovers = _failovers;
    s.active = active().value_or(0);
    s.change = _change;
    s.measured_image = _config.measured_image;
    for (std::size_t i = 0; i < _guests.size(); ++i) {
        const auto& g = _guests[i];
        if (!g.used) {
            continue;
        }
        s.guests.push_back(
            proto::HelmGuest{.id = static_cast<std::uint8_t>(i + 1),
                             .state = g.state,
                             .restarts = g.restarts,
                             .image = is_zero(g.image) ? _config.measured_image : g.image});
    }
    return s;
}

}  // namespace ak::hull
