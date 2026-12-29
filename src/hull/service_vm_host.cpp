// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/service_vm_host.hpp"

#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <variant>

#include "helm/mctp.hpp"
#include "hull/service_vm_commands.hpp"

namespace ak::hull {

namespace fs = std::filesystem;
namespace mb = helm::mailbox;

namespace {

// The VM's vsock socket is its VMM's; the agent takes it for itself alone
// (CAP_CHOWN) so it can connect to khold's sideband. As for storage VMs.
auto claim_vsock_socket(const fs::path& socket) -> bool {
    struct stat st{};
    if (::lstat(socket.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode)) {
        return false;
    }
    if (st.st_uid != ::geteuid() &&
        ::lchown(socket.c_str(), ::geteuid(), static_cast<gid_t>(-1)) != 0) {
        return false;
    }
    return ::chmod(socket.c_str(), 0600) == 0;
}

auto name(proto::ServiceKind s) -> std::string {
    return std::string{proto::to_string(s)};
}

}  // namespace

auto service_vm_fault(const ServiceVmLost& lost) -> mb::HostFault {
    return mb::HostFault{.code = mb::FaultCode::device_lost,
                         .slot = mb::no_slot,
                         .detail = (service_vm_fault_tag << 48U) |
                                   (std::uint64_t{static_cast<std::uint8_t>(lost.service)} << 40U) |
                                   (std::uint64_t{static_cast<std::uint8_t>(lost.reason)} << 32U) |
                                   static_cast<std::uint32_t>(lost.wait_status)};
}

ServiceVmHost::ServiceVmHost(ServiceVmHostConfig config, ServiceVmSupervisor& vms)
    : _config{std::move(config)}, _vms{&vms} {}

auto ServiceVmHost::on_promoted(const fs::path& helm_vsock) -> void {
    drop_guest();
    if (_vms->plan(proto::ServiceKind::khold) == nullptr) {
        return;
    }
    const auto port = proto::service_vm_sideband_vsock_port(proto::ServiceKind::khold);
    const auto path = hybrid_vsock_port_path(helm_vsock, port);
    auto listener = helm::VsockListener::listen(path.string());
    // Made as root; the helm guest's VMM runs as its own UID, and the VM's
    // run directory keeps others out.
    if (!listener || ::chmod(path.c_str(), 0666) != 0) {
        ++_stats.listen_failures;
        return;
    }
    _sideband = std::move(*listener);
}

auto ServiceVmHost::drop_guest() -> void {
    _relays.clear();
    _sideband.reset();
}

auto ServiceVmHost::accept_sideband() -> void {
    if (!_sideband) {
        return;
    }
    while (auto link = _sideband->accept()) {
        const auto up = _up.find(proto::ServiceKind::khold);
        if (up == _up.end()) {
            ++_stats.sideband_failures;  // closed: helm dials again
            continue;
        }
        auto stream = hybrid_vsock_connect(up->second, proto::service_vm_sideband_port,
                                           _config.connect_timeout);
        if (!stream) {
            ++_stats.sideband_failures;
            continue;
        }
        auto peer = helm::VsockLink::adopt(stream->release());
        if (!peer) {
            ++_stats.sideband_failures;
            continue;
        }
        ++_stats.sideband_connections;
        _relays.push_back(std::make_unique<SidebandRelay>(std::move(*link), std::move(*peer),
                                                          helm::mctp::max_packet_size));
    }
}

auto ServiceVmHost::listen_heartbeat(proto::ServiceKind s, const fs::path& vsock) -> void {
    auto listener = hybrid_vsock_listen(vsock, proto::service_vm_heartbeat_port);
    // The VM's VMM connects as its own UID: shared with its group.
    const auto gid = _vms->vmm_gid(s);
    const auto path = hybrid_vsock_port_path(vsock, proto::service_vm_heartbeat_port);
    if (!listener || !gid || ::chown(path.c_str(), static_cast<uid_t>(-1), *gid) != 0 ||
        ::chmod(path.c_str(), 0660) != 0) {
        // No beat can arrive: the supervisor fences the VM at its grace.
        ++_stats.heartbeat_failures;
        return;
    }
    _heartbeats[s] = Heartbeat{.listener = std::move(*listener), .connection = Fd{}};
}

auto ServiceVmHost::read_heartbeats() -> void {
    for (auto& [s, h] : _heartbeats) {
        for (;;) {
            const int fd =
                ::accept4(h.listener.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (fd < 0) {
                break;
            }
            h.connection = Fd{fd};  // a new connection replaces the last
            ++_stats.heartbeat_connections;
        }
        if (h.connection.get() < 0) {
            continue;
        }
        std::array<std::byte, 64> buf{};
        bool beat = false;
        for (;;) {
            const auto n = ::read(h.connection.get(), buf.data(), buf.size());
            if (n > 0) {
                beat = true;
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n == 0 || errno != EAGAIN) {
                h.connection = Fd{};
            }
            break;
        }
        if (beat) {
            _vms->note_heartbeat(s);
            if (!std::exchange(h.beaten, true)) {
                say(name(s) + " service VM heartbeat");
            }
        }
    }
}

auto ServiceVmHost::say(const std::string& line) const -> void {
    if (_config.log) {
        _config.log(line);
    }
}

auto ServiceVmHost::take_faults() -> std::vector<mb::HostFault> {
    return std::exchange(_faults, {});
}

auto ServiceVmHost::step() -> void {
    read_heartbeats();
    (void)_vms->poll();
    for (const auto& l : _vms->take_launches()) {
        if (!l.failure) {
            say(name(l.service) + " service VM VMM started");
            continue;
        }
        std::string why = to_string(l.failure->error);
        if (!l.failure->detail.empty()) {
            why += ": " + l.failure->detail;
        }
        if (l.failure->sys_errno != 0) {
            why += std::string{" ("} + std::strerror(l.failure->sys_errno) + ")";
        }
        say(name(l.service) + " service VM launch failed: " + why);
    }
    for (const auto& e : _vms->take_events()) {
        if (const auto* up = std::get_if<ServiceVmUp>(&e)) {
            if (!claim_vsock_socket(up->vsock_socket)) {
                ++_stats.claim_failures;
            }
            _up[up->service] = up->vsock_socket;
            listen_heartbeat(up->service, up->vsock_socket);
            say(name(up->service) + " service VM " + (up->restarted ? "up again" : "up"));
            continue;
        }
        const auto& lost = std::get<ServiceVmLost>(e);
        say(name(lost.service) + " service VM lost: " + to_string(lost.reason) + ", wait status " +
            std::to_string(lost.wait_status) +
            (lost.tpm ? "; TPM proxy " + describe(*lost.tpm) : std::string{}));
        _up.erase(lost.service);
        _heartbeats.erase(lost.service);
        _faults.push_back(service_vm_fault(lost));
        if (lost.service == proto::ServiceKind::khold) {
            _relays.clear();
        }
    }
    if (_commands != nullptr) {
        (void)_commands->poll();
        for (auto& e : _commands->take_events()) {
            say(name(static_cast<proto::ServiceKind>(e.service)) +
                " service VM drive sanitized, result " +
                std::to_string(static_cast<int>(e.result)) + ", action " +
                std::to_string(e.action));
            _events.push_back(e);
        }
    }
    accept_sideband();
    std::erase_if(_relays, [](const std::unique_ptr<SidebandRelay>& r) { return !r->pump(); });
}

auto ServiceVmHost::fds() const -> std::vector<int> {
    auto fds = _vms->fds();
    for (const auto& [_, h] : _heartbeats) {
        fds.push_back(h.listener.get());
        fds.push_back(h.connection.get());
    }
    if (_sideband) {
        fds.push_back(_sideband->fd());
    }
    for (const auto& r : _relays) {
        fds.push_back(r->guest_fd());
        fds.push_back(r->board_fd());
    }
    std::erase(fds, -1);
    return fds;
}

auto ServiceVmHost::state_of(proto::ServiceKind s) const -> std::optional<mb::ServiceVmStateEvent> {
    const auto* plan = _vms->plan(s);
    const auto state = _vms->state(s);
    if (plan == nullptr || !state) {
        return std::nullopt;
    }
    const auto& fns = plan->functions;
    return mb::ServiceVmStateEvent{
        .service = static_cast<std::uint8_t>(s),
        .state = _commands != nullptr && _commands->sanitizing(s)
                     ? mb::ServiceVmRunState::sanitizing
                     : *state,
        .restarts = _vms->restarts(s),
        .drives = static_cast<std::uint8_t>(plan->line.drives.size()),
        .split = _config.split,
        .cpus = static_cast<std::uint8_t>(std::min<std::size_t>(plan->line.cpus.size(), 255)),
        .memory_mib =
            static_cast<std::uint32_t>(std::min<std::uint64_t>(plan->line.memory_mib, UINT32_MAX)),
        .network = mb::service_vm_network_field(fns.empty() ? std::string{} : fns.back().bdf)};
}

auto ServiceVmHost::take_states() -> std::vector<mb::ServiceVmStateEvent> {
    std::vector<mb::ServiceVmStateEvent> out;
    for (const auto s : {proto::ServiceKind::khold, proto::ServiceKind::s3_storage}) {
        const auto now = state_of(s);
        if (!now) {
            continue;
        }
        const auto last = _sent.find(s);
        if (last == _sent.end() || last->second != *now) {
            _sent[s] = *now;
            out.push_back(*now);
        }
    }
    return out;
}

auto ServiceVmHost::take_events() -> std::vector<mb::DriveSanitized> {
    return std::exchange(_events, {});
}

auto ServiceVmHost::timeout(std::chrono::milliseconds idle) const -> std::chrono::milliseconds {
    // A sanitize is followed by reading the drive's log: no fd wakes it.
    if (_commands != nullptr && _commands->sanitizing()) {
        idle = std::min(idle, std::chrono::milliseconds{1000});
    }
    const auto at = _vms->deadline();
    if (!at) {
        return idle;
    }
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(*at - Clock::now()) +
                      std::chrono::milliseconds{1};
    return std::clamp(left, std::chrono::milliseconds{0}, idle);
}

auto ServiceVmHost::vsock(proto::ServiceKind s) const -> std::optional<fs::path> {
    const auto it = _up.find(s);
    if (it == _up.end()) {
        return std::nullopt;
    }
    return it->second;
}

}  // namespace ak::hull
