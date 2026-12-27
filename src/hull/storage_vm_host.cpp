// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_vm_host.hpp"

#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <string>
#include <utility>
#include <variant>

#include "helm/mctp.hpp"
#include "hull/storage_relay_host.hpp"

namespace ak::hull {

namespace fs = std::filesystem;

namespace {

// The storage VM's vsock socket is its VMM's (Cloud Hypervisor makes it
// as the VMM's UID), and the agent, with no CAP_DAC_OVERRIDE, could not
// connect to it to reach a controller or the sideband. The agent takes it
// (CAP_CHOWN) for itself alone: the VMM only listens on it.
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

}  // namespace

StorageVmHost::StorageVmHost(StorageVmHostConfig config, StorageVmSupervisor& vms,
                             StorageAttach& attach)
    : _config{std::move(config)}, _vms{&vms}, _attach{&attach} {}

auto StorageVmHost::on_promoted(const fs::path& helm_vsock) -> void {
    drop_guest();
    for (const auto n : _config.numbers) {
        Sideband s{.number = n, .listener = nullptr, .relays = {}};
        const auto path = hybrid_vsock_port_path(helm_vsock, storage_vm_sideband_vsock_port(n));
        auto listener = helm::VsockListener::listen(path.string());
        // The agent makes the socket as root; the helm guest's VMM runs as
        // its own UID. The VM's run directory is what keeps others out.
        if (!listener || ::chmod(path.c_str(), 0666) != 0) {
            ++_stats.listen_failures;
        } else {
            s.listener = std::move(*listener);
        }
        _sidebands.push_back(std::move(s));
    }
}

auto StorageVmHost::drop_guest() -> void {
    _sidebands.clear();
}

auto StorageVmHost::accept(Sideband& s) -> void {
    if (!s.listener) {
        return;
    }
    while (auto link = s.listener->accept()) {
        const auto up = _up.find(s.number);
        if (up == _up.end()) {
            ++_stats.sideband_failures;  // closed: helm dials again
            continue;
        }
        auto stream = hybrid_vsock_connect(up->second, proto::storage_vm_sideband_port,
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
        s.relays.push_back(std::make_unique<SidebandRelay>(std::move(*link), std::move(*peer),
                                                           helm::mctp::max_packet_size));
    }
}

auto StorageVmHost::listen_heartbeat(std::uint8_t number, const fs::path& vsock) -> void {
    auto listener = hybrid_vsock_listen(vsock, proto::storage_vm_heartbeat_port);
    // The storage VM's VMM connects as its own UID: shared with its group,
    // as the notify port is; the run directory keeps others out.
    const auto gid = _vms->memory_gid(number);
    const auto path = hybrid_vsock_port_path(vsock, proto::storage_vm_heartbeat_port);
    if (!listener || !gid || ::chown(path.c_str(), static_cast<uid_t>(-1), *gid) != 0 ||
        ::chmod(path.c_str(), 0660) != 0) {
        // No beat can arrive: the supervisor fences the VM at its grace,
        // and the next boot tries again.
        ++_stats.heartbeat_failures;
        return;
    }
    _heartbeats[number] = Heartbeat{.listener = std::move(*listener), .connection = Fd{}};
}

auto StorageVmHost::read_heartbeats() -> void {
    for (auto& [number, h] : _heartbeats) {
        // A new connection replaces the last (the storage VM redialled).
        for (;;) {
            const int fd =
                ::accept4(h.listener.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (fd < 0) {
                break;
            }
            h.connection = Fd{fd};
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
            if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
                h.connection = Fd{};  // hung up: it dials again, or misses its beats
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        if (beat) {
            _vms->note_heartbeat(number);
            if (!std::exchange(h.beaten, true)) {
                say("storage VM " + std::to_string(number) + " heartbeat");
            }
        }
    }
}

auto StorageVmHost::say(const std::string& line) const -> void {
    if (_config.log) {
        _config.log(line);
    }
}

auto StorageVmHost::take_faults() -> std::vector<helm::mailbox::HostFault> {
    return std::exchange(_faults, {});
}

auto StorageVmHost::step() -> void {
    read_heartbeats();
    (void)_vms->poll();
    // Every launch is logged: a VM whose launch keeps failing prints
    // nothing of its own, and its retries would otherwise be silent.
    for (const auto& l : _vms->take_launches()) {
        const auto n = std::to_string(l.number);
        if (!l.failure) {
            say("storage VM " + n + " VMM started");
            continue;
        }
        std::string why = to_string(l.failure->error);
        if (!l.failure->detail.empty()) {
            why += ": " + l.failure->detail;
        }
        if (l.failure->sys_errno != 0) {
            why += std::string{" ("} + std::strerror(l.failure->sys_errno) + ")";
        }
        say("storage VM " + n + " launch failed: " + why);
    }
    for (const auto& e : _vms->take_events()) {
        if (const auto* up = std::get_if<StorageVmUp>(&e)) {
            if (!claim_vsock_socket(up->vsock_socket)) {
                ++_stats.claim_failures;  // its controllers' connects fail and say so
            }
            _up[up->number] = up->vsock_socket;
            listen_heartbeat(up->number, up->vsock_socket);
            say("storage VM " + std::to_string(up->number) + (up->restarted ? " up again" : " up"));
        } else {
            const auto& lost = std::get<StorageVmLost>(e);
            const auto number = lost.number;
            say("storage VM " + std::to_string(number) + " lost: " + to_string(lost.reason) +
                ", wait status " + std::to_string(lost.wait_status));
            _up.erase(number);
            _heartbeats.erase(number);
            _faults.push_back(helm::mailbox::HostFault{
                .code = helm::mailbox::FaultCode::device_lost,
                .slot = lost.slot,
                .detail = (std::uint64_t{static_cast<std::uint8_t>(lost.reason)} << 32U) |
                          static_cast<std::uint32_t>(lost.wait_status)});
            for (auto& s : _sidebands) {
                if (s.number == number) {
                    s.relays.clear();  // nothing of the old storage VM's stays joined
                }
            }
        }
        _attach->on_event(e);
    }
    _attach->poll();
    // Recovered once every controller it serves has its stream back.
    for (const auto& [number, _] : _up) {
        if (_vms->state(number) == proto::StorageVmState::recovering &&
            _attach->disconnected(number) == 0) {
            _vms->note_recovered(number);
            say("storage VM " + std::to_string(number) + " recovered");
        }
    }
    for (auto& s : _sidebands) {
        accept(s);
        std::erase_if(s.relays, [](const std::unique_ptr<SidebandRelay>& r) { return !r->pump(); });
    }
}

auto StorageVmHost::fds() const -> std::vector<int> {
    auto fds = _vms->exit_fds();
    const auto more = _attach->fds();
    fds.insert(fds.end(), more.begin(), more.end());
    for (const auto& [_, h] : _heartbeats) {
        fds.push_back(h.listener.get());
        fds.push_back(h.connection.get());
    }
    for (const auto& s : _sidebands) {
        if (s.listener) {
            fds.push_back(s.listener->fd());
        }
        for (const auto& r : s.relays) {
            fds.push_back(r->guest_fd());
            fds.push_back(r->board_fd());
        }
    }
    std::erase(fds, -1);
    return fds;
}

auto StorageVmHost::timeout(std::chrono::milliseconds idle) const -> std::chrono::milliseconds {
    // A storage VM clears a function's held word in shared memory, which
    // wakes no fd: while any function is releasing, check it often.
    if (_attach->releasing() > 0) {
        idle = std::min(idle, release_poll_interval);
    }
    auto at = _vms->retry_deadline();
    if (const auto c = _attach->next_connect(); c && (!at || *c < *at)) {
        at = c;
    }
    if (!at) {
        return idle;
    }
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(*at - Clock::now()) +
                      std::chrono::milliseconds{1};
    return std::clamp(left, std::chrono::milliseconds{0}, idle);
}

auto StorageVmHost::vsock(std::uint8_t number) const -> std::optional<fs::path> {
    const auto it = _up.find(number);
    if (it == _up.end()) {
        return std::nullopt;
    }
    return it->second;
}

auto StorageVmHost::relays() const noexcept -> std::size_t {
    std::size_t n = 0;
    for (const auto& s : _sidebands) {
        n += s.relays.size();
    }
    return n;
}

}  // namespace ak::hull
