// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_vm_host.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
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

auto StorageVmHost::step() -> void {
    (void)_vms->poll();
    for (const auto& e : _vms->take_events()) {
        if (const auto* up = std::get_if<StorageVmUp>(&e)) {
            if (!claim_vsock_socket(up->vsock_socket)) {
                ++_stats.claim_failures;  // its controllers' connects fail and say so
            }
            _up[up->number] = up->vsock_socket;
        } else {
            const auto number = std::get<StorageVmLost>(e).number;
            _up.erase(number);
            for (auto& s : _sidebands) {
                if (s.number == number) {
                    s.relays.clear();  // nothing of the old storage VM's stays joined
                }
            }
        }
        _attach->on_event(e);
    }
    _attach->poll();
    for (auto& s : _sidebands) {
        accept(s);
        std::erase_if(s.relays, [](const std::unique_ptr<SidebandRelay>& r) { return !r->pump(); });
    }
}

auto StorageVmHost::fds() const -> std::vector<int> {
    auto fds = _vms->exit_fds();
    const auto more = _attach->fds();
    fds.insert(fds.end(), more.begin(), more.end());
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
    const auto at = _vms->retry_deadline();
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
