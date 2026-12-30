// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/guest_sidebands.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <utility>

#include "helm/mctp.hpp"
#include "hull/storage_relay_host.hpp"
#include "proto/storage_vm_layout.hpp"

namespace ak::hull {

namespace fs = std::filesystem;

GuestSidebands::GuestSidebands(std::vector<std::uint8_t> numbers,
                               std::chrono::milliseconds connect_timeout)
    : _numbers{std::move(numbers)}, _connect_timeout{connect_timeout} {}

auto GuestSidebands::on_promoted(const fs::path& helm_vsock) -> void {
    drop_guest();
    for (const auto n : _numbers) {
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

auto GuestSidebands::drop_guest() -> void {
    _sidebands.clear();
}

auto GuestSidebands::storage_vm_up(std::uint8_t number, const fs::path& vsock) -> void {
    _up[number] = vsock;
}

auto GuestSidebands::storage_vm_down(std::uint8_t number) -> void {
    _up.erase(number);
    for (auto& s : _sidebands) {
        if (s.number == number) {
            s.relays.clear();  // nothing of the old storage VM's stays joined
        }
    }
}

auto GuestSidebands::accept(Sideband& s) -> void {
    if (!s.listener) {
        return;
    }
    while (auto link = s.listener->accept()) {
        const auto up = _up.find(s.number);
        if (up == _up.end()) {
            ++_stats.sideband_failures;  // closed: helm dials again
            continue;
        }
        auto stream =
            hybrid_vsock_connect(up->second, proto::storage_vm_sideband_port, _connect_timeout);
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

auto GuestSidebands::step() -> void {
    for (auto& s : _sidebands) {
        accept(s);
        std::erase_if(s.relays, [](const std::unique_ptr<SidebandRelay>& r) { return !r->pump(); });
    }
}

auto GuestSidebands::fds() const -> std::vector<int> {
    std::vector<int> fds;
    for (const auto& s : _sidebands) {
        if (s.listener) {
            fds.push_back(s.listener->fd());
        }
        for (const auto& r : s.relays) {
            fds.push_back(r->guest_fd());
            fds.push_back(r->board_fd());
        }
    }
    return fds;
}

auto GuestSidebands::relays() const noexcept -> std::size_t {
    std::size_t n = 0;
    for (const auto& s : _sidebands) {
        n += s.relays.size();
    }
    return n;
}

}  // namespace ak::hull
