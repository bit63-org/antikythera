// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/host_port_sidebands.hpp"

#include <algorithm>
#include <array>
#include <utility>

#include "helm/sideband_frame.hpp"
#include "hull/storage_relay_host.hpp"
#include "proto/storage_vm_layout.hpp"

namespace ak::hull {

namespace fs = std::filesystem;
namespace sf = helm::sideband_frame;

HostPortSidebands::HostPortSidebands(std::vector<std::uint8_t> numbers, SendToPort send,
                                     std::chrono::milliseconds connect_timeout,
                                     std::chrono::milliseconds retry)
    : _numbers{std::move(numbers)},
      _send{std::move(send)},
      _connect_timeout{connect_timeout},
      _retry{retry} {}

auto HostPortSidebands::from_port(std::span<const std::byte> frame) -> void {
    const auto it = _up.find(sf::frame_slot(frame));
    if (!sf::has_magic(frame) || it == _up.end() || !it->second.link) {
        ++_stats.dropped_port;  // helm says hello again until the VM is up
        return;
    }
    if (!it->second.link->send(frame)) {
        ++_stats.send_failures;
        return;
    }
    ++_stats.to_vm;
}

auto HostPortSidebands::storage_vm_up(std::uint8_t number, const fs::path& vsock) -> void {
    if (std::ranges::find(_numbers, number) == _numbers.end()) {
        return;
    }
    auto& vm = _up[number];
    vm = Vm{.vsock = vsock, .link = nullptr, .next_try = {}};
    connect(number, vm);
}

auto HostPortSidebands::storage_vm_down(std::uint8_t number) -> void {
    _up.erase(number);  // nothing of the old VM's stays joined
}

auto HostPortSidebands::connect(std::uint8_t /*number*/, Vm& vm) -> void {
    vm.next_try = Clock::now() + _retry;
    auto stream = hybrid_vsock_connect(vm.vsock, proto::storage_vm_sideband_port, _connect_timeout);
    if (!stream) {
        ++_stats.connect_failures;  // ak-storage-vm not listening yet
        return;
    }
    // One sideband frame per payload.
    auto link = helm::VsockLink::adopt(stream->release(), sf::max_frame_size);
    if (!link) {
        ++_stats.connect_failures;
        return;
    }
    vm.link = std::move(*link);
    ++_stats.connections;
}

auto HostPortSidebands::step() -> void {
    std::array<std::byte, sf::max_frame_size> buf{};
    for (auto& [number, vm] : _up) {
        if (vm.link && vm.link->closed()) {
            vm.link.reset();
        }
        if (!vm.link) {
            if (Clock::now() >= vm.next_try) {
                connect(number, vm);
            }
            if (!vm.link) {
                continue;
            }
        }
        while (const auto n = vm.link->receive(buf)) {
            const auto frame = std::span{buf}.first(std::min(*n, buf.size()));
            if (*n > buf.size() || !sf::has_magic(frame) || sf::frame_slot(frame) != number) {
                ++_stats.dropped_vm;
                continue;
            }
            if (!_send || !_send(frame)) {
                ++_stats.send_failures;
                continue;
            }
            ++_stats.to_helm;
        }
    }
}

auto HostPortSidebands::fds() const -> std::vector<int> {
    std::vector<int> fds;
    for (const auto& [number, vm] : _up) {
        if (vm.link && vm.link->fd() >= 0) {
            fds.push_back(vm.link->fd());
        }
    }
    return fds;
}

auto HostPortSidebands::connected() const noexcept -> std::size_t {
    return static_cast<std::size_t>(
        std::ranges::count_if(_up, [](const auto& e) { return e.second.link != nullptr; }));
}

}  // namespace ak::hull
