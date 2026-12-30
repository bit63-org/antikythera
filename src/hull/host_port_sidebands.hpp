// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HostPortSidebands: the storage VMs' helm side on a BlueField-2 host
// (.kiro/specs/storage-vm-nvme/ Requirement 19.3, task 19b; design "The
// storage VM on a BlueField-2 server"). helm runs on the card, so each
// storage VM's sideband is helm's authenticated Ethernet sideband
// (helm/sideband_frame.hpp): helm's end on the host port's representor,
// the storage VM's end inside the VM (ak-storage-vm, ak.sideband=ether).
// hull only copies frames between them:
//
//   host port -> VM   a frame with the sideband magic whose slot byte is
//                     a storage VM number in hull.conf goes, as one
//                     VsockLink payload, to that VM's vsock port 2050,
//                     while it is up (anything else is dropped, counted)
//   VM -> host port   each payload from VM n that has the magic and slot
//                     byte n goes out on the host port as it came; any
//                     other is dropped, so one VM cannot speak as another
//
// hull holds no session key: it cannot read a frame or make one either end
// takes. It connects to each VM's port 2050 when the VM comes up, again
// after the connection drops, and closes it when the VM goes down.
//
// Not thread-safe: the agent's loop owns it.

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <vector>

#include "helm/vsock_link.hpp"
#include "hull/storage_vm_host.hpp"

namespace ak::hull {

struct HostPortSidebandStats {
    std::uint64_t connections{0};  // to a storage VM's port 2050
    std::uint64_t connect_failures{0};
    std::uint64_t to_vm{0};          // frames passed host port -> VM
    std::uint64_t to_helm{0};        // frames passed VM -> host port
    std::uint64_t dropped_port{0};   // from the port: no such VM, or it is not up
    std::uint64_t dropped_vm{0};     // from a VM: no magic, or another VM's slot
    std::uint64_t send_failures{0};  // the port or the VM's link refused a frame
};

class HostPortSidebands final : public StorageSidebandEnd {
public:
    // Puts one frame on the host port (EthernetTransport::send_sideband).
    using SendToPort = std::function<bool(std::span<const std::byte>)>;

    // `numbers`: the storage VMs in hull.conf. `connect_timeout` bounds
    // the CONNECT to a VM's port; `retry` spaces reconnects.
    HostPortSidebands(std::vector<std::uint8_t> numbers, SendToPort send,
                      std::chrono::milliseconds connect_timeout = std::chrono::seconds{2},
                      std::chrono::milliseconds retry = std::chrono::milliseconds{500});

    // A frame from the host port that has the sideband magic.
    auto from_port(std::span<const std::byte> frame) -> void;

    // StorageSidebandEnd.
    auto storage_vm_up(std::uint8_t number, const std::filesystem::path& vsock) -> void override;
    auto storage_vm_down(std::uint8_t number) -> void override;
    auto step() -> void override;
    [[nodiscard]] auto fds() const -> std::vector<int> override;

    // VMs with a connection to their port 2050 now.
    [[nodiscard]] auto connected() const noexcept -> std::size_t;
    [[nodiscard]] auto stats() const noexcept -> const HostPortSidebandStats& { return _stats; }

private:
    using Clock = std::chrono::steady_clock;
    struct Vm {
        std::filesystem::path vsock;
        std::unique_ptr<helm::VsockLink> link;  // null: not connected
        Clock::time_point next_try{};
    };

    auto connect(std::uint8_t number, Vm& vm) -> void;

    std::vector<std::uint8_t> _numbers;
    SendToPort _send;
    std::chrono::milliseconds _connect_timeout;
    std::chrono::milliseconds _retry;
    std::map<std::uint8_t, Vm> _up;
    HostPortSidebandStats _stats;
};

}  // namespace ak::hull
