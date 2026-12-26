// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// VfioVirtioUplink: oar-net's uplink on a virtio-net NIC it drives itself
// through VFIO (.kiro/specs/helm-kvm-guests/ Requirement 6.2-6.3, task 8b).
// On a kvm host hull has no network stack and no NIC driver: the uplink
// function is bound to vfio-pci, and oar-net owns it from userspace with
// the virtio-net driver hull already uses for its BlueField-2 mailbox, in
// raw mode (whole frames, any ethertype, rings of up to 256 entries).
//
// It is an edge::FramePort, so UplinkEndpoint runs on it exactly as on
// AF_PACKET or AF_XDP: the VTEP address and its neighbor discovery are
// oar-net's, and the NIC carries nothing else. The function can reach only
// the DMA window VfioPciFunction maps for it (rings and buffers), with the
// IOMMU in strict mode as hull configures it.
//
// Used on harbor's kvm mode and on hosts whose NIC is virtio (cloud metal,
// nested runs). Not thread-safe: the role's loop makes every call.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>

#include "hull/pci_function.hpp"
#include "hull/virtio_net_driver.hpp"
#include "oar/net/edge/frame_port.hpp"

namespace ak::oar::net {

class VfioVirtioUplink final : public edge::FramePort {
public:
    // Drives `function`, which the uplink then owns.
    [[nodiscard]] static auto create(std::unique_ptr<hull::HostFunction> function,
                                     hull::VirtioNetRawConfig config = {})
        -> std::expected<std::unique_ptr<VfioVirtioUplink>, std::string>;

    VfioVirtioUplink(const VfioVirtioUplink&) = delete;
    auto operator=(const VfioVirtioUplink&) -> VfioVirtioUplink& = delete;
    VfioVirtioUplink(VfioVirtioUplink&&) = delete;
    auto operator=(VfioVirtioUplink&&) -> VfioVirtioUplink& = delete;
    // The driver resets the function before the function's window goes.
    ~VfioVirtioUplink() override;

    // edge::FramePort.
    auto send(std::span<const std::byte> frame) -> bool override;
    auto flush() -> void override;
    auto receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t override;
    [[nodiscard]] auto poll_fd() const noexcept -> int override;
    [[nodiscard]] auto mac() const noexcept -> const MacAddress& override { return _mac; }

    // False once the function reported DEVICE_NEEDS_RESET or broke a ring:
    // the role then reopens the uplink.
    [[nodiscard]] auto healthy() const noexcept -> bool;
    [[nodiscard]] auto stats() const noexcept -> const hull::VirtioNetStats&;
    [[nodiscard]] auto queue_size() const noexcept -> std::uint16_t;

private:
    VfioVirtioUplink(std::unique_ptr<hull::HostFunction> function,
                     std::unique_ptr<hull::VirtioNetDriver> driver);

    std::unique_ptr<hull::HostFunction> _function;
    std::unique_ptr<hull::VirtioNetDriver> _driver;
    MacAddress _mac{};
};

// Opens the function at PCI address `bdf` (bound to vfio-pci) with a DMA
// window sized for `config`, and drives it.
[[nodiscard]] auto open_vfio_virtio_uplink(const std::string& bdf,
                                           hull::VirtioNetRawConfig config = {})
    -> std::expected<std::unique_ptr<VfioVirtioUplink>, std::string>;

}  // namespace ak::oar::net
