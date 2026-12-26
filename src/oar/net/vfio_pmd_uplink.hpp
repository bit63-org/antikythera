// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// VfioPmdUplink: oar-net's uplink on a NIC with a DPDK poll-mode driver
// that runs on vfio-pci alone (Intel X710/E810, ixgbe), the second
// userspace uplink of .kiro/specs/helm-kvm-guests/ (Requirement 6.2-6.3,
// task 8c). It is an edge::FramePort, so UplinkEndpoint runs on it as on
// every other uplink: one receive and one transmit queue, frames copied
// into and out of mbufs, single-segment frames only.
//
// DPDK is a QUIET optional dependency (AK_HAS_DPDK, DEPENDENCIES.md):
// without it every call here refuses, saying so. Its environment (EAL) is
// process-wide and starts once, from init_dpdk(); a port is then opened by
// its DPDK name: the PCI address of a NIC bound to vfio-pci, or a virtual
// device the EAL arguments created (tests use net_ring, which loops each
// frame sent back to the port's receive queue).
//
// A poll-mode port has no fd to wait on: poll_fd() is -1, and the role's
// loop polls the underlay instead of sleeping in poll() (the role is
// pinned to its own CPUs on a kvm host). Which NIC family is driven first
// is open question 1 of the spec; this scaffold is the shape it fills.
//
// Not thread-safe: the role's loop makes every call.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "oar/net/edge/frame_port.hpp"

#ifndef AK_HAS_DPDK
#define AK_HAS_DPDK 0
#endif

namespace ak::oar::net {

inline constexpr bool dpdk_built = AK_HAS_DPDK != 0;

// Starts DPDK's environment with `args` (argv[0] first, as DPDK expects).
// Once per process: a second call fails, as does any call in a build
// without DPDK.
[[nodiscard]] auto init_dpdk(const std::vector<std::string>& args)
    -> std::expected<void, std::string>;

// The EAL arguments ak-oar-net uses for the NIC at `pci`: that device
// only, memory in hugepages without files, notices and worse logged.
[[nodiscard]] auto dpdk_args_for(const std::string& pci) -> std::vector<std::string>;

struct VfioPmdConfig {
    std::string device;             // the DPDK port name: a PCI address or vdev
    std::uint16_t ring_size{1024};  // descriptors per queue
    std::uint32_t mbufs{4095};      // in the port's pool
};

struct VfioPmdCounters {
    std::uint64_t tx{0};
    std::uint64_t tx_dropped{0};  // the NIC's ring was full at flush()
    std::uint64_t tx_no_mbuf{0};
    std::uint64_t tx_too_long{0};
    std::uint64_t rx{0};
    std::uint64_t rx_multi_segment{0};  // dropped: frames are single-segment
};

class VfioPmdUplink final : public edge::FramePort {
public:
    [[nodiscard]] static auto create(const VfioPmdConfig& config)
        -> std::expected<std::unique_ptr<VfioPmdUplink>, std::string>;

    VfioPmdUplink(const VfioPmdUplink&) = delete;
    auto operator=(const VfioPmdUplink&) -> VfioPmdUplink& = delete;
    VfioPmdUplink(VfioPmdUplink&&) = delete;
    auto operator=(VfioPmdUplink&&) -> VfioPmdUplink& = delete;
    // Stops the port and frees its mbufs.
    ~VfioPmdUplink() override;

    // edge::FramePort.
    auto send(std::span<const std::byte> frame) -> bool override;
    auto flush() -> void override;
    auto receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t override;
    [[nodiscard]] auto poll_fd() const noexcept -> int override { return -1; }
    [[nodiscard]] auto mac() const noexcept -> const MacAddress& override { return _mac; }

    [[nodiscard]] auto counters() const noexcept -> const VfioPmdCounters& { return _counters; }
    [[nodiscard]] auto port_id() const noexcept -> std::uint16_t { return _port; }

    struct State;  // the DPDK objects, kept out of this header

private:
    explicit VfioPmdUplink(std::unique_ptr<State> state);

    std::unique_ptr<State> _state;
    std::uint16_t _port{0};
    MacAddress _mac{};
    VfioPmdCounters _counters;
};

}  // namespace ak::oar::net
