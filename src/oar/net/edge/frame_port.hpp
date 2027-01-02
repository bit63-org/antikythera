// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// FramePort: an outside port the edge role polls
// (.kiro/specs/vpc-internet-gateways/ design "Packet I/O"). Two
// implementations: PacketSocketPort (AF_PACKET, TPACKET_V3, task 6) and
// XdpPort (AF_XDP, task 16). The role's loop drives either through this
// interface: send() queues, flush() hands the queue to the kernel,
// receive() walks what arrived, poll_fd() wakes the loop.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>

#include "oar/net/edge/edge_config.hpp"
#include "oar/net/edge/edge_forwarder.hpp"

namespace ak::oar::net::edge {

class FramePort : public OutsidePort {
public:
    // Hands every queued frame to the kernel.
    virtual auto flush() -> void = 0;
    // Calls `handle` for up to `budget` received frames (each valid only
    // during the call, writable so the forwarder can rewrite in place) and
    // returns how many it handled.
    virtual auto receive(std::size_t budget,
                         const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t = 0;
    [[nodiscard]] virtual auto poll_fd() const noexcept -> int = 0;
    [[nodiscard]] virtual auto mac() const noexcept -> const MacAddress& = 0;
};

struct OpenedPort {
    std::unique_ptr<FramePort> port;
    std::string description;  // for the role's log: which port and how
};

// Opens the outside port `io` asks for on `interface` (design "Packet
// I/O"): AF_XDP on `queue` for xdp; AF_PACKET for packet; for automatic,
// AF_XDP when this build has it and it attaches, else AF_PACKET with the
// reason in the description. `take_tagged` has AF_XDP hand the role
// 802.1Q-tagged frames too (XdpPassList::take_tagged); AF_PACKET sees
// every frame anyway.
[[nodiscard]] auto open_frame_port(const std::string& interface, EdgeIo io, std::uint32_t queue,
                                   bool take_tagged = false)
    -> std::expected<OpenedPort, std::string>;

}  // namespace ak::oar::net::edge
