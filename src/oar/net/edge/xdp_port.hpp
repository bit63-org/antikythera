// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// XdpPort: the edge role's AF_XDP outside port
// (.kiro/specs/vpc-internet-gateways/ design "Packet I/O", task 16).
//
// One XdpSocket on one queue of the outside netdev, fed by an
// outside-mode XdpProgram: frames for the netdev's own addresses stay
// with the kernel (management, ARP and neighbor discovery for them), all
// other IPv4, IPv6 and ARP frames come to the role. The program is
// attached for the port's lifetime and detached when it goes, which hands
// every frame back to the kernel.
//
// The first build runs one data-plane thread, so one queue: a multi-queue
// NIC should be set to one combined channel (`ethtool -L DEV combined 1`)
// or have the role's traffic steered to the queue; frames that land on a
// queue without a socket are passed to the kernel, not lost silently.
//
// Built with AK_HAS_XDP only; create() fails otherwise and the role falls
// back to PacketSocketPort.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include "oar/net/edge/frame_port.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/xdp.hpp"

namespace ak::oar::net::edge {

struct XdpPortConfig {
    std::string interface;
    std::uint32_t queue{0};
    XdpMode mode{XdpMode::automatic};
    std::uint32_t frame_size{4096};
    std::uint32_t frames{4096};
    // What the kernel keeps; the netdev's own addresses when unset.
    std::optional<XdpPassList> pass;
    // 802.1Q-tagged frames to the role too (XdpPassList::take_tagged),
    // whichever pass list applies.
    bool take_tagged{false};
};

class XdpPort final : public FramePort {
public:
    static auto create(const XdpPortConfig& config)
        -> std::expected<std::unique_ptr<XdpPort>, std::string>;

    auto send(std::span<const std::byte> frame) -> bool override { return _socket->send(frame); }
    auto flush() -> void override { _socket->flush(); }
    auto receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t override {
        if (_socket->zero_copy()) {
            return _socket->receive(budget, handle);
        }
        // Copy mode can be a veth or bridge carrying a local sender's
        // frames, whose TCP/UDP checksum the "NIC" was to finish; finish it
        // before the forwarder updates it incrementally.
        return _socket->receive(budget, [&](std::span<std::byte> frame) {
            if (packet::finish_partial_checksum(frame)) {
                ++_checksums_finished;
            }
            handle(frame);
        });
    }
    [[nodiscard]] auto poll_fd() const noexcept -> int override { return _socket->fd(); }
    [[nodiscard]] auto mac() const noexcept -> const MacAddress& override { return _socket->mac(); }

    [[nodiscard]] auto zero_copy() const noexcept -> bool { return _socket->zero_copy(); }
    [[nodiscard]] auto driver_mode() const noexcept -> bool { return _program->driver_mode(); }
    [[nodiscard]] auto counters() -> const XdpCounters& { return _socket->counters(); }
    [[nodiscard]] auto checksums_finished() const noexcept -> std::uint64_t {
        return _checksums_finished;
    }

private:
    XdpPort() = default;

    std::uint64_t _checksums_finished{0};

    // The program goes first (detached before the socket closes).
    std::unique_ptr<XdpSocket> _socket;
    std::unique_ptr<XdpProgram> _program;
};

}  // namespace ak::oar::net::edge
