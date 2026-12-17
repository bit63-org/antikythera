// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// PacketSocketPort: the edge role's first outside port
// (.kiro/specs/vpc-internet-gateways/ design "Packet I/O", task 6).
//
// AF_PACKET on one netdev with TPACKET_V3 memory-mapped rings: the kernel
// fills receive blocks of many frames and the role walks them without a
// system call per frame; send() copies a frame into the next free slot of
// the transmit ring and flush() hands every queued slot to the kernel in
// one sendto(). It works on any netdev, veth and TAP included, so
// network namespaces, harbor and CI run the production code. XdpPort
// (AF_XDP, task 16) replaces it in production.
//
// With `fanout_group` set the socket joins a PACKET_FANOUT_HASH group, so
// several ports on the same interface (one per data-plane thread) each
// see a flow-consistent share of the frames. The first build runs one
// data-plane thread and one port.
//
// Frames the port itself sent are not delivered back
// (PACKET_IGNORE_OUTGOING), so a port on a loopback-like device does not
// read its own transmissions.
//
// Needs CAP_NET_RAW. Not thread-safe: one port per data-plane thread.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include "oar/net/edge/edge_forwarder.hpp"

namespace ak::oar::net::edge {

struct PacketSocketConfig {
    std::string interface;
    // Receive ring: block_count blocks of block_size bytes (a power-of-two
    // multiple of the page size); a block is handed over when full or
    // after block_timeout_ms.
    std::uint32_t block_size{1U << 20U};
    std::uint32_t block_count{16};
    std::uint32_t block_timeout_ms{1};
    // Transmit ring: tx_frames slots of tx_frame_size bytes, which bounds
    // the largest frame sent (header included).
    std::uint32_t tx_frame_size{1U << 14U};
    std::uint32_t tx_frames{512};
    std::optional<std::uint16_t> fanout_group;
};

struct PacketSocketCounters {
    std::uint64_t rx_frames{0};
    std::uint64_t rx_bytes{0};
    std::uint64_t rx_truncated{0};        // the kernel cut a frame to fit (dropped)
    std::uint64_t rx_checksum_filled{0};  // a local sender's unfinished TCP/UDP checksum, completed
    std::uint64_t tx_frames{0};           // queued into the ring
    std::uint64_t tx_bytes{0};
    std::uint64_t tx_ring_full{0};  // no free slot
    std::uint64_t tx_too_big{0};    // larger than a slot
    std::uint64_t tx_flush_failed{0};
};

class PacketSocketPort final : public OutsidePort {
public:
    static auto create(const PacketSocketConfig& config)
        -> std::expected<std::unique_ptr<PacketSocketPort>, std::string>;

    PacketSocketPort(const PacketSocketPort&) = delete;
    auto operator=(const PacketSocketPort&) -> PacketSocketPort& = delete;
    PacketSocketPort(PacketSocketPort&&) = delete;
    auto operator=(PacketSocketPort&&) -> PacketSocketPort& = delete;
    ~PacketSocketPort() override;

    // Queues the frame into the transmit ring; flush() sends it.
    auto send(std::span<const std::byte> frame) -> bool override;
    // Hands every queued frame to the kernel.
    auto flush() -> void;
    // Calls `handle` for up to `budget` received frames (each valid only
    // during the call, writable so the forwarder can rewrite in place) and
    // returns how many it handled.
    auto receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t;

    [[nodiscard]] auto poll_fd() const noexcept -> int { return _fd; }
    [[nodiscard]] auto mac() const noexcept -> const MacAddress& { return _mac; }
    [[nodiscard]] auto ifindex() const noexcept -> int { return _ifindex; }
    [[nodiscard]] auto counters() const noexcept -> const PacketSocketCounters& {
        return _counters;
    }

private:
    PacketSocketPort() = default;

    int _fd{-1};
    int _ifindex{0};
    MacAddress _mac{};
    std::byte* _rx_ring{nullptr};
    std::byte* _tx_ring{nullptr};
    std::size_t _map_size{0};
    std::uint32_t _block_size{0};
    std::uint32_t _block_count{0};
    std::uint32_t _block{0};  // the receive block being walked
    // Within the current block: frames left and where the next one is.
    std::uint32_t _block_left{0};
    std::size_t _block_offset{0};
    std::uint32_t _tx_frame_size{0};
    std::uint32_t _tx_frames{0};
    std::uint32_t _tx_next{0};
    bool _tx_pending{false};
    PacketSocketCounters _counters{};
};

}  // namespace ak::oar::net::edge
