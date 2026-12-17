// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// XdpEndpoint: the underlay over AF_XDP
// (.kiro/specs/vpc-internet-gateways/ design "Packet I/O", task 16b).
//
// The same job as UdpEndpoint, IPv6/UDP datagrams to and from the VTEP's
// address and the Geneve port, with the role framing them itself: an
// underlay-mode XdpProgram redirects the VTEP's unfragmented UDP to one
// XdpSocket, and send_to() writes Ethernet, IPv6 and UDP headers (UDP
// checksum included, which IPv6 requires) into the socket's TX ring.
//
// The kernel keeps the netdev and the VTEP's address: neighbor discovery,
// routing, fragments and anything else. The endpoint asks the kernel
// over rtnetlink for each destination's next hop on this netdev and that
// neighbor's MAC, caches the answer for `neighbor_ttl`, and sends through
// `fallback` (an ordinary UdpEndpoint bound to the same address) while it
// has none, which also makes the kernel resolve the neighbor. Routes
// through another netdev always use the fallback. `fallback` also
// receives whatever the program passes to the kernel (fragments). A
// datagram larger than the netdev's MTU fails, as UdpEndpoint's do with
// IPV6_DONTFRAG.
//
// Source ports follow UdpEndpoint: `source_port_base + flow_port %
// source_ports`, or the Geneve port with no pool.
//
// Received datagrams are checked (lengths, UDP checksum present and
// right) before they are returned, so the tunnel sees exactly what a
// kernel socket would have given it. Not thread-safe.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "oar/net/udp_endpoint.hpp"
#include "oar/net/xdp.hpp"

namespace ak::oar::net {

struct XdpEndpointConfig {
    std::string interface;
    std::uint32_t queue{0};
    XdpMode mode{XdpMode::automatic};
    Ipv6Address vtep{};
    std::uint16_t port{geneve::udp_port};
    std::uint16_t source_port_base{flow_port_base};
    std::uint16_t source_ports{0};
    std::uint32_t frame_size{4096};
    std::uint32_t frames{4096};
    std::chrono::milliseconds neighbor_ttl{std::chrono::seconds{1}};
    // Fixed next hops by destination, used before asking the kernel (point
    // to point links and tests).
    std::map<Ipv6Address, MacAddress> static_neighbors;
};

struct XdpEndpointCounters {
    std::uint64_t tx_xdp{0};       // framed and queued on the socket
    std::uint64_t tx_fallback{0};  // sent through the fallback socket
    std::uint64_t tx_too_big{0};
    std::uint64_t tx_failed{0};  // no fallback, or the ring and the fallback refused
    std::uint64_t rx_xdp{0};
    std::uint64_t rx_fallback{0};
    std::uint64_t rx_malformed{0};          // lengths or headers wrong
    std::uint64_t rx_checksum{0};           // UDP checksum missing or wrong
    std::uint64_t rx_checksum_finished{0};  // a local sender's partial checksum (copy mode)
    std::uint64_t neighbor_lookups{0};
};

class XdpEndpoint final : public DatagramEndpoint {
public:
    // `fallback` may be null: then destinations without a known neighbor
    // are dropped (counted in tx_failed).
    static auto create(const XdpEndpointConfig& config, std::unique_ptr<UdpEndpoint> fallback)
        -> std::expected<std::unique_ptr<XdpEndpoint>, std::string>;

    XdpEndpoint(const XdpEndpoint&) = delete;
    auto operator=(const XdpEndpoint&) -> XdpEndpoint& = delete;
    XdpEndpoint(XdpEndpoint&&) = delete;
    auto operator=(XdpEndpoint&&) -> XdpEndpoint& = delete;
    ~XdpEndpoint() override;

    auto send_to(const Ipv6Address& dst, std::uint16_t dst_port, std::uint16_t flow_port,
                 std::span<const std::byte> payload) -> bool override;
    auto receive(std::span<std::byte> buffer) -> std::optional<Datagram> override;
    // An epoll set over the socket and the fallback.
    [[nodiscard]] auto poll_fd() const noexcept -> int override { return _epoll; }
    auto flush() -> void override { _socket->flush(); }

    [[nodiscard]] auto counters() const noexcept -> const XdpEndpointCounters& { return _counters; }
    [[nodiscard]] auto socket() noexcept -> XdpSocket& { return *_socket; }
    [[nodiscard]] auto driver_mode() const noexcept -> bool { return _program->driver_mode(); }

private:
    struct Neighbor {
        std::optional<MacAddress> mac;  // none: send through the fallback
        std::chrono::steady_clock::time_point expires;
    };

    XdpEndpoint() = default;
    auto next_hop_mac(const Ipv6Address& dst) -> std::optional<MacAddress>;
    auto ask_kernel(const Ipv6Address& dst) -> std::optional<MacAddress>;

    XdpEndpointConfig _config;
    std::unique_ptr<XdpSocket> _socket;
    std::unique_ptr<XdpProgram> _program;
    std::unique_ptr<UdpEndpoint> _fallback;
    int _epoll{-1};
    int _netlink{-1};
    std::uint32_t _netlink_seq{0};
    std::size_t _mtu{1500};
    std::map<Ipv6Address, Neighbor> _neighbors;
    std::vector<std::byte> _frame;  // send_to's scratch frame
    // receive() takes one frame from the socket into here, then copies.
    XdpEndpointCounters _counters{};
};

}  // namespace ak::oar::net
