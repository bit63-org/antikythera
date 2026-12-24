// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EdgeForwarder: the edge role's forwarding path
// (.kiro/specs/vpc-internet-gateways/ design "The edge role", "Outbound
// (from a host)", "Inbound (from outside)", task 5).
//
// Stateless by design (Requirement 1.1): every decision depends only on
// the packet, the EdgeTable and whether the tunnel peer is an edge, so any
// edge role can forward any packet of any connection in either direction.
// The only state is meters and rate-limit buckets, which never change a
// forwarding decision other than to drop.
//
// from_host() takes a frame the Vtep decoded and the tunnel authenticated:
//   1. the peer must not be an edge; the NIC-pair destination must be a
//      gateway the table lists for the frame's VNI (edge_drop_gateway);
//   2. the inner source must be owned by the frame's source: IPv4 by
//      (vni, source) to a NIC entry with id == source NIC and owner ==
//      tunnel peer, or to a NAT gateway entry with id == source and the
//      block holding the source port (or ICMP echo identifier, or the
//      quoted packet's) owned by the tunnel peer; IPv6 by address with the
//      same NIC checks (edge_drop_owner; no entry: edge_drop_no_public);
//   3. IPv4 sources are translated to the public address (checksums and
//      ICMP quotes with them);
//   4. a destination inside a public pool turns around inside the role
//      (hairpin) as an inbound packet; otherwise a packet over the outside
//      MTU is fragmented (IPv4 without DF) or answered with fragmentation
//      needed / packet too big from the role's outside address, sent back
//      through the tunnel (rate limited per source); then out the outside
//      port to the next hop.
//
// from_outside() takes a frame from the outside port:
//   1. spoofed sources are dropped (a public pool, unspecified, loopback,
//      multicast, link-local, limited broadcast, an operator bogon);
//      packets for the role's own addresses get echo replies (rate
//      limited) and nothing else;
//   2. the destination is looked up: a NIC entry goes to its owner VTEP
//      and NIC; a NAT gateway entry goes to the owner of the block holding
//      the destination port (edge_drop_no_block without one); nothing is
//      edge_drop_no_entry; then the per-address rate limit;
//   3. IPv4 destinations are translated to the private address, the TTL is
//      lowered (time exceeded at zero, rate limited), and a packet over
//      the inner MTU is fragmented or answered;
//   4. the source ID is the VPC's internet gateway, or for IPv6 its
//      egress-only gateway when it has no internet gateway; the frame
//      goes through the tunnel with both inner MACs the gateway MAC.
//
// Edge groups (fleet-scale-networking task 15, forward mode): an inbound
// packet whose destination has no address entry but a forward entry is
// wrapped whole, VNI 0 with the Geneve transit option naming the
// destination, to an edge role of the owning group, picked by rendezvous
// over that group's live roles (set_transit_groups). from_transit() takes
// such a frame from an edge role and runs it inbound from step 2; a
// forward entry there is a loop and is dropped rather than sent on.
// A NAT gateway address whose hosts span groups (task 20) is forwarded
// by port block: a reply whose port is in no nat_block entry of the
// address but in a forward_block entry goes, the same way, to that
// group, which holds the block's nat_block entry. Such a reply is never
// fragmented here, since the receiving role could not place the later
// fragments: one over the transit limit with DF clear is dropped
// (edge_drop_too_big), with DF set answered as any forward is.
//
// NAT gateway fragments: a later fragment has no port, so outbound it is
// accepted when the tunnel peer owns any block of that address, and
// inbound it is dropped (edge_drop_no_block): the edge keeps no state to
// tie it to its first fragment.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

#include "oar/net/edge/edge_rewrite.hpp"
#include "oar/net/edge/edge_table.hpp"
#include "oar/net/geneve.hpp"
#include "oar/net/vswitch.hpp"

namespace ak::oar::net::edge {

using EdgeClock = std::chrono::steady_clock;

// The outside interface (design "The edge role"): PacketSocketPort first,
// XdpPort later, a fake in tests. Received frames reach from_outside()
// from whoever polls the port.
class OutsidePort {
public:
    OutsidePort() = default;
    OutsidePort(const OutsidePort&) = delete;
    auto operator=(const OutsidePort&) -> OutsidePort& = delete;
    OutsidePort(OutsidePort&&) = delete;
    auto operator=(OutsidePort&&) -> OutsidePort& = delete;
    virtual ~OutsidePort() = default;

    // False if the frame could not be queued.
    virtual auto send(std::span<const std::byte> frame) -> bool = 0;
};

struct Ipv4Prefix {
    Ipv4Address address{};
    std::uint8_t length{0};
};

struct Ipv6Prefix {
    Ipv6Address address{};
    std::uint8_t length{0};
};

// A token bucket: `rate` tokens a second up to `burst`. Rate 0 means
// unlimited.
struct RateLimit {
    std::uint32_t rate{0};
    std::uint32_t burst{0};
};

struct EdgeForwarderConfig {
    Ipv4Address outside4{};               // the role's own outside IPv4 address
    std::optional<Ipv6Address> outside6;  // and IPv6, if it has one
    MacAddress outside_mac{};             // the outside port's MAC
    MacAddress next_hop_mac{};            // where outbound packets go (resolved by the role)
    MacAddress gateway_mac{};             // inner MACs of frames sent to hosts
    std::size_t outside_mtu{1500};        // Requirement 9.1
    std::size_t inner_mtu{8858};          // largest IP packet a host takes (guest MTU)
    std::vector<Ipv4Prefix> bogons4;      // operator bogons (Requirement 8.4)
    std::vector<Ipv6Prefix> bogons6;
    RateLimit inbound_per_address{};    // Requirement 8.5; unlimited by default
    RateLimit icmp_per_source{10, 20};  // fragmentation needed / too big per source NIC
    RateLimit icmp_outside{100, 200};   // echo replies and time exceeded, all together
};

struct EdgeCounters {
    std::uint64_t out_packets{0};  // sent out the outside port (each fragment counted)
    std::uint64_t out_bytes{0};
    std::uint64_t in_packets{0};  // sent to hosts
    std::uint64_t in_bytes{0};
    std::uint64_t edge_drop_from_edge{0};  // a host frame from a peer flagged edge
    std::uint64_t edge_drop_gateway{
        0};  // destination not a gateway of the VNI; inbound: VPC without one
    std::uint64_t edge_drop_malformed{0};  // not a parsable IP packet
    std::uint64_t edge_drop_owner{0};
    std::uint64_t edge_drop_no_public{0};
    std::uint64_t edge_drop_no_entry{0};
    std::uint64_t edge_drop_no_block{0};
    std::uint64_t edge_drop_spoofed{0};
    std::uint64_t edge_drop_own{0};  // for the role's own address, not an echo request
    std::uint64_t edge_drop_rate{0};
    std::uint64_t edge_drop_ttl{0};
    std::uint64_t edge_drop_too_big{0};  // over an MTU and not fragmentable
    std::uint64_t edge_frag{0};          // packets fragmented
    std::uint64_t edge_ptb_sent{0};      // fragmentation needed / packet too big sent
    std::uint64_t edge_time_exceeded_sent{0};
    std::uint64_t edge_echo_replies{0};
    std::uint64_t edge_icmp_rate_limited{0};  // an ICMP reply suppressed by its rate limit
    std::uint64_t edge_hairpin{0};
    std::uint64_t tx_failed{0};  // the outside port refused a frame
    // Forward mode (task 15).
    std::uint64_t edge_forwarded{0};        // inbound sent on to another group's role
    std::uint64_t edge_transit_in{0};       // transit frames taken from another role
    std::uint64_t edge_drop_no_transit{0};  // a forward entry with no live role in its group
    std::uint64_t edge_drop_loop{0};     // forwarded to this role's own group, or forwarded twice
    std::uint64_t edge_drop_transit{0};  // a transit frame not for its named destination
};

// Cumulative per-entry meters (Requirement 10.1), keyed by public address.
struct EdgeMeter {
    std::uint64_t packets_out{0};
    std::uint64_t bytes_out{0};
    std::uint64_t packets_in{0};
    std::uint64_t bytes_in{0};
    std::uint64_t drops_rate{0};
    std::uint64_t drops_ttl{0};
    std::uint64_t drops_too_big{0};
    std::uint64_t drops_no_block{0};
};

// One frame from a host, after Vtep decode and tunnel authentication.
// `frame` is the inner Ethernet frame; the forwarder rewrites it in place.
struct HostFrame {
    Ipv6Address peer{};
    bool peer_is_edge{false};
    std::uint32_t vni{0};
    geneve::NicPair nics{};
    std::span<std::byte> frame;
};

class EdgeForwarder {
public:
    // `table` is read through state() on the calling (data-plane) thread.
    EdgeForwarder(const EdgeTable& table, Underlay& hosts, OutsidePort& outside,
                  EdgeForwarderConfig config);

    auto from_host(const HostFrame& in, EdgeClock::time_point now) -> void;
    auto from_outside(std::span<std::byte> frame, EdgeClock::time_point now) -> void;
    // A transit frame from an edge role of another group (the caller
    // checked the sender is one): `frame` as it arrived outside there.
    auto from_transit(std::span<std::byte> frame, const geneve::Transit& transit,
                      EdgeClock::time_point now) -> void;
    // This role's group (0: none) and the live roles of every group it may
    // forward to, by group; sorted addresses.
    auto set_transit_groups(std::uint32_t own_group,
                            std::unordered_map<std::uint32_t, std::vector<Ipv6Address>> live)
        -> void;
    [[nodiscard]] auto transit_groups() const noexcept
        -> const std::unordered_map<std::uint32_t, std::vector<Ipv6Address>>& {
        return _transit;
    }

    [[nodiscard]] auto counters() const noexcept -> const EdgeCounters& { return _counters; }
    // The meter of `address`, if it has seen traffic.
    [[nodiscard]] auto meter(const EdgeAddress& address) const -> const EdgeMeter*;
    [[nodiscard]] auto meters() const noexcept
        -> const std::unordered_map<EdgeAddress, EdgeMeter, EdgeAddressHash>& {
        return _meters;
    }
    [[nodiscard]] auto config() const noexcept -> const EdgeForwarderConfig& { return _config; }

private:
    struct Bucket {
        double tokens{0};
        EdgeClock::time_point last{};
        bool primed{false};
    };

    auto inbound(std::span<std::byte> frame, EdgeClock::time_point now, bool hairpin,
                 bool transit = false) -> void;
    // `whole`: never fragment (a NAT block's reply, task 20).
    auto forward(std::span<std::byte> frame, const packet::ParsedPacket& p, std::uint32_t group,
                 EdgeClock::time_point now, bool whole = false) -> void;
    auto send_outside(std::span<const std::byte> frame) -> void;
    auto send_host(const Ipv6Address& vtep, std::uint32_t vni, geneve::NicPair nics,
                   std::span<std::byte> frame) -> void;
    auto outbound_too_big(const HostFrame& in, std::span<const std::byte> original,
                          const packet::ParsedPacket& p, EdgeClock::time_point now) -> void;
    auto meter_for(const EdgeAddress& address) -> EdgeMeter*;
    [[nodiscard]] auto spoofed(const packet::ParsedPacket& p) const -> bool;
    [[nodiscard]] auto own_address(const packet::ParsedPacket& p) const -> bool;
    static auto take(Bucket& b, const RateLimit& limit, EdgeClock::time_point now) -> bool;

    const EdgeTable* _table;
    Underlay* _hosts;
    OutsidePort* _outside;
    EdgeForwarderConfig _config;
    EdgeCounters _counters{};
    std::unordered_map<EdgeAddress, EdgeMeter, EdgeAddressHash> _meters;
    std::unordered_map<EdgeAddress, Bucket, EdgeAddressHash> _address_buckets;
    std::unordered_map<std::uint64_t, Bucket> _source_buckets;  // by source NIC or NAT gateway
    Bucket _outside_bucket{};
    std::uint32_t _own_group{0};
    std::unordered_map<std::uint32_t, std::vector<Ipv6Address>> _transit;
};

}  // namespace ak::oar::net::edge
