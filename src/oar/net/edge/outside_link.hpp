// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// OutsideLink: the edge role's neighbor layer on the outside LAN
// (.kiro/specs/vpc-internet-gateways/ design "The edge role": next hop
// and on-link responder, task 6).
//
// It sits between the EdgeForwarder and the outside port, as an
// OutsidePort itself:
//
// - send() picks each frame's destination MAC. Routed mode sends
//   everything to the configured next hop; on-link mode sends a
//   destination inside the outside LAN's prefix to that destination and
//   everything else to the next hop. The MAC comes from a neighbor cache
//   filled by ARP (IPv4) and neighbor discovery (IPv6); a frame whose
//   neighbor is not resolved yet is dropped (counted) and a request goes
//   out, at most one per neighbor per retry interval.
// - receive() takes every frame from the port first and consumes ARP and
//   ND. It answers ARP requests and neighbor solicitations for the role's
//   own outside addresses, and in on-link mode for every allocated public
//   address (an address entry of the edge table) whose rendezvous winner
//   among the LAN's live edges is this role. It learns the sender of a
//   reply or of a request aimed at one of its addresses, and the target
//   of an advertisement it asked for, so nobody on the LAN can plant an
//   entry by shouting. Anything else it returns for the forwarder.
// - tick() refreshes the next hops before their entries go stale and
//   forgets neighbors nobody confirmed for the stale interval.
// - set_lan_edges() takes the other live LAN edges (not reported down). When
//   the set changes, the role announces (gratuitous ARP, unsolicited NA
//   with the override flag) every allocated address it gained, so the
//   LAN moves traffic off a dead edge without waiting for caches to age.
//
// Rendezvous: every edge ranks each candidate VTEP (itself and the live
// LAN edges) by SipHash under a fixed, fleet-wide key over (VTEP, family,
// address) and the highest wins, so all edges that agree on the live set
// agree on the owner without talking to each other, and losing one edge
// moves only that edge's addresses.
//
// Every frame from the outside is untrusted: the parsers are bounds
// checked (neighbor.hpp) and a malformed frame is simply not consumed.
// Not thread-safe: the data-plane thread owns it.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <vector>

#include "oar/net/edge/edge_config.hpp"
#include "oar/net/edge/edge_forwarder.hpp"

namespace ak::oar::net::edge {

using LinkClock = std::chrono::steady_clock;

struct OutsideLinkConfig {
    EdgeMode mode{EdgeMode::routed};
    MacAddress mac{};  // the outside port's
    Ipv4Address outside4{};
    std::uint8_t prefix4{24};
    std::optional<Ipv6Address> outside6;
    std::uint8_t prefix6{64};
    Ipv4Address next_hop4{};
    std::optional<Ipv6Address> next_hop6;
    Ipv6Address self_vtep{};  // this role's VTEP, its rendezvous identity
    // False for an IPv6-only link (the kvm underlay, helm-kvm-guests task
    // 8): no IPv4 next hop is asked for and ARP is dropped unanswered.
    bool ipv4{true};
    // A neighbor is re-asked after `reachable`, used until `stale`, then
    // forgotten; requests for one neighbor are at least `retry` apart.
    std::chrono::milliseconds reachable{std::chrono::seconds{30}};
    std::chrono::milliseconds stale{std::chrono::seconds{120}};
    std::chrono::milliseconds retry{std::chrono::seconds{1}};
    std::size_t max_neighbors{4096};
};

// The OutsideLinkConfig an EdgeConfig describes, for the port's MAC and
// this role's VTEP.
[[nodiscard]] auto outside_link_config(const EdgeConfig& config, const MacAddress& mac,
                                       const Ipv6Address& vtep) -> OutsideLinkConfig;

struct OutsideLinkCounters {
    std::uint64_t arp_replies{0};
    std::uint64_t na_replies{0};
    std::uint64_t arp_requests{0};  // sent by us
    std::uint64_t ns_sent{0};
    std::uint64_t gratuitous_arp{0};
    std::uint64_t unsolicited_na{0};
    std::uint64_t learned{0};     // neighbor entries made or refreshed
    std::uint64_t not_owned{0};   // a request for an allocated address another edge wins
    std::uint64_t unresolved{0};  // frames dropped while their neighbor resolves
    std::uint64_t no_route6{0};   // IPv6 frames with no outside IPv6 configured
    std::uint64_t cache_full{0};  // a neighbor not kept because the cache was full
    std::uint64_t forgotten{0};   // neighbors aged out
    std::uint64_t tx_failed{0};   // the port refused a frame
};

class OutsideLink final : public OutsidePort {
public:
    // Whether a public address is allocated (an address entry of the edge
    // table), and every allocated address (for announcements).
    using Allocated = std::function<bool(const EdgeAddress&)>;
    using AllAllocated = std::function<std::vector<EdgeAddress>()>;

    // `port` must outlive the link.
    OutsideLink(OutsidePort& port, OutsideLinkConfig config, Allocated allocated,
                AllAllocated all_allocated, LinkClock::time_point now);

    auto send(std::span<const std::byte> frame) -> bool override;
    // True if the frame was ARP or ND and is consumed.
    auto receive(std::span<const std::byte> frame, LinkClock::time_point now) -> bool;
    auto tick(LinkClock::time_point now) -> void;
    // The other edges on this LAN that are up (any order; this role's own
    // VTEP is ignored).
    auto set_lan_edges(std::vector<Ipv6Address> up, LinkClock::time_point now) -> void;

    // Whether this role wins the rendezvous for `address` among the LAN
    // edges that are up; in on-link mode it answers for the address when
    // it is also allocated.
    [[nodiscard]] auto owns(const EdgeAddress& address) const -> bool;
    // Whether every configured next hop has a MAC.
    [[nodiscard]] auto next_hop_resolved() const -> bool;
    [[nodiscard]] auto neighbor(const EdgeAddress& address) const -> std::optional<MacAddress>;
    [[nodiscard]] auto counters() const noexcept -> const OutsideLinkCounters& { return _counters; }

private:
    struct Neighbor {
        MacAddress mac{};
        LinkClock::time_point confirmed{};
    };

    auto on_arp(std::span<const std::byte> frame) -> bool;
    auto on_ns(std::span<const std::byte> frame) -> bool;
    auto on_na(std::span<const std::byte> frame) -> bool;
    auto learn(const EdgeAddress& address, const MacAddress& mac) -> void;
    auto request(const EdgeAddress& address) -> void;
    auto announce(const EdgeAddress& address) -> void;
    auto put(std::span<const std::byte> frame) -> bool;
    [[nodiscard]] auto answers_for(const EdgeAddress& address) const -> bool;
    [[nodiscard]] auto ours(const EdgeAddress& address) const -> bool;
    [[nodiscard]] auto next_hop_for(const EdgeAddress& dst) const -> std::optional<EdgeAddress>;

    OutsidePort* _port;
    OutsideLinkConfig _config;
    Allocated _allocated;
    AllAllocated _all_allocated;
    LinkClock::time_point _now;
    std::map<EdgeAddress, Neighbor> _neighbors;
    std::map<EdgeAddress, LinkClock::time_point> _asked;  // last request, by target
    std::vector<Ipv6Address> _lan_edges;                  // up, ascending, without self
    OutsideLinkCounters _counters{};
};

}  // namespace ak::oar::net::edge
