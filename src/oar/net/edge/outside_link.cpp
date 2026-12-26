// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/outside_link.hpp"

#include <algorithm>
#include <array>

#include "common/wire.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/siphash.hpp"

namespace ak::oar::net::edge {

namespace {

namespace nb = neighbor;

constexpr std::size_t eth_size = 14;
constexpr std::size_t ipv4_dst_offset = eth_size + 16;
constexpr std::size_t ipv6_src_offset = eth_size + 8;
constexpr std::size_t ipv6_dst_offset = eth_size + 24;
constexpr std::size_t ipv6_next_offset = eth_size + 6;
constexpr std::size_t ipv6_hop_offset = eth_size + 7;
constexpr std::uint8_t nd_option_source = 1;
constexpr std::uint8_t nd_option_target = 2;
constexpr std::uint8_t na_flag_override = 0x20;
constexpr std::size_t nd_option_unit = 8;
// The fleet-wide rendezvous key: every edge must rank the same way.
constexpr SipKey rendezvous_key{0x6f6e'6c69'6e6b'2d72ULL, 0x656e'6465'7a76'6f75ULL};

constexpr MacAddress broadcast_mac{std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF},
                                   std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}};

auto v4_key(std::span<const std::byte> a) -> EdgeAddress {
    EdgeAddress k{.family = proto::edge_family_ipv4, .address = {}};
    std::ranges::copy(a.first(4), k.address.begin());
    return k;
}

auto v6_key(std::span<const std::byte> a) -> EdgeAddress {
    EdgeAddress k{.family = proto::edge_family_ipv6, .address = {}};
    std::ranges::copy(a.first(16), k.address.begin());
    return k;
}

auto in_prefix(std::span<const std::byte> a, std::span<const std::byte> prefix, std::uint8_t length)
    -> bool {
    for (std::size_t bit = 0; bit < length; ++bit) {
        const auto mask = static_cast<unsigned>(0x80U >> (bit % 8));
        if ((std::to_integer<unsigned>(a[bit / 8]) & mask) !=
            (std::to_integer<unsigned>(prefix[bit / 8]) & mask)) {
            return false;
        }
    }
    return true;
}

auto u16_at(std::span<const std::byte> b, std::size_t at) -> std::uint16_t {
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(b[at]) << 8U) |
                                      std::to_integer<unsigned>(b[at + 1]));
}

// Solicited-node multicast (RFC 4291 2.7.1) and its MAC (RFC 2464 7).
auto solicited_node(const Ipv6Address& target) -> Ipv6Address {
    Ipv6Address a{std::byte{0xFF}, std::byte{0x02}};
    a[11] = std::byte{0x01};
    a[12] = std::byte{0xFF};
    a[13] = target[13];
    a[14] = target[14];
    a[15] = target[15];
    return a;
}

auto multicast_mac(const Ipv6Address& group) -> MacAddress {
    return {std::byte{0x33}, std::byte{0x33}, group[12], group[13], group[14], group[15]};
}

auto all_nodes() -> Ipv6Address {
    Ipv6Address a{std::byte{0xFF}, std::byte{0x02}};
    a[15] = std::byte{0x01};
    return a;
}

auto arp_frame(const MacAddress& dst_mac, const MacAddress& src_mac, std::uint16_t op,
               const Ipv4Address& sender, const MacAddress& target_mac, const Ipv4Address& target)
    -> std::vector<std::byte> {
    std::vector<std::byte> f;
    f.reserve(eth_size + nb::arp_size);
    wire::Writer w{f};
    w.bytes(dst_mac);
    w.bytes(src_mac);
    w.be16(nb::ethertype_arp);
    w.be16(1);  // Ethernet
    w.be16(nb::ethertype_ipv4);
    w.u8(6);
    w.u8(4);
    w.be16(op);
    w.bytes(src_mac);
    w.bytes(sender);
    w.bytes(target_mac);
    w.bytes(target);
    return f;
}

// An ND message body after the checksum: flags/reserved u32, target, and
// one link-layer address option.
auto nd_body(std::uint8_t flags, const Ipv6Address& target, std::uint8_t option,
             const MacAddress& mac) -> std::vector<std::byte> {
    std::vector<std::byte> b;
    wire::Writer w{b};
    w.u8(flags);
    w.u8(0);
    w.be16(0);
    w.bytes(target);
    w.u8(option);
    w.u8(1);  // length in units of 8 bytes
    w.bytes(mac);
    return b;
}

}  // namespace

auto outside_link_config(const EdgeConfig& config, const MacAddress& mac, const Ipv6Address& vtep)
    -> OutsideLinkConfig {
    return {.mode = config.mode,
            .mac = mac,
            .outside4 = config.outside4,
            .prefix4 = config.prefix4,
            .outside6 = config.outside6,
            .prefix6 = config.prefix6,
            .next_hop4 = config.next_hop4,
            .next_hop6 = config.next_hop6,
            .self_vtep = vtep};
}

OutsideLink::OutsideLink(OutsidePort& port, OutsideLinkConfig config, Allocated allocated,
                         AllAllocated all_allocated, LinkClock::time_point now)
    : _port{&port},
      _config{std::move(config)},
      _allocated{std::move(allocated)},
      _all_allocated{std::move(all_allocated)},
      _now{now} {}

auto OutsideLink::put(std::span<const std::byte> frame) -> bool {
    if (!_port->send(frame)) {
        ++_counters.tx_failed;
        return false;
    }
    return true;
}

auto OutsideLink::ours(const EdgeAddress& address) const -> bool {
    if (address.family == proto::edge_family_ipv4) {
        return std::ranges::equal(std::span{address.address}.first(4), _config.outside4);
    }
    return _config.outside6 && address.address == *_config.outside6;
}

auto OutsideLink::owns(const EdgeAddress& address) const -> bool {
    const auto rank = [&](const Ipv6Address& vtep) {
        std::array<std::byte, 16 + 1 + 16> b{};
        std::ranges::copy(vtep, b.begin());
        b[16] = std::byte{address.family};
        std::ranges::copy(address.address, b.begin() + 17);
        return siphash24(rendezvous_key, b);
    };
    const auto mine = rank(_config.self_vtep);
    return std::ranges::none_of(_lan_edges, [&](const Ipv6Address& e) {
        const auto theirs = rank(e);
        // Ties (never in practice) go to the lower address.
        return theirs > mine || (theirs == mine && e < _config.self_vtep);
    });
}

auto OutsideLink::answers_for(const EdgeAddress& address) const -> bool {
    if (ours(address)) {
        return true;
    }
    return _config.mode == EdgeMode::on_link && _allocated && _allocated(address) && owns(address);
}

auto OutsideLink::next_hop_for(const EdgeAddress& dst) const -> std::optional<EdgeAddress> {
    if (dst.family == proto::edge_family_ipv4) {
        if (!_config.ipv4) {
            return std::nullopt;
        }
        if (_config.mode == EdgeMode::on_link &&
            in_prefix(dst.address, _config.outside4, _config.prefix4)) {
            return dst;
        }
        return v4_key(_config.next_hop4);
    }
    if (!_config.outside6) {
        return std::nullopt;
    }
    if (_config.mode == EdgeMode::on_link &&
        in_prefix(dst.address, *_config.outside6, _config.prefix6)) {
        return dst;
    }
    if (!_config.next_hop6) {
        return std::nullopt;
    }
    return v6_key(*_config.next_hop6);
}

auto OutsideLink::send(std::span<const std::byte> frame) -> bool {
    if (frame.size() < eth_size) {
        return put(frame);
    }
    const auto type = u16_at(frame, 12);
    std::optional<EdgeAddress> dst;
    if (type == nb::ethertype_ipv4 && frame.size() >= ipv4_dst_offset + 4) {
        dst = v4_key(frame.subspan(ipv4_dst_offset));
    } else if (type == nb::ethertype_ipv6 && frame.size() >= ipv6_dst_offset + 16) {
        dst = v6_key(frame.subspan(ipv6_dst_offset));
    } else {
        return put(frame);  // nothing the forwarder sends, but not ours to judge
    }
    const auto hop = next_hop_for(*dst);
    if (!hop) {
        ++_counters.no_route6;
        return false;
    }
    const auto it = _neighbors.find(*hop);
    if (it == _neighbors.end()) {
        ++_counters.unresolved;
        request(*hop);
        return false;
    }
    std::vector<std::byte> out{frame.begin(), frame.end()};
    std::ranges::copy(it->second.mac, out.begin());
    std::ranges::copy(_config.mac, out.begin() + 6);
    return put(out);
}

auto OutsideLink::receive(std::span<const std::byte> frame, LinkClock::time_point now) -> bool {
    _now = now;
    if (frame.size() < eth_size) {
        return false;
    }
    const auto type = u16_at(frame, 12);
    if (type == nb::ethertype_arp) {
        if (_config.ipv4) {
            on_arp(frame);
        }
        return true;  // ARP is never the forwarder's
    }
    if (type == nb::ethertype_ipv6 && frame.size() >= eth_size + nb::ipv6_header_size + 4 &&
        std::to_integer<std::uint8_t>(frame[ipv6_next_offset]) == nb::ipproto_icmpv6) {
        const auto icmp_type =
            std::to_integer<std::uint8_t>(frame[eth_size + nb::ipv6_header_size]);
        if (icmp_type == nb::icmpv6_neighbor_solicitation) {
            on_ns(frame);
            return true;
        }
        if (icmp_type == nb::icmpv6_neighbor_advertisement) {
            on_na(frame);
            return true;
        }
    }
    return false;
}

auto OutsideLink::on_arp(std::span<const std::byte> frame) -> bool {
    auto arp = nb::parse_arp(frame);
    if (!arp) {
        return false;
    }
    const auto sender = v4_key(arp->sender_ip);
    const auto target = v4_key(arp->target_ip);
    const bool sender_on_lan =
        in_prefix(arp->sender_ip, _config.outside4, _config.prefix4) && !ours(sender);
    if (arp->op == nb::arp_op_reply) {
        // A reply to us, or one we asked for.
        if (sender_on_lan && (ours(target) || _asked.contains(sender))) {
            learn(sender, arp->sender_mac);
        }
        return true;
    }
    // A request: learn the asker if it asks for one of ours, then answer.
    if (!answers_for(target)) {
        if (_config.mode == EdgeMode::on_link && _allocated && _allocated(target)) {
            ++_counters.not_owned;
        }
        // Refresh an entry we hold already (RFC 826's merge), never add one.
        if (sender_on_lan && _neighbors.contains(sender)) {
            learn(sender, arp->sender_mac);
        }
        return true;
    }
    if (sender_on_lan) {
        learn(sender, arp->sender_mac);
    }
    if (put(nb::build_arp_reply(*arp, _config.mac))) {
        ++_counters.arp_replies;
    }
    return true;
}

auto OutsideLink::on_ns(std::span<const std::byte> frame) -> bool {
    auto ns = nb::parse_neighbor_solicitation(frame);
    if (!ns || !_config.outside6) {
        return false;
    }
    const auto target = v6_key(ns->target_ip);
    const bool dad =
        std::ranges::all_of(ns->source_ip, [](std::byte b) { return b == std::byte{0}; });
    if (!answers_for(target)) {
        if (_config.mode == EdgeMode::on_link && _allocated && _allocated(target)) {
            ++_counters.not_owned;
        }
        return true;
    }
    if (dad) {
        return true;  // someone probing an address we hold; RFC 4862 has us defend only on use
    }
    const auto source = v6_key(ns->source_ip);
    if (in_prefix(ns->source_ip, *_config.outside6, _config.prefix6) && !ours(source)) {
        learn(source, ns->sender_mac);
    }
    if (put(nb::build_neighbor_advertisement(*ns, _config.mac, false))) {
        ++_counters.na_replies;
    }
    return true;
}

auto OutsideLink::on_na(std::span<const std::byte> frame) -> bool {
    // IPv6 with no extension headers, hop limit 255, ICMPv6 type 136 code
    // 0, a valid checksum, the target, then options.
    constexpr std::size_t icmp = eth_size + nb::ipv6_header_size;
    if (frame.size() < icmp + nb::nd_message_size ||
        std::to_integer<std::uint8_t>(frame[ipv6_hop_offset]) != nb::nd_hop_limit ||
        std::to_integer<std::uint8_t>(frame[icmp + 1]) != 0 || !_config.outside6) {
        return false;
    }
    const std::size_t payload = u16_at(frame, eth_size + 4);
    if (payload < nb::nd_message_size || icmp + payload > frame.size()) {
        return false;
    }
    const auto message = frame.subspan(icmp, payload);
    Ipv6Address src{};
    Ipv6Address dst{};
    std::ranges::copy(frame.subspan(ipv6_src_offset, 16), src.begin());
    std::ranges::copy(frame.subspan(ipv6_dst_offset, 16), dst.begin());
    if (nb::icmpv6_checksum(src, dst, message) != 0) {
        return false;
    }
    Ipv6Address target_ip{};
    std::ranges::copy(message.subspan(8, 16), target_ip.begin());
    std::optional<MacAddress> mac;
    for (std::size_t at = nb::nd_message_size; at + 2 <= message.size();) {
        const auto kind = std::to_integer<std::uint8_t>(message[at]);
        const std::size_t len = std::to_integer<std::size_t>(message[at + 1]) * nd_option_unit;
        if (len == 0 || at + len > message.size()) {
            return false;
        }
        if (kind == nd_option_target && len >= 2 + 6) {
            MacAddress m{};
            std::ranges::copy(message.subspan(at + 2, 6), m.begin());
            mac = m;
        }
        at += len;
    }
    const auto target = v6_key(target_ip);
    if (mac && !ours(target) && in_prefix(target_ip, *_config.outside6, _config.prefix6) &&
        (_asked.contains(target) || _neighbors.contains(target))) {
        learn(target, *mac);
    }
    return true;
}

auto OutsideLink::learn(const EdgeAddress& address, const MacAddress& mac) -> void {
    if ((std::to_integer<unsigned>(mac[0]) & 1U) != 0 || mac == MacAddress{} ||
        mac == _config.mac) {
        // A multicast or zero MAC is nobody's, and ours would send frames
        // back to ourselves.
        return;
    }
    auto it = _neighbors.find(address);
    if (it == _neighbors.end()) {
        if (_neighbors.size() >= _config.max_neighbors) {
            ++_counters.cache_full;
            return;
        }
        it = _neighbors.emplace(address, Neighbor{}).first;
    }
    it->second = {.mac = mac, .confirmed = _now};
    _asked.erase(address);
    ++_counters.learned;
}

auto OutsideLink::request(const EdgeAddress& address) -> void {
    const auto it = _asked.find(address);
    if (it != _asked.end() && _now - it->second < _config.retry) {
        return;
    }
    if (_asked.size() >= _config.max_neighbors && it == _asked.end()) {
        ++_counters.cache_full;
        return;
    }
    _asked[address] = _now;
    if (address.family == proto::edge_family_ipv4) {
        Ipv4Address target{};
        std::ranges::copy(std::span{address.address}.first(4), target.begin());
        if (put(arp_frame(broadcast_mac, _config.mac, nb::arp_op_request, _config.outside4,
                          MacAddress{}, target))) {
            ++_counters.arp_requests;
        }
        return;
    }
    if (!_config.outside6) {
        return;
    }
    const auto group = solicited_node(address.address);
    auto frame = packet::build_icmpv6(multicast_mac(group), _config.mac, *_config.outside6, group,
                                      nb::icmpv6_neighbor_solicitation, 0,
                                      nd_body(0, address.address, nd_option_source, _config.mac),
                                      nb::nd_hop_limit);
    if (put(frame)) {
        ++_counters.ns_sent;
    }
}

auto OutsideLink::announce(const EdgeAddress& address) -> void {
    if (address.family == proto::edge_family_ipv4) {
        Ipv4Address a{};
        std::ranges::copy(std::span{address.address}.first(4), a.begin());
        if (put(arp_frame(broadcast_mac, _config.mac, nb::arp_op_request, a, MacAddress{}, a))) {
            ++_counters.gratuitous_arp;
        }
        return;
    }
    if (!_config.outside6) {
        return;
    }
    const auto group = all_nodes();
    auto frame = packet::build_icmpv6(
        multicast_mac(group), _config.mac, *_config.outside6, group,
        nb::icmpv6_neighbor_advertisement, 0,
        nd_body(na_flag_override, address.address, nd_option_target, _config.mac),
        nb::nd_hop_limit);
    if (put(frame)) {
        ++_counters.unsolicited_na;
    }
}

auto OutsideLink::tick(LinkClock::time_point now) -> void {
    _now = now;
    for (auto it = _neighbors.begin(); it != _neighbors.end();) {
        if (now - it->second.confirmed >= _config.stale) {
            it = _neighbors.erase(it);
            ++_counters.forgotten;
        } else {
            ++it;
        }
    }
    for (auto it = _asked.begin(); it != _asked.end();) {
        it = now - it->second >= _config.stale ? _asked.erase(it) : std::next(it);
    }
    // Keep the next hops fresh: ask again once an entry passes reachable
    // (or was never there), so it never goes stale while in use.
    std::vector<EdgeAddress> hops;
    if (_config.ipv4) {
        hops.push_back(v4_key(_config.next_hop4));
    }
    if (_config.outside6 && _config.next_hop6) {
        hops.push_back(v6_key(*_config.next_hop6));
    }
    for (const auto& h : hops) {
        const auto it = _neighbors.find(h);
        if (it == _neighbors.end() || now - it->second.confirmed >= _config.reachable) {
            request(h);
        }
    }
}

auto OutsideLink::set_lan_edges(std::vector<Ipv6Address> up, LinkClock::time_point now) -> void {
    _now = now;
    std::erase(up, _config.self_vtep);
    std::ranges::sort(up);
    const auto dup = std::ranges::unique(up);
    up.erase(dup.begin(), dup.end());
    if (up == _lan_edges) {
        return;
    }
    if (_config.mode != EdgeMode::on_link || !_all_allocated) {
        _lan_edges = std::move(up);
        return;
    }
    const auto all = _all_allocated();
    std::vector<EdgeAddress> before;
    for (const auto& a : all) {
        if (owns(a)) {
            before.push_back(a);
        }
    }
    std::ranges::sort(before);
    _lan_edges = std::move(up);
    for (const auto& a : all) {
        if (owns(a) && !std::ranges::binary_search(before, a)) {
            announce(a);
        }
    }
}

auto OutsideLink::next_hop_resolved() const -> bool {
    if (_config.ipv4 && !_neighbors.contains(v4_key(_config.next_hop4))) {
        return false;
    }
    return !_config.outside6 || !_config.next_hop6 ||
           _neighbors.contains(v6_key(*_config.next_hop6));
}

auto OutsideLink::neighbor(const EdgeAddress& address) const -> std::optional<MacAddress> {
    const auto it = _neighbors.find(address);
    if (it == _neighbors.end()) {
        return std::nullopt;
    }
    return it->second.mac;
}

}  // namespace ak::oar::net::edge
