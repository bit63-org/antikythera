// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/edge_forwarder.hpp"

#include <algorithm>
#include <utility>

namespace ak::oar::net::edge {

namespace {

using proto::EdgeEntry;
using proto::EdgeEntryKind;

constexpr std::size_t eth_size = 14;
constexpr std::size_t max_source_buckets = 65536;

auto v4_key(const Ipv4Address& a) -> EdgeAddress {
    EdgeAddress k{.family = proto::edge_family_ipv4, .address = {}};
    std::ranges::copy(a, k.address.begin());
    return k;
}

auto v6_key(const Ipv6Address& a) -> EdgeAddress {
    return {.family = proto::edge_family_ipv6, .address = a};
}

auto ipv4_of(const proto::Ipv6Address& a) -> Ipv4Address {
    return {a[0], a[1], a[2], a[3]};
}

auto all_zero(std::span<const std::byte> b) -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

auto prefix_match(std::span<const std::byte> address, std::span<const std::byte> prefix,
                  std::size_t length) -> bool {
    for (std::size_t i = 0; i < length; ++i) {
        const auto bit = [i](std::span<const std::byte> x) {
            return (std::to_integer<unsigned>(x[i / 8]) >> (7 - (i % 8))) & 1U;
        };
        if (bit(address) != bit(prefix)) {
            return false;
        }
    }
    return true;
}

auto set_macs(std::span<std::byte> frame, const MacAddress& dst, const MacAddress& src) -> void {
    std::ranges::copy(dst, frame.begin());
    std::ranges::copy(src, frame.begin() + 6);
}

// The port a NAT gateway's block is chosen by: outbound the source port
// (or ICMP echo identifier, or for an error the quoted packet's
// destination port), inbound the destination port (or the identifier, or
// the quoted packet's source port).
auto nat_port(const packet::ParsedPacket& p, bool outbound) -> std::optional<std::uint16_t> {
    if (!p.l4) {
        return std::nullopt;
    }
    if (p.protocol == packet::ipproto_tcp || p.protocol == packet::ipproto_udp) {
        return outbound ? p.l4->src_port : p.l4->dst_port;
    }
    if (p.protocol != packet::ipproto_icmp) {
        return std::nullopt;
    }
    if (p.l4->icmp_type == packet::icmp_echo_request ||
        p.l4->icmp_type == packet::icmp_echo_reply) {
        return p.l4->icmp_id;
    }
    if (!packet::is_icmp_error(p)) {
        return std::nullopt;
    }
    const auto q = packet::parse_quoted(p);
    if (!q || !q->l4) {
        return std::nullopt;
    }
    if (q->protocol == packet::ipproto_tcp || q->protocol == packet::ipproto_udp) {
        // The quoted packet went the other way.
        return outbound ? q->l4->dst_port : q->l4->src_port;
    }
    if (q->protocol == packet::ipproto_icmp) {
        return q->l4->icmp_id;
    }
    return std::nullopt;
}

// Whether `vtep` owns any NAT block of `address` (a later fragment has no
// port to choose one by).
auto owns_any_block(const EdgeState& st, const Ipv4Address& address, const Ipv6Address& vtep)
    -> bool {
    for (std::uint8_t b = 0; b <= proto::max_nat_block; ++b) {
        const auto* e = st.block(address, proto::nat_block_first_port(b));
        if (e != nullptr && e->owner_vtep == vtep) {
            return true;
        }
    }
    return false;
}

}  // namespace

EdgeForwarder::EdgeForwarder(const EdgeTable& table, Underlay& hosts, OutsidePort& outside,
                             EdgeForwarderConfig config)
    : _table(&table), _hosts(&hosts), _outside(&outside), _config(std::move(config)) {}

auto EdgeForwarder::meter(const EdgeAddress& address) const -> const EdgeMeter* {
    const auto it = _meters.find(address);
    return it == _meters.end() ? nullptr : &it->second;
}

auto EdgeForwarder::meter_for(const EdgeAddress& address) -> EdgeMeter* {
    if (const auto it = _meters.find(address); it != _meters.end()) {
        return &it->second;
    }
    if (_meters.size() >= _table->state().capacity()) {
        return nullptr;
    }
    return &_meters[address];
}

auto EdgeForwarder::take(Bucket& b, const RateLimit& limit, EdgeClock::time_point now) -> bool {
    if (limit.rate == 0) {
        return true;
    }
    if (!b.primed) {
        b = Bucket{.tokens = static_cast<double>(limit.burst), .last = now, .primed = true};
    } else if (now > b.last) {
        const std::chrono::duration<double> elapsed = now - b.last;
        b.tokens = std::min(static_cast<double>(limit.burst),
                            b.tokens + (elapsed.count() * static_cast<double>(limit.rate)));
        b.last = now;
    }
    if (b.tokens < 1.0) {
        return false;
    }
    b.tokens -= 1.0;
    return true;
}

auto EdgeForwarder::spoofed(const packet::ParsedPacket& p) const -> bool {
    const auto& st = _table->state();
    if (p.family == packet::IpFamily::ipv4) {
        const auto first = std::to_integer<unsigned>(p.src4[0]);
        const auto second = std::to_integer<unsigned>(p.src4[1]);
        if (first == 0 || first == 127 || first >= 224 || (first == 169 && second == 254) ||
            st.in_pool(v4_key(p.src4))) {
            return true;
        }
        return std::ranges::any_of(_config.bogons4, [&](const Ipv4Prefix& b) {
            return prefix_match(p.src4, b.address, b.length);
        });
    }
    const auto& s = p.src6;
    const auto b0 = std::to_integer<unsigned>(s[0]);
    const auto b1 = std::to_integer<unsigned>(s[1]);
    static constexpr std::array<std::byte, 12> mapped{
        std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},    std::byte{0},
        std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0xFF}, std::byte{0xFF}};
    const bool loopback = all_zero(std::span{s}.first(15)) && s[15] == std::byte{1};
    if (all_zero(s) || loopback || b0 == 0xFF || (b0 == 0xFE && (b1 & 0xC0U) == 0x80U) ||
        std::ranges::equal(std::span{s}.first(12), mapped) || st.in_pool(v6_key(s))) {
        return true;
    }
    return std::ranges::any_of(
        _config.bogons6, [&](const Ipv6Prefix& b) { return prefix_match(s, b.address, b.length); });
}

auto EdgeForwarder::own_address(const packet::ParsedPacket& p) const -> bool {
    if (p.family == packet::IpFamily::ipv4) {
        return p.dst4 == _config.outside4;
    }
    return _config.outside6 && p.dst6 == *_config.outside6;
}

auto EdgeForwarder::send_outside(std::span<const std::byte> frame) -> void {
    if (!_outside->send(frame)) {
        ++_counters.tx_failed;
        return;
    }
    ++_counters.out_packets;
    _counters.out_bytes += frame.size();
}

auto EdgeForwarder::send_host(const Ipv6Address& vtep, std::uint32_t vni, geneve::NicPair nics,
                              std::span<std::byte> frame) -> void {
    set_macs(frame, _config.gateway_mac, _config.gateway_mac);
    _hosts->send(RemoteFrame{.vtep = vtep, .vni = vni, .nics = nics, .frame = frame});
    ++_counters.in_packets;
    _counters.in_bytes += frame.size();
}

auto EdgeForwarder::outbound_too_big(const HostFrame& in, std::span<const std::byte> original,
                                     const packet::ParsedPacket& p, EdgeClock::time_point now)
    -> void {
    ++_counters.edge_drop_too_big;
    if (_source_buckets.size() >= max_source_buckets) {
        _source_buckets.clear();
    }
    if (!take(_source_buckets[in.nics.src.value], _config.icmp_per_source, now)) {
        ++_counters.edge_icmp_rate_limited;
        return;
    }
    const ReplyAddresses macs{.dst_mac = _config.gateway_mac, .src_mac = _config.gateway_mac};
    const auto mtu = static_cast<std::uint32_t>(_config.outside_mtu);
    std::vector<std::byte> reply;
    if (p.family == packet::IpFamily::ipv4) {
        reply = icmp4_error(macs, _config.outside4, original, packet::icmp_destination_unreachable,
                            icmp_code_fragmentation_needed, mtu);
    } else if (_config.outside6) {
        reply =
            icmp6_error(macs, *_config.outside6, original, packet::icmpv6_packet_too_big, 0, mtu);
    }
    if (reply.empty()) {
        return;
    }
    // Back to the sender through the tunnel, from the gateway it sent to.
    ++_counters.edge_ptb_sent;
    send_host(in.peer, in.vni, geneve::NicPair{.src = in.nics.dst, .dst = in.nics.src}, reply);
}

auto EdgeForwarder::from_host(const HostFrame& in, EdgeClock::time_point now) -> void {
    if (in.peer_is_edge) {
        ++_counters.edge_drop_from_edge;
        return;
    }
    const auto& st = _table->state();
    const auto dst_id = in.nics.dst.value;
    const auto igw = st.gateway(in.vni, EdgeEntryKind::internet_gateway);
    const auto eigw = st.gateway(in.vni, EdgeEntryKind::egress_only_gateway);
    const bool via_igw = igw && *igw == dst_id;
    const bool via_eigw = eigw && *eigw == dst_id;
    const auto p = packet::parse(in.frame);
    if (!p) {
        ++_counters.edge_drop_malformed;
        return;
    }
    const bool v4 = p->family == packet::IpFamily::ipv4;
    const bool via_gateway = via_igw || (via_eigw && !v4);  // the egress-only gateway is IPv6 only
    if (!via_gateway) {
        ++_counters.edge_drop_gateway;
        return;
    }

    // The inner source must belong to the frame's source on this peer.
    EdgeAddress public_key{};
    if (v4) {
        const auto* e = st.by_private(in.vni, p->src4);
        if (e == nullptr) {
            ++_counters.edge_drop_no_public;
            return;
        }
        const auto pub4 = ipv4_of(e->public_address);
        bool owned = e->id == in.nics.src.value;
        if (owned && !all_zero(e->owner_vtep)) {
            owned = e->owner_vtep == in.peer;  // a NIC's address
        } else if (owned) {                    // a NAT gateway's address: the port's block decides
            if (p->fragment && !p->first_fragment) {
                owned = owns_any_block(st, pub4, in.peer);
            } else {
                const auto port = nat_port(*p, true);
                const auto* b = port ? st.block(pub4, *port) : nullptr;
                owned = b != nullptr && b->owner_vtep == in.peer && b->id == e->id;
            }
        }
        if (!owned) {
            ++_counters.edge_drop_owner;
            return;
        }
        public_key = v4_key(pub4);
    } else {
        const auto* e = st.address(v6_key(p->src6));
        if (e == nullptr) {
            ++_counters.edge_drop_no_public;
            return;
        }
        if (e->vni != in.vni || e->id != in.nics.src.value || e->owner_vtep != in.peer) {
            ++_counters.edge_drop_owner;
            return;
        }
        public_key = v6_key(p->src6);
    }

    const bool hairpin = st.in_pool(v4 ? v4_key(p->dst4) : v6_key(p->dst6));
    const std::size_t size = p->ip.size();
    bool fragment = false;
    if (!hairpin && size > _config.outside_mtu) {
        if (!v4 || ipv4_dont_fragment(in.frame)) {
            if (auto* m = meter_for(public_key); m != nullptr) {
                ++m->drops_too_big;
            }
            outbound_too_big(in, in.frame, *p, now);
            return;
        }
        fragment = true;
    }
    if (v4) {
        translate_ipv4(in.frame, Side::source, ipv4_of(public_key.address));
    }
    if (auto* m = meter_for(public_key); m != nullptr) {
        ++m->packets_out;
        m->bytes_out += size;
    }
    if (hairpin) {
        ++_counters.edge_hairpin;
        inbound(in.frame, now, true);
        return;
    }
    set_macs(in.frame, _config.next_hop_mac, _config.outside_mac);
    if (!fragment) {
        send_outside(in.frame);
        return;
    }
    const auto pieces = fragment_ipv4(in.frame, _config.outside_mtu);
    if (pieces.empty()) {
        ++_counters.edge_drop_too_big;  // options or headers that cannot be split
        return;
    }
    ++_counters.edge_frag;
    for (const auto& piece : pieces) {
        send_outside(piece);
    }
}

auto EdgeForwarder::from_outside(std::span<std::byte> frame, EdgeClock::time_point now) -> void {
    inbound(frame, now, false);
}

auto EdgeForwarder::from_transit(std::span<std::byte> frame, const geneve::Transit& transit,
                                 EdgeClock::time_point now) -> void {
    const auto p = packet::parse(frame);
    if (!p || frame.size() < eth_size) {
        ++_counters.edge_drop_malformed;
        return;
    }
    // The option names the destination the sender looked up; anything else
    // is not what it forwarded.
    const bool v4 = p->family == packet::IpFamily::ipv4;
    const auto key = v4 ? v4_key(p->dst4) : v6_key(p->dst6);
    if (transit.family != key.family || transit.address != key.address) {
        ++_counters.edge_drop_transit;
        return;
    }
    ++_counters.edge_transit_in;
    inbound(frame, now, false, true);
}

auto EdgeForwarder::set_transit_groups(
    std::uint32_t own_group, std::unordered_map<std::uint32_t, std::vector<Ipv6Address>> live)
    -> void {
    _own_group = own_group;
    _transit = std::move(live);
}

auto EdgeForwarder::forward(std::span<std::byte> frame, const packet::ParsedPacket& p,
                            std::uint32_t group, EdgeClock::time_point now, bool whole) -> void {
    if (group == _own_group) {
        ++_counters.edge_drop_loop;
        return;
    }
    const auto it = _transit.find(group);
    const auto target = it == _transit.end() ? std::nullopt : rendezvous_edge(0, p, it->second);
    if (!target) {
        ++_counters.edge_drop_no_transit;
        return;
    }
    const bool v4 = p.family == packet::IpFamily::ipv4;
    const auto key = v4 ? v4_key(p.dst4) : v6_key(p.dst6);
    const geneve::Transit transit{.family = key.family, .address = key.address};
    // The transit option is four bytes longer than the NIC pair the inner
    // MTU was planned for: fragment or answer here, as inbound() would.
    const std::size_t limit =
        _config.inner_mtu - (geneve::transit_option_size - geneve::nic_pair_option_size);
    if (p.ip.size() > limit) {
        if (!v4 || ipv4_dont_fragment(frame)) {
            ++_counters.edge_drop_too_big;
            if (!take(_outside_bucket, _config.icmp_outside, now)) {
                ++_counters.edge_icmp_rate_limited;
                return;
            }
            const ReplyAddresses outside_macs{.dst_mac = _config.next_hop_mac,
                                              .src_mac = _config.outside_mac};
            const auto mtu = static_cast<std::uint32_t>(limit);
            auto reply = v4                 ? icmp4_error(outside_macs, _config.outside4, frame,
                                                          packet::icmp_destination_unreachable,
                                                          icmp_code_fragmentation_needed, mtu)
                         : _config.outside6 ? icmp6_error(outside_macs, *_config.outside6, frame,
                                                          packet::icmpv6_packet_too_big, 0, mtu)
                                            : std::vector<std::byte>{};
            if (!reply.empty()) {
                ++_counters.edge_ptb_sent;
                send_outside(reply);
            }
            return;
        }
        auto pieces = whole ? std::vector<std::vector<std::byte>>{} : fragment_ipv4(frame, limit);
        if (pieces.empty()) {
            ++_counters.edge_drop_too_big;
            return;
        }
        ++_counters.edge_frag;
        for (const auto& piece : pieces) {
            _hosts->send(RemoteFrame{
                .vtep = *target, .vni = 0, .nics = {}, .frame = piece, .transit = transit});
            ++_counters.edge_forwarded;
        }
        return;
    }
    _hosts->send(
        RemoteFrame{.vtep = *target, .vni = 0, .nics = {}, .frame = frame, .transit = transit});
    ++_counters.edge_forwarded;
}

auto EdgeForwarder::inbound(std::span<std::byte> frame, EdgeClock::time_point now, bool hairpin,
                            bool transit) -> void {
    const auto p = packet::parse(frame);
    if (!p || frame.size() < eth_size) {
        ++_counters.edge_drop_malformed;
        return;
    }
    const bool v4 = p->family == packet::IpFamily::ipv4;
    const ReplyAddresses outside_macs{.dst_mac = _config.next_hop_mac,
                                      .src_mac = _config.outside_mac};
    if (!hairpin) {
        if (spoofed(*p)) {
            ++_counters.edge_drop_spoofed;
            return;
        }
        if (own_address(*p)) {
            const auto reply = echo_reply(frame);
            if (!reply) {
                ++_counters.edge_drop_own;
            } else if (!take(_outside_bucket, _config.icmp_outside, now)) {
                ++_counters.edge_icmp_rate_limited;
            } else {
                ++_counters.edge_echo_replies;
                send_outside(*reply);
            }
            return;
        }
    }

    const auto& st = _table->state();
    const auto key = v4 ? v4_key(p->dst4) : v6_key(p->dst6);
    const auto* e = st.address(key);
    if (e == nullptr) {
        if (const auto group = st.forward(key); group) {
            if (transit) {
                ++_counters.edge_drop_loop;  // never forwarded twice
            } else {
                forward(frame, *p, *group, now);
            }
            return;
        }
        ++_counters.edge_drop_no_entry;
        return;
    }
    auto* m = meter_for(key);
    Ipv6Address vtep = e->owner_vtep;
    if (v4 && all_zero(e->owner_vtep)) {  // a NAT gateway's address: the block's owner
        const auto port = (p->fragment && !p->first_fragment) ? std::nullopt : nat_port(*p, false);
        const auto* b = port ? st.block(p->dst4, *port) : nullptr;
        if (b == nullptr && port) {
            // A block whose owner another edge group serves (task 20).
            if (const auto group = st.forward_block(p->dst4, *port); group) {
                if (transit) {
                    ++_counters.edge_drop_loop;  // never forwarded twice
                } else {
                    forward(frame, *p, *group, now, true);
                }
                return;
            }
        }
        if (b == nullptr || b->id != e->id) {
            ++_counters.edge_drop_no_block;
            if (m != nullptr) {
                ++m->drops_no_block;
            }
            return;
        }
        vtep = b->owner_vtep;
    }
    if (!hairpin && _config.inbound_per_address.rate != 0 &&
        !take(_address_buckets[key], _config.inbound_per_address, now)) {
        ++_counters.edge_drop_rate;
        if (m != nullptr) {
            ++m->drops_rate;
        }
        return;
    }
    auto gateway = st.gateway(e->vni, EdgeEntryKind::internet_gateway);
    if (!gateway && !v4) {
        gateway = st.gateway(e->vni, EdgeEntryKind::egress_only_gateway);
    }
    if (!gateway) {
        ++_counters.edge_drop_gateway;
        return;
    }

    // Too big for the hosts: fragment or answer, quoting what arrived.
    const std::size_t size = p->ip.size();
    const bool fragment = size > _config.inner_mtu;
    if (fragment && (!v4 || ipv4_dont_fragment(frame))) {
        ++_counters.edge_drop_too_big;
        if (m != nullptr) {
            ++m->drops_too_big;
        }
        if (hairpin || !take(_outside_bucket, _config.icmp_outside, now)) {
            return;
        }
        const auto mtu = static_cast<std::uint32_t>(_config.inner_mtu);
        auto reply = v4                 ? icmp4_error(outside_macs, _config.outside4, frame,
                                                      packet::icmp_destination_unreachable,
                                                      icmp_code_fragmentation_needed, mtu)
                     : _config.outside6 ? icmp6_error(outside_macs, *_config.outside6, frame,
                                                      packet::icmpv6_packet_too_big, 0, mtu)
                                        : std::vector<std::byte>{};
        if (!reply.empty()) {
            ++_counters.edge_ptb_sent;
            send_outside(reply);
        }
        return;
    }
    if (!decrement_hop_limit(frame)) {
        ++_counters.edge_drop_ttl;
        if (m != nullptr) {
            ++m->drops_ttl;
        }
        if (hairpin) {
            return;
        }
        if (!take(_outside_bucket, _config.icmp_outside, now)) {
            ++_counters.edge_icmp_rate_limited;
            return;
        }
        auto reply = v4 ? icmp4_error(outside_macs, _config.outside4, frame,
                                      packet::icmp_time_exceeded, icmp_code_ttl_exceeded, 0)
                     : _config.outside6 ? icmp6_error(outside_macs, *_config.outside6, frame,
                                                      packet::icmpv6_time_exceeded, 0, 0)
                                        : std::vector<std::byte>{};
        if (!reply.empty()) {
            ++_counters.edge_time_exceeded_sent;
            send_outside(reply);
        }
        return;
    }
    if (v4) {
        translate_ipv4(frame, Side::destination, ipv4_of(e->private_address));
    }
    if (m != nullptr) {
        ++m->packets_in;
        m->bytes_in += size;
    }
    const geneve::NicPair nics{.src = geneve::NicId{*gateway}, .dst = geneve::NicId{e->id}};
    if (!fragment) {
        send_host(vtep, e->vni, nics, frame);
        return;
    }
    auto pieces = fragment_ipv4(frame, _config.inner_mtu);
    if (pieces.empty()) {
        ++_counters.edge_drop_too_big;
        return;
    }
    ++_counters.edge_frag;
    for (auto& piece : pieces) {
        send_host(vtep, e->vni, nics, piece);
    }
}

}  // namespace ak::oar::net::edge
