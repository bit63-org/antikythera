// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/nat_engine.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <limits>

#include "oar/net/edge/edge_rewrite.hpp"

namespace ak::oar::net::nat {

namespace {

namespace pk = packet;
namespace sec = security;

constexpr std::uint32_t max_gateway_indexes = std::numeric_limits<std::uint16_t>::max() + 1U;

auto to_v6(const Ipv4Address& a) -> Ipv6Address {
    Ipv6Address out{};
    std::ranges::copy(a, out.begin());
    return out;
}

auto to_v4(const Ipv6Address& a) -> Ipv4Address {
    Ipv4Address out{};
    std::copy_n(a.begin(), 4, out.begin());
    return out;
}

auto is_echo(const pk::L4Header& h, std::uint8_t type) -> bool {
    return h.icmp_type == type;
}

// The forward key of a packet the NIC (local index `nic`) sends: its own
// address and port, the remote's. ICMP echo: the identifier, remote port 0.
auto forward_key(std::uint16_t nic, const pk::ParsedPacket& p) -> sec::FlowKey {
    const bool echo = p.protocol == pk::ipproto_icmp;
    return sec::FlowKey{.nic = nic,
                        .family = pk::IpFamily::ipv4,
                        .protocol = p.protocol,
                        .local = to_v6(p.src4),
                        .remote = to_v6(p.dst4),
                        .local_port = echo ? p.l4->icmp_id : p.l4->src_port,
                        .remote_port = echo ? std::uint16_t{0} : p.l4->dst_port,
                        .kind = sec::FlowKind::nat};
}

// The reverse key of a packet arriving from the remote for the NAT
// address and port (gateway index `gateway`).
auto reverse_key(std::uint16_t gateway, const pk::ParsedPacket& p) -> sec::FlowKey {
    const bool echo = p.protocol == pk::ipproto_icmp;
    return sec::FlowKey{.nic = gateway,
                        .family = pk::IpFamily::ipv4,
                        .protocol = p.protocol,
                        .local = to_v6(p.dst4),
                        .remote = to_v6(p.src4),
                        .local_port = echo ? p.l4->icmp_id : p.l4->dst_port,
                        .remote_port = echo ? std::uint16_t{0} : p.l4->src_port,
                        .kind = sec::FlowKind::nat_reverse};
}

// Whether `p` carries what a NAT flow keys on: TCP or UDP with ports, or
// an ICMP echo of `echo_type` with its identifier.
auto translatable(const pk::ParsedPacket& p, std::uint8_t echo_type) -> bool {
    if (!p.l4) {
        return false;
    }
    if (p.protocol == pk::ipproto_tcp || p.protocol == pk::ipproto_udp) {
        return true;
    }
    return p.protocol == pk::ipproto_icmp && is_echo(*p.l4, echo_type) &&
           p.l4_data.size() >= pk::icmp_header_size + 2;
}

}  // namespace

auto to_string(NatDrop d) noexcept -> const char* {
    switch (d) {
        case NatDrop::no_gateway:
            return "no_gateway";
        case NatDrop::protocol:
            return "protocol";
        case NatDrop::ports:
            return "ports";
        case NatDrop::no_flow:
            return "no_flow";
        case NatDrop::flow_limit:
            return "flow_limit";
        case NatDrop::flow_budget:
            return "flow_budget";
    }
    return "unknown";
}

auto NatEngine::FragmentHash::operator()(const FragmentKey& k) const noexcept -> std::size_t {
    std::size_t h = std::hash<std::uint64_t>{}((std::uint64_t{k.owner} << 40U) |
                                               (std::uint64_t{k.inbound} << 32U) | k.id);
    const auto mix = [&h](std::uint64_t v) {
        h ^= std::hash<std::uint64_t>{}(v) + 0x9E37'79B9'7F4A'7C15ULL + (h << 6U) + (h >> 2U);
    };
    std::uint64_t addrs = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        addrs = (addrs << 8U) | std::to_integer<std::uint64_t>(k.src[i]);
    }
    for (std::size_t i = 0; i < 4; ++i) {
        addrs = (addrs << 8U) | std::to_integer<std::uint64_t>(k.dst[i]);
    }
    mix(addrs);
    mix(k.protocol);
    return h;
}

NatEngine::NatEngine(security::SecurityEngine& engine, std::uint64_t seed)
    : _engine(&engine), _rng(seed == 0 ? 0x9E37'79B9'7F4A'7C15ULL : seed) {
    _engine->flow_table().set_alias_freed(
        [this](const sec::FlowKey& key, const sec::FlowKey& alias) { freed(key, alias); });
}

NatEngine::~NatEngine() {
    _engine->flow_table().set_alias_freed({});
}

auto NatEngine::next_random() -> std::uint64_t {
    // xorshift64*: only spreads ports, so it need not be unpredictable
    // beyond its random seed.
    _rng ^= _rng >> 12U;
    _rng ^= _rng << 25U;
    _rng ^= _rng >> 27U;
    return _rng * 0x2545'F491'4F6C'DD1DULL;
}

auto NatEngine::gateway(std::uint64_t id) const -> const NatGateway* {
    const auto it = _gateways.find(id);
    return it == _gateways.end() ? nullptr : &it->second.spec;
}

auto NatEngine::find(std::uint64_t id, std::uint32_t vni) -> GatewayState* {
    const auto it = _gateways.find(id);
    return it == _gateways.end() || it->second.vni != vni ? nullptr : &it->second;
}

auto NatEngine::drop_gateway(std::uint64_t id) -> void {
    const auto it = _gateways.find(id);
    if (it == _gateways.end()) {
        return;
    }
    const std::uint16_t index = it->second.index;
    _engine->flow_table().flush_if([index](const sec::FlowInfo& f) {
        return f.alias && f.alias->kind == sec::FlowKind::nat_reverse && f.alias->nic == index;
    });
    std::erase_if(_fragments,
                  [index](const auto& e) { return e.first.inbound && e.first.owner == index; });
    _by_index.erase(index);
    _free_indexes.push_back(index);
    _gateways.erase(it);
}

auto NatEngine::set_gateways(std::uint32_t vni, std::span<const NatGateway> gateways) -> void {
    // Gone, or moved to another VNI: every flow goes.
    std::vector<std::uint64_t> gone;
    for (const auto& [id, g] : _gateways) {
        const bool listed =
            std::ranges::any_of(gateways, [&](const NatGateway& n) { return n.id == id; });
        if ((g.vni == vni && !listed) || (g.vni != vni && listed)) {
            gone.push_back(id);
        }
    }
    for (const std::uint64_t id : gone) {
        drop_gateway(id);
    }
    for (const NatGateway& spec : gateways) {
        std::vector<Owned> owned;
        for (const NatBlock& b : spec.blocks) {
            if (b.address_index < spec.addresses.size() && b.block <= max_block) {
                owned.push_back({.address = spec.addresses[b.address_index],
                                 .first = block_first_port(b.block)});
            }
        }
        auto it = _gateways.find(spec.id);
        if (it == _gateways.end()) {
            std::uint16_t index = 0;
            if (!_free_indexes.empty()) {
                index = _free_indexes.back();
                _free_indexes.pop_back();
            } else if (_next_index < max_gateway_indexes) {
                index = static_cast<std::uint16_t>(_next_index++);
            } else {
                continue;  // more gateways than reverse keys can name: none of its traffic passes
            }
            it = _gateways.emplace(spec.id, GatewayState{}).first;
            it->second.vni = vni;
            it->second.index = index;
            _by_index.insert_or_assign(index, spec.id);
        } else {
            // Blocks taken away lose their flows.
            GatewayState& g = it->second;
            std::vector<Owned> lost;
            for (const Owned& o : g.owned) {
                if (std::ranges::none_of(owned, [&](const Owned& n) {
                        return n.address == o.address && n.first == o.first;
                    })) {
                    lost.push_back(o);
                }
            }
            if (!lost.empty()) {
                const std::uint16_t index = g.index;
                _engine->flow_table().flush_if([&](const sec::FlowInfo& f) {
                    if (!f.alias || f.alias->kind != sec::FlowKind::nat_reverse ||
                        f.alias->nic != index) {
                        return false;
                    }
                    const Ipv4Address a = to_v4(f.alias->local);
                    const std::uint16_t port = f.alias->local_port;
                    return std::ranges::any_of(lost, [&](const Owned& o) {
                        return o.address == a && port >= o.first &&
                               static_cast<std::uint32_t>(port - o.first) < block_ports;
                    });
                });
            }
        }
        it->second.spec = spec;
        it->second.owned = std::move(owned);
    }
}

auto NatEngine::choose_port(const GatewayState& g, const sec::FlowKey& reverse, Seconds now)
    -> std::optional<std::pair<Ipv4Address, std::uint16_t>> {
    if (g.owned.empty()) {
        return std::nullopt;
    }
    const sec::FlowTable& table = _engine->flow_table();
    sec::FlowKey k = reverse;
    const auto free = [&](const Owned& o, std::uint16_t port) {
        k.local = to_v6(o.address);
        k.local_port = port;
        return !table.contains(k, now);
    };
    for (std::size_t i = 0; i < port_probes; ++i) {
        const std::uint64_t r = next_random();
        const Owned& o = g.owned[r % g.owned.size()];
        const auto port = static_cast<std::uint16_t>(o.first + ((r >> 32U) % block_ports));
        if (free(o, port)) {
            return std::pair{o.address, port};
        }
    }
    const std::size_t total = g.owned.size() * block_ports;
    const std::size_t start = next_random() % total;
    for (std::size_t n = 0; n < total; ++n) {
        const std::size_t at = (start + n) % total;
        const Owned& o = g.owned[at / block_ports];
        const auto port = static_cast<std::uint16_t>(o.first + (at % block_ports));
        if (free(o, port)) {
            return std::pair{o.address, port};
        }
    }
    return std::nullopt;
}

auto NatEngine::freed(const sec::FlowKey& /*key*/, const sec::FlowKey& alias) -> void {
    if (alias.kind != sec::FlowKind::nat_reverse) {
        return;
    }
    const auto id = _by_index.find(alias.nic);
    if (id == _by_index.end()) {
        return;
    }
    GatewayState& g = _gateways.at(id->second);
    if (g.flows > 0) {
        --g.flows;
    }
    const Destination d{
        .protocol = alias.protocol, .remote = to_v4(alias.remote), .port = alias.remote_port};
    if (const auto it = g.destinations.find(d); it != g.destinations.end()) {
        if (--it->second == 0) {
            g.destinations.erase(it);
        }
    }
}

auto NatEngine::note_fragment(const FragmentKey& key, const FragmentValue& value) -> void {
    while (!_fragment_order.empty() &&
           (_fragments.size() >= max_fragments ||
            _fragment_order.front().second + fragment_timeout <= value.expires)) {
        // Entries are noted with expires = now + timeout, so an entry older
        // than one timeout before this one has expired.
        const auto& [old, noted] = _fragment_order.front();
        if (const auto it = _fragments.find(old);
            it != _fragments.end() && it->second.expires == noted) {
            _fragments.erase(it);
        }
        _fragment_order.pop_front();
    }
    // A record noted again ages from now: its older order entry no longer
    // matches its expiry, so popping it later leaves the record alone.
    _fragments.insert_or_assign(key, value);
    _fragment_order.emplace_back(key, value.expires);
}

auto NatEngine::fragment(const FragmentKey& key, Seconds now) -> std::optional<FragmentValue> {
    const auto it = _fragments.find(key);
    if (it == _fragments.end() || it->second.expires <= now) {
        return std::nullopt;
    }
    return it->second;
}

auto NatEngine::outbound(std::uint64_t nic, std::uint32_t vni, std::uint64_t gateway,
                         std::span<std::byte> frame, const pk::ParsedPacket& p, Seconds now)
    -> std::expected<void, NatDrop> {
    GatewayState* const g = find(gateway, vni);
    if (g == nullptr) {
        return std::unexpected(NatDrop::no_gateway);
    }
    if (p.family != pk::IpFamily::ipv4) {
        ++g->drop_protocol;
        return std::unexpected(NatDrop::protocol);
    }
    const auto index = _engine->local_index(nic);
    if (!index) {
        return std::unexpected(NatDrop::no_flow);
    }
    sec::FlowTable& table = _engine->flow_table();

    // A later fragment follows its first.
    if (p.fragment && !p.first_fragment) {
        const auto f = fragment({.owner = *index,
                                 .inbound = false,
                                 .protocol = p.protocol,
                                 .src = p.src4,
                                 .dst = p.dst4,
                                 .id = p.fragment_id},
                                now);
        if (!f) {
            return std::unexpected(NatDrop::no_flow);
        }
        static_cast<void>(edge::translate_ipv4(frame, edge::Side::source, f->to));
        return {};
    }

    // An error a guest sends about a reply it received: the quoted reply
    // names the flow, from the remote to the NIC.
    if (pk::is_icmp_error(p)) {
        const auto q = pk::parse_quoted(p);
        if (!q || q->family != pk::IpFamily::ipv4 || !translatable(*q, pk::icmp_echo_reply) ||
            q->dst4 != p.src4) {
            return std::unexpected(NatDrop::no_flow);
        }
        const bool echo = q->protocol == pk::ipproto_icmp;
        const sec::FlowKey key{.nic = *index,
                               .family = pk::IpFamily::ipv4,
                               .protocol = q->protocol,
                               .local = to_v6(q->dst4),
                               .remote = to_v6(q->src4),
                               .local_port = echo ? q->l4->icmp_id : q->l4->dst_port,
                               .remote_port = echo ? std::uint16_t{0} : q->l4->src_port,
                               .kind = sec::FlowKind::nat};
        const auto info = table.find_info(key, now);
        if (!info || !info->alias || info->alias->nic != g->index) {
            return std::unexpected(NatDrop::no_flow);
        }
        static_cast<void>(edge::translate_ipv4_endpoint(
            frame, edge::Side::source, to_v4(info->alias->local), info->alias->local_port));
        return {};
    }

    if (!translatable(p, pk::icmp_echo_request)) {
        ++g->drop_protocol;
        return std::unexpected(NatDrop::protocol);
    }
    const sec::FlowKey key = forward_key(*index, p);
    const std::uint8_t flags = p.protocol == pk::ipproto_tcp ? p.l4->tcp_flags : 0;
    Ipv4Address nat_address{};
    std::uint16_t nat_port = 0;
    const auto info = table.find_info(key, now);
    if (info && info->alias && info->alias->nic == g->index) {
        static_cast<void>(table.track(key, sec::Direction::outbound, flags, now));
        nat_address = to_v4(info->alias->local);
        nat_port = info->alias->local_port;
    } else {
        // A new flow, or one through a gateway the route no longer names
        // (open() replaces it).
        sec::FlowKey reverse{.nic = g->index,
                             .family = pk::IpFamily::ipv4,
                             .protocol = key.protocol,
                             .remote = key.remote,
                             .remote_port = key.remote_port,
                             .kind = sec::FlowKind::nat_reverse};
        const auto chosen = choose_port(*g, reverse, now);
        if (!chosen) {
            ++g->drop_ports;
            g->pressure = true;
            return std::unexpected(NatDrop::ports);
        }
        reverse.local = to_v6(chosen->first);
        reverse.local_port = chosen->second;
        const auto opened = table.open(key, sec::Direction::outbound, flags, now, &reverse);
        if (!opened) {
            return std::unexpected(opened.error() == sec::OpenError::flow_limit
                                       ? NatDrop::flow_limit
                                       : NatDrop::flow_budget);
        }
        // open() may have freed flows of this gateway (its hook already
        // counted them), but never this one.
        ++g->flows;
        ++g->destinations[{.protocol = key.protocol, .remote = p.dst4, .port = key.remote_port}];
        nat_address = chosen->first;
        nat_port = chosen->second;
    }
    if (p.fragment) {
        note_fragment({.owner = *index,
                       .inbound = false,
                       .protocol = p.protocol,
                       .src = p.src4,
                       .dst = p.dst4,
                       .id = p.fragment_id},
                      {.to = nat_address, .nic = nic, .expires = now + fragment_timeout});
    }
    static_cast<void>(
        edge::translate_ipv4_endpoint(frame, edge::Side::source, nat_address, nat_port));
    return {};
}

auto NatEngine::inbound(std::uint32_t vni, std::uint64_t gateway, std::span<std::byte> frame,
                        const pk::ParsedPacket& p, Seconds now)
    -> std::expected<std::uint64_t, NatDrop> {
    GatewayState* const g = find(gateway, vni);
    if (g == nullptr) {
        return std::unexpected(NatDrop::no_gateway);
    }
    if (p.family != pk::IpFamily::ipv4 ||
        std::ranges::find(g->spec.addresses, p.dst4) == g->spec.addresses.end()) {
        return std::unexpected(NatDrop::no_flow);
    }
    sec::FlowTable& table = _engine->flow_table();

    if (p.fragment && !p.first_fragment) {
        const auto f = fragment({.owner = g->index,
                                 .inbound = true,
                                 .protocol = p.protocol,
                                 .src = p.src4,
                                 .dst = p.dst4,
                                 .id = p.fragment_id},
                                now);
        if (!f || !_engine->attached(f->nic)) {
            return std::unexpected(NatDrop::no_flow);
        }
        static_cast<void>(edge::translate_ipv4(frame, edge::Side::destination, f->to));
        return f->nic;
    }

    std::optional<sec::FlowInfo> info;
    if (pk::is_icmp_error(p)) {
        // An error about a packet the NAT sent: the quote runs from the
        // NAT address to the remote.
        const auto q = pk::parse_quoted(p);
        if (!q || q->family != pk::IpFamily::ipv4 || !translatable(*q, pk::icmp_echo_request) ||
            q->src4 != p.dst4) {
            return std::unexpected(NatDrop::no_flow);
        }
        const bool echo = q->protocol == pk::ipproto_icmp;
        const sec::FlowKey reverse{.nic = g->index,
                                   .family = pk::IpFamily::ipv4,
                                   .protocol = q->protocol,
                                   .local = to_v6(q->src4),
                                   .remote = to_v6(q->dst4),
                                   .local_port = echo ? q->l4->icmp_id : q->l4->src_port,
                                   .remote_port = echo ? std::uint16_t{0} : q->l4->dst_port,
                                   .kind = sec::FlowKind::nat_reverse};
        info = table.find_info(reverse, now);
    } else {
        if (!translatable(p, pk::icmp_echo_reply)) {
            return std::unexpected(NatDrop::no_flow);
        }
        const sec::FlowKey reverse = reverse_key(g->index, p);
        info = table.find_info(reverse, now);
        if (info) {
            const std::uint8_t flags = p.protocol == pk::ipproto_tcp ? p.l4->tcp_flags : 0;
            static_cast<void>(table.track(reverse, sec::Direction::inbound, flags, now));
        }
    }
    if (!info || info->key.kind != sec::FlowKind::nat) {
        return std::unexpected(NatDrop::no_flow);
    }
    const auto nic = _engine->nic_at(info->key.nic);
    if (!nic) {
        return std::unexpected(NatDrop::no_flow);
    }
    const Ipv4Address private_address = to_v4(info->key.local);
    if (p.fragment) {
        note_fragment({.owner = g->index,
                       .inbound = true,
                       .protocol = p.protocol,
                       .src = p.src4,
                       .dst = p.dst4,
                       .id = p.fragment_id},
                      {.to = private_address, .nic = *nic, .expires = now + fragment_timeout});
    }
    static_cast<void>(edge::translate_ipv4_endpoint(frame, edge::Side::destination, private_address,
                                                    info->key.local_port));
    return *nic;
}

auto NatEngine::meter(std::uint64_t gateway) const -> std::optional<NatMeter> {
    const auto it = _gateways.find(gateway);
    if (it == _gateways.end()) {
        return std::nullopt;
    }
    const GatewayState& g = it->second;
    std::uint32_t busiest = 0;
    for (const auto& [d, n] : g.destinations) {
        busiest = std::max(busiest, n);
    }
    return NatMeter{.blocks_held = static_cast<std::uint16_t>(g.owned.size()),
                    .flows_in_use = g.flows,
                    .busiest_ports = busiest,
                    .drop_nat_ports = g.drop_ports,
                    .drop_nat_protocol = g.drop_protocol,
                    .pressure = g.pressure};
}

auto NatEngine::usage() -> std::vector<NatUsage> {
    std::vector<NatUsage> out;
    out.reserve(_gateways.size());
    for (auto& [id, g] : _gateways) {
        out.push_back({.vni = g.vni, .gateway_id = id, .meter = *meter(id)});
        g.pressure = false;
    }
    std::ranges::sort(out, {}, [](const NatUsage& u) { return std::pair{u.vni, u.gateway_id}; });
    return out;
}

}  // namespace ak::oar::net::nat
