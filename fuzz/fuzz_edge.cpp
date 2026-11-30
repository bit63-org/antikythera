// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the edge forwarder (.kiro/specs/vpc-internet-gateways/
// Requirements 8.2, 8.4 and 13.2, task 5) with hostile host frames and
// outside packets against a fixed edge table.
//
// The input is a list of records: a selector byte (host or outside; for a
// host frame also the tunnel peer, the edge flag, the VNI and the NIC-pair
// IDs), a length byte and that many frame bytes. After each record:
// - from a host frame, nothing reached the outside port except packets whose source is a table
// address owned by the frame's
//   source on the frame's tunnel peer (for a NAT gateway, a peer that owns
//   a block of the address), all within the outside MTU; from an outside
//   packet, only the role's own ICMP replies;
// - nothing reached a host from the outside port with a spoofed source
//   (a pool, unspecified, loopback, multicast, link-local), and every such
//   frame went to the VTEP owning its destination entry (or block), with
//   a gateway of the entry's VPC as source and the entry's ID as
//   destination;
// - frames sent to hosts for a host frame went back to that frame's peer
//   (packet too big) or to a table owner (hairpin).

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "../tests/edge_fixture.hpp"
#include "oar/net/edge/edge_forwarder.hpp"
#include "oar/net/edge/edge_table.hpp"
#include "oar/net/packet.hpp"

namespace {

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace geneve = ak::oar::net::geneve;
namespace pk = ak::oar::net::packet;
namespace proto = ak::proto;
namespace fx = ak::test::edge_fixture;

struct Sent {
    net::Ipv6Address vtep;
    std::uint32_t vni;
    geneve::NicPair nics;
    std::vector<std::byte> frame;
};

struct Hosts final : net::Underlay {
    std::vector<Sent> sent;
    auto send(const net::RemoteFrame& f) -> void override {
        sent.push_back({f.vtep, f.vni, f.nics, {f.frame.begin(), f.frame.end()}});
    }
};

struct Outside final : edge::OutsidePort {
    std::vector<std::vector<std::byte>> sent;
    auto send(std::span<const std::byte> frame) -> bool override {
        sent.emplace_back(frame.begin(), frame.end());
        return true;
    }
};

auto key_of(const pk::ParsedPacket& p, bool source) -> net::EdgeAddress {
    net::EdgeAddress k{};
    if (p.family == pk::IpFamily::ipv4) {
        k.family = proto::edge_family_ipv4;
        std::ranges::copy(source ? p.src4 : p.dst4, k.address.begin());
    } else {
        k.family = proto::edge_family_ipv6;
        k.address = source ? p.src6 : p.dst6;
    }
    return k;
}

auto zero(const net::Ipv6Address& a) -> bool {
    return std::ranges::all_of(a, [](std::byte b) { return b == std::byte{0}; });
}

auto owns_block(const net::EdgeState& st, const proto::EdgeEntry& e, const net::Ipv6Address& peer)
    -> bool {
    const ak::oar::net::packet::Ipv4Address a{e.public_address[0], e.public_address[1],
                                              e.public_address[2], e.public_address[3]};
    for (std::uint8_t b = 0; b <= proto::max_nat_block; ++b) {
        const auto* blk = st.block(a, proto::nat_block_first_port(b));
        if (blk != nullptr && blk->owner_vtep == peer && blk->id == e.id) {
            return true;
        }
    }
    return false;
}

auto is_gateway_of(const net::EdgeState& st, std::uint32_t vni, std::uint64_t id) -> bool {
    const auto i = st.gateway(vni, proto::EdgeEntryKind::internet_gateway);
    const auto e = st.gateway(vni, proto::EdgeEntryKind::egress_only_gateway);
    return (i && *i == id) || (e && *e == id);
}

auto spoofed_source(const net::EdgeState& st, const pk::ParsedPacket& p) -> bool {
    if (st.in_pool(key_of(p, true))) {
        return true;
    }
    if (p.family == pk::IpFamily::ipv4) {
        const auto a = std::to_integer<unsigned>(p.src4[0]);
        const auto b = std::to_integer<unsigned>(p.src4[1]);
        return a == 0 || a == 127 || a >= 224 || (a == 169 && b == 254);
    }
    const auto a = std::to_integer<unsigned>(p.src6[0]);
    const auto b = std::to_integer<unsigned>(p.src6[1]);
    return zero(p.src6) || a == 0xFF || (a == 0xFE && (b & 0xC0U) == 0x80U);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const auto table = [] {
        auto t = std::make_unique<net::EdgeTable>();
        proto::EdgeMapping m{};
        m.server_id = 7;
        m.key_id = 1;
        m.kind = proto::EdgeMappingKind::snapshot;
        m.part_count = 1;
        m.snapshot_id = 1;
        m.to_sequence = 1;
        m.entries = fx::entries();
        if (!t->submit(m)) {
            std::abort();
        }
        t->poll();
        return t;
    }();
    const auto& st = table->state();
    Hosts hosts;
    Outside outside;
    edge::EdgeForwarderConfig config{};
    config.outside4 = fx::outside4;
    config.outside6 = fx::v6(0xEE, 1);
    config.outside_mtu = 576;
    config.inner_mtu = 1400;
    edge::EdgeForwarder fwd{*table, hosts, outside, config};
    auto now = edge::EdgeClock::time_point{std::chrono::seconds{1}};

    static constexpr std::array<std::uint64_t, 6> ids{0x11,    0x13,     0x14,
                                                      fx::igw, fx::eigw, fx::natgw};
    std::size_t at = 0;
    while (at + 2 <= size) {
        const auto sel = data[at];
        const std::size_t len = data[at + 1];
        at += 2;
        const std::size_t n = std::min(len, size - at);
        std::vector<std::byte> frame(reinterpret_cast<const std::byte*>(data + at),
                                     reinterpret_cast<const std::byte*>(data + at + n));
        at += n;
        hosts.sent.clear();
        outside.sent.clear();
        now += std::chrono::milliseconds{sel};

        if ((sel & 1U) == 0) {
            const auto peer = fx::vtep(static_cast<std::uint8_t>(2 + ((sel >> 1U) % 2)));
            const bool from_edge = ((sel >> 2U) & 7U) == 0;
            const std::uint32_t vni = ((sel >> 5U) & 1U) != 0 ? fx::vpc_eigw : fx::vpc;
            const auto src = ids[(sel >> 3U) % ids.size()];
            const auto dst = ids[(sel >> 6U) % 3 + 3];
            fwd.from_host({.peer = peer,
                           .peer_is_edge = from_edge,
                           .vni = vni,
                           .nics = {.src = geneve::NicId{src}, .dst = geneve::NicId{dst}},
                           .frame = frame},
                          now);
            if (from_edge && (!outside.sent.empty() || !hosts.sent.empty())) {
                std::abort();
            }
            for (const auto& f : outside.sent) {
                const auto p = pk::parse(f);
                if (!p || p->ip.size() > config.outside_mtu) {
                    std::abort();
                }
                const auto* e = st.address(key_of(*p, true));
                if (e == nullptr || e->id != src || !is_gateway_of(st, vni, dst)) {
                    std::abort();
                }
                const bool owner = zero(e->owner_vtep) ? owns_block(st, *e, peer)
                                                       : e->owner_vtep == peer && e->vni == vni;
                if (!owner) {
                    std::abort();
                }
            }
            for (const auto& s : hosts.sent) {
                const bool back = s.vtep == peer && s.nics.dst.value == src;
                // A hairpin goes to the owner of an address entry.
                const bool hairpin = std::ranges::any_of(st.entries(), [&](const auto& e) {
                    return e.kind == proto::EdgeEntryKind::address && e.id == s.nics.dst.value &&
                           (zero(e.owner_vtep) ? owns_block(st, e, s.vtep)
                                               : e.owner_vtep == s.vtep);
                });
                if (!back && !hairpin) {
                    std::abort();
                }
            }
        } else {
            const auto input = frame;  // from_outside rewrites `frame` in place
            fwd.from_outside(frame, now);
            for (const auto& f : outside.sent) {
                const auto p = pk::parse(f);
                const bool own =
                    p && (p->family == pk::IpFamily::ipv4 ? p->src4 == config.outside4
                                                          : p->src6 == *config.outside6);
                if (!own) {
                    std::abort();
                }
            }
            const auto original = pk::parse(input);
            for (const auto& s : hosts.sent) {
                if (!original || spoofed_source(st, *original)) {
                    std::abort();
                }
                const auto* e = st.address(key_of(*original, false));
                if (e == nullptr || s.nics.dst.value != e->id || s.vni != e->vni ||
                    !is_gateway_of(st, e->vni, s.nics.src.value)) {
                    std::abort();
                }
                if (!zero(e->owner_vtep) ? s.vtep != e->owner_vtep : !owns_block(st, *e, s.vtep)) {
                    std::abort();
                }
            }
        }
    }
    return 0;
}
