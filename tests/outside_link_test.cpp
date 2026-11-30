// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 6: the edge's neighbor layer on
// the outside LAN (next hop resolution, the on-link responder and its
// rendezvous ownership, announcements on failover).

#define BOOST_TEST_MODULE outside_link_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <set>
#include <vector>

#include "common/wire.hpp"
#include "edge_packets.hpp"
#include "oar/net/edge/outside_link.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/packet.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace nb = ak::oar::net::neighbor;
namespace pk = ak::oar::net::packet;
namespace ep = ak::test::edge;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

using Mac = net::MacAddress;

constexpr Mac own_mac{std::byte{0x02}, std::byte{0xED}, std::byte{0},
                      std::byte{0},    std::byte{0},    std::byte{1}};
constexpr Mac router_mac{std::byte{0x02}, std::byte{0xAA}, std::byte{0},
                         std::byte{0},    std::byte{0},    std::byte{1}};
constexpr Mac host_mac{std::byte{0x02}, std::byte{0xBB}, std::byte{0},
                       std::byte{0},    std::byte{0},    std::byte{7}};

auto v6(std::uint8_t tail) -> net::Ipv6Address {  // 2001:db8:77::<tail>
    net::Ipv6Address a{std::byte{0x20}, std::byte{0x01}, std::byte{0x0D},
                       std::byte{0xB8}, std::byte{0},    std::byte{0x77}};
    a[15] = std::byte{tail};
    return a;
}

auto vtep(std::uint8_t tail) -> net::Ipv6Address {
    net::Ipv6Address v{std::byte{0xFD}};
    v[15] = std::byte{tail};
    return v;
}

auto key4(const ep::Ip4& a) -> net::EdgeAddress {
    net::EdgeAddress k{.family = 4, .address = {}};
    std::ranges::copy(a, k.address.begin());
    return k;
}

auto key6(const net::Ipv6Address& a) -> net::EdgeAddress {
    return {.family = 6, .address = a};
}

struct Port final : edge::OutsidePort {
    std::vector<std::vector<std::byte>> sent;
    auto send(std::span<const std::byte> frame) -> bool override {
        sent.emplace_back(frame.begin(), frame.end());
        return true;
    }
};

auto arp(std::uint16_t op, const Mac& dst, const Mac& sender_mac, const ep::Ip4& sender,
         const ep::Ip4& target) -> std::vector<std::byte> {
    std::vector<std::byte> f;
    ak::wire::Writer w{f};
    w.bytes(dst);
    w.bytes(sender_mac);
    w.be16(nb::ethertype_arp);
    w.be16(1);
    w.be16(nb::ethertype_ipv4);
    w.u8(6);
    w.u8(4);
    w.be16(op);
    w.bytes(sender_mac);
    w.bytes(sender);
    w.bytes(Mac{});
    w.bytes(target);
    return f;
}

// An ND message: type 135 (with a source option) or 136 (target option).
auto nd(std::uint8_t type, const Mac& mac, const net::Ipv6Address& src, const net::Ipv6Address& dst,
        const net::Ipv6Address& target, std::uint8_t flags = 0) -> std::vector<std::byte> {
    std::vector<std::byte> body;
    ak::wire::Writer w{body};
    w.u8(flags);
    w.u8(0);
    w.be16(0);
    w.bytes(target);
    w.u8(type == nb::icmpv6_neighbor_solicitation ? 1 : 2);
    w.u8(1);
    w.bytes(mac);
    return pk::build_icmpv6(own_mac, mac, src, dst, type, 0, body, nb::nd_hop_limit);
}

struct Rig {
    Port port;
    std::set<net::EdgeAddress> allocated;
    edge::LinkClock::time_point now{std::chrono::seconds{1000}};
    edge::OutsideLink link;

    explicit Rig(edge::EdgeMode mode = edge::EdgeMode::routed)
        : link{port,
               {.mode = mode,
                .mac = own_mac,
                .outside4 = ep::ip4(192, 168, 77, 2),
                .prefix4 = 24,
                .outside6 = v6(2),
                .prefix6 = 64,
                .next_hop4 = ep::ip4(192, 168, 77, 1),
                .next_hop6 = v6(1),
                .self_vtep = vtep(1)},
               [this](const net::EdgeAddress& a) { return allocated.contains(a); },
               [this] { return std::vector<net::EdgeAddress>{allocated.begin(), allocated.end()}; },
               now} {}

    auto rx(const std::vector<std::byte>& f) -> bool { return link.receive(f, now); }
    auto resolve_router() -> void {
        link.tick(now);  // asks
        rx(arp(nb::arp_op_reply, own_mac, router_mac, ep::ip4(192, 168, 77, 1),
               ep::ip4(192, 168, 77, 2)));
        rx(nd(nb::icmpv6_neighbor_advertisement, router_mac, v6(1), v6(2), v6(1), 0x40 | 0x20));
        port.sent.clear();
    }
};

auto tcp4(const ep::Ip4& s, const ep::Ip4& d) -> std::vector<std::byte> {
    return ep::ethernet(ep::ipv4_packet(s, d, pk::ipproto_tcp, ep::tcp(1, 2)));
}

auto dst_mac(const std::vector<std::byte>& f) -> Mac {
    Mac m{};
    std::ranges::copy(std::span{f}.first(6), m.begin());
    return m;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(outside_link, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(routed_mode_resolves_the_next_hop) {
    Rig r;
    // Nothing resolved: the frame is dropped and the router asked, once
    // per retry interval.
    BOOST_TEST(!r.link.send(tcp4(ep::ip4(203, 0, 113, 9), ep::ip4(198, 51, 100, 20))));
    BOOST_TEST(!r.link.send(tcp4(ep::ip4(203, 0, 113, 9), ep::ip4(198, 51, 100, 20))));
    BOOST_TEST(r.link.counters().unresolved == 2U);
    BOOST_REQUIRE(r.port.sent.size() == 1U);
    auto ask = nb::parse_arp(r.port.sent[0]);
    BOOST_REQUIRE(ask.has_value());
    BOOST_TEST(ask->op == nb::arp_op_request);
    BOOST_TEST((ask->target_ip == ep::ip4(192, 168, 77, 1)));
    BOOST_TEST((ask->sender_ip == ep::ip4(192, 168, 77, 2)));
    BOOST_TEST(!r.link.next_hop_resolved());

    r.resolve_router();
    BOOST_TEST(r.link.next_hop_resolved());
    BOOST_TEST(r.link.send(tcp4(ep::ip4(203, 0, 113, 9), ep::ip4(198, 51, 100, 20))));
    // Routed: even a LAN destination goes to the router.
    BOOST_TEST(r.link.send(tcp4(ep::ip4(203, 0, 113, 9), ep::ip4(192, 168, 77, 50))));
    BOOST_REQUIRE(r.port.sent.size() == 2U);
    for (const auto& f : r.port.sent) {
        BOOST_TEST((dst_mac(f) == router_mac));
        BOOST_TEST(std::ranges::equal(std::span{f}.subspan(6, 6), own_mac));
    }
    // IPv6 goes to the IPv6 next hop.
    const auto u6 = pk::build_ipv6_udp({}, {}, v6(9), v6(99), 1, 2, std::vector<std::byte>(4));
    BOOST_TEST(r.link.send(u6));
    BOOST_TEST((dst_mac(r.port.sent.back()) == router_mac));
}

BOOST_AUTO_TEST_CASE(a_reply_naming_a_useless_mac_is_not_learned) {
    Rig r;
    r.link.tick(r.now);  // asks for the router
    // Our own MAC (a loop), zero, or multicast: none is the router's.
    for (const auto& bad : {own_mac, Mac{},
                            Mac{std::byte{0x01}, std::byte{0x00}, std::byte{0x5E}, std::byte{0},
                                std::byte{0}, std::byte{1}}}) {
        r.rx(arp(nb::arp_op_reply, own_mac, bad, ep::ip4(192, 168, 77, 1),
                 ep::ip4(192, 168, 77, 2)));
        BOOST_TEST(!r.link.neighbor(key4(ep::ip4(192, 168, 77, 1))).has_value());
    }
    r.rx(arp(nb::arp_op_reply, own_mac, router_mac, ep::ip4(192, 168, 77, 1),
             ep::ip4(192, 168, 77, 2)));
    BOOST_TEST((r.link.neighbor(key4(ep::ip4(192, 168, 77, 1))) == router_mac));
}

BOOST_AUTO_TEST_CASE(answers_for_its_own_addresses_only_in_routed_mode) {
    Rig r;
    r.allocated.insert(key4(ep::ip4(192, 168, 77, 40)));
    BOOST_TEST(r.rx(arp(nb::arp_op_request, Mac{}, host_mac, ep::ip4(192, 168, 77, 7),
                        ep::ip4(192, 168, 77, 2))));
    BOOST_REQUIRE(r.port.sent.size() == 1U);
    auto reply = nb::parse_arp(r.port.sent[0]);
    BOOST_REQUIRE(reply.has_value());
    BOOST_TEST(reply->op == nb::arp_op_reply);
    BOOST_TEST((reply->sender_mac == own_mac));
    // The asker was learned: it asked for one of ours.
    BOOST_TEST((r.link.neighbor(key4(ep::ip4(192, 168, 77, 7))) == host_mac));
    // Routed mode never answers for public addresses.
    r.rx(arp(nb::arp_op_request, Mac{}, host_mac, ep::ip4(192, 168, 77, 7),
             ep::ip4(192, 168, 77, 40)));
    BOOST_TEST(r.port.sent.size() == 1U);
    // NS for the outside IPv6 address.
    BOOST_TEST(r.rx(nd(nb::icmpv6_neighbor_solicitation, host_mac, v6(7), v6(2), v6(2))));
    BOOST_REQUIRE(r.port.sent.size() == 2U);
    BOOST_TEST(r.link.counters().na_replies == 1U);
    // Other IP traffic is the forwarder's.
    BOOST_TEST(!r.rx(tcp4(ep::ip4(198, 51, 100, 20), ep::ip4(203, 0, 113, 9))));
}

BOOST_AUTO_TEST_CASE(nobody_plants_a_neighbor) {
    Rig r;
    // An unsolicited reply, a reply from off the LAN, and a request for
    // someone else's address learn nothing.
    r.rx(arp(nb::arp_op_reply, own_mac, router_mac, ep::ip4(192, 168, 77, 1),
             ep::ip4(192, 168, 77, 99)));
    r.rx(
        arp(nb::arp_op_reply, own_mac, router_mac, ep::ip4(10, 0, 0, 1), ep::ip4(192, 168, 77, 2)));
    r.rx(arp(nb::arp_op_request, Mac{}, host_mac, ep::ip4(192, 168, 77, 1),
             ep::ip4(192, 168, 77, 99)));
    r.rx(nd(nb::icmpv6_neighbor_advertisement, router_mac, v6(1), v6(2), v6(1), 0x20));
    BOOST_TEST(r.link.counters().learned == 0U);
    BOOST_TEST(!r.link.next_hop_resolved());
    // A corrupted NA is not consumed as valid either.
    r.link.tick(r.now);
    auto na = nd(nb::icmpv6_neighbor_advertisement, router_mac, v6(1), v6(2), v6(1), 0x60);
    na.back() ^= std::byte{1};
    r.rx(na);
    BOOST_TEST(r.link.counters().learned == 0U);
}

BOOST_AUTO_TEST_CASE(neighbors_refresh_and_age_out) {
    Rig r;
    r.resolve_router();
    r.now += 31s;
    r.link.tick(r.now);                    // past reachable: asked again, still usable
    BOOST_TEST(r.port.sent.size() == 2U);  // ARP and NS
    BOOST_TEST(r.link.send(tcp4(ep::ip4(203, 0, 113, 9), ep::ip4(198, 51, 100, 20))));
    r.now += 90s;
    r.link.tick(r.now);  // past stale without an answer: forgotten
    BOOST_TEST(!r.link.next_hop_resolved());
    BOOST_TEST(r.link.counters().forgotten == 2U);
}

BOOST_AUTO_TEST_CASE(on_link_mode_owns_by_rendezvous) {
    Rig r{edge::EdgeMode::on_link};
    r.resolve_router();
    std::vector<net::EdgeAddress> addresses;
    for (std::uint8_t i = 10; i < 74; ++i) {
        addresses.push_back(key4(ep::ip4(192, 168, 77, i)));
        r.allocated.insert(addresses.back());
    }
    // Alone, it owns everything.
    BOOST_TEST(std::ranges::all_of(addresses, [&](const auto& a) { return r.link.owns(a); }));
    r.link.set_lan_edges({vtep(2), vtep(3), vtep(1)}, r.now);  // own VTEP ignored
    const auto mine =
        std::ranges::count_if(addresses, [&](const auto& a) { return r.link.owns(a); });
    BOOST_TEST(mine > 5);  // about a third of 64
    BOOST_TEST(mine < 40);
    // A request for an address it owns is answered; one another edge owns
    // is not.
    for (const auto& a : addresses) {
        ep::Ip4 ip{};
        std::ranges::copy(std::span{a.address}.first(4), ip.begin());
        r.port.sent.clear();
        r.rx(arp(nb::arp_op_request, Mac{}, host_mac, ep::ip4(192, 168, 77, 7), ip));
        BOOST_TEST(r.port.sent.size() == (r.link.owns(a) ? 1U : 0U));
    }
    BOOST_TEST(r.link.counters().not_owned == static_cast<std::uint64_t>(64 - mine));
    // An edge going down hands its addresses over with announcements.
    r.port.sent.clear();
    r.link.set_lan_edges({vtep(2)}, r.now);
    const auto now_mine =
        std::ranges::count_if(addresses, [&](const auto& a) { return r.link.owns(a); });
    BOOST_TEST(now_mine > mine);
    BOOST_TEST(r.port.sent.size() == static_cast<std::size_t>(now_mine - mine));
    for (const auto& f : r.port.sent) {
        auto g = nb::parse_arp(f);
        BOOST_REQUIRE(g.has_value());
        BOOST_TEST((g->sender_ip == g->target_ip));  // gratuitous
        BOOST_TEST((dst_mac(f) == Mac{std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF},
                                      std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}}));
    }
    BOOST_TEST(r.link.counters().gratuitous_arp == static_cast<std::uint64_t>(now_mine - mine));
    // The same set again announces nothing.
    r.port.sent.clear();
    r.link.set_lan_edges({vtep(2)}, r.now);
    BOOST_TEST(r.port.sent.empty());
}

BOOST_AUTO_TEST_CASE(on_link_mode_sends_lan_destinations_directly) {
    Rig r{edge::EdgeMode::on_link};
    r.resolve_router();
    BOOST_TEST(!r.link.send(tcp4(ep::ip4(192, 168, 77, 40), ep::ip4(192, 168, 77, 7))));
    BOOST_REQUIRE(r.port.sent.size() == 1U);
    BOOST_TEST((nb::parse_arp(r.port.sent[0])->target_ip == ep::ip4(192, 168, 77, 7)));
    r.rx(arp(nb::arp_op_reply, own_mac, host_mac, ep::ip4(192, 168, 77, 7),
             ep::ip4(192, 168, 77, 2)));
    BOOST_TEST(r.link.send(tcp4(ep::ip4(192, 168, 77, 40), ep::ip4(192, 168, 77, 7))));
    BOOST_TEST((dst_mac(r.port.sent.back()) == host_mac));
    BOOST_TEST(r.link.send(tcp4(ep::ip4(192, 168, 77, 40), ep::ip4(198, 51, 100, 1))));
    BOOST_TEST((dst_mac(r.port.sent.back()) == router_mac));
    // IPv6 failover announcement: unsolicited NA with the override flag,
    // for an address another edge owned.
    r.link.set_lan_edges({vtep(2), vtep(3), vtep(4), vtep(5)}, r.now);
    std::uint8_t tail = 50;
    while (r.link.owns(key6(v6(tail)))) {
        ++tail;
    }
    r.allocated = {key6(v6(tail))};
    r.port.sent.clear();
    r.link.set_lan_edges({}, r.now);
    BOOST_TEST(r.link.counters().unsolicited_na == 1U);
    BOOST_REQUIRE(r.port.sent.size() == 1U);
    const auto& f = r.port.sent.back();
    BOOST_TEST(std::to_integer<int>(f[14 + 40]) == nb::icmpv6_neighbor_advertisement);
    BOOST_TEST(std::to_integer<int>(f[14 + 40 + 4]) == 0x20);
    net::Ipv6Address all_nodes{std::byte{0xFF}, std::byte{0x02}};
    all_nodes[15] = std::byte{1};
    BOOST_TEST(nb::icmpv6_checksum(v6(2), all_nodes, std::span{f}.subspan(14 + 40)) == 0);
}

BOOST_AUTO_TEST_CASE(malformed_frames_are_not_consumed_as_valid) {
    Rig r;
    for (std::size_t n = 0; n < 60; ++n) {
        std::vector<std::byte> f(n, std::byte{0});
        if (n >= 14) {
            f[12] = std::byte{0x08};
            f[13] = std::byte{0x06};  // ARP, truncated
        }
        static_cast<void>(r.rx(f));
    }
    BOOST_TEST(r.port.sent.empty());
    BOOST_TEST(r.link.counters().learned == 0U);
}

BOOST_AUTO_TEST_SUITE_END()
