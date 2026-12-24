// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 5: the edge forwarder, one case
// per counter and path, over a fake underlay and a fake outside port.

#define BOOST_TEST_MODULE edge_forwarder_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

#include "edge_fixture.hpp"
#include "edge_packets.hpp"
#include "oar/net/edge/edge_forwarder.hpp"
#include "oar/net/edge/edge_table.hpp"
#include "oar/net/packet.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace geneve = ak::oar::net::geneve;
namespace pk = ak::oar::net::packet;
namespace proto = ak::proto;
namespace ep = ak::test::edge;
using ak::test::unit_timeout_seconds;
using proto::EdgeEntry;
using proto::EdgeEntryKind;

namespace {

using namespace ak::test::edge_fixture;  // NOLINT(google-build-using-namespace)

struct Sent {
    net::Ipv6Address vtep;
    std::uint32_t vni;
    geneve::NicPair nics;
    std::vector<std::byte> frame;
    std::optional<geneve::Transit> transit;
};

struct FakeHosts final : net::Underlay {
    std::vector<Sent> sent;
    auto send(const net::RemoteFrame& f) -> void override {
        sent.push_back({f.vtep, f.vni, f.nics, {f.frame.begin(), f.frame.end()}, f.transit});
    }
};

struct FakeOutside final : edge::OutsidePort {
    std::vector<std::vector<std::byte>> sent;
    bool accept{true};
    auto send(std::span<const std::byte> frame) -> bool override {
        if (accept) {
            sent.emplace_back(frame.begin(), frame.end());
        }
        return accept;
    }
};

auto config() -> edge::EdgeForwarderConfig {
    edge::EdgeForwarderConfig c{};
    c.outside4 = outside4;
    c.outside6 = v6(0xEE, 1);
    c.outside_mac = {std::byte{0x02}, std::byte{0xED}, std::byte{0},
                     std::byte{0},    std::byte{0},    std::byte{1}};
    c.next_hop_mac = {std::byte{0x02}, std::byte{0xAA}, std::byte{0},
                      std::byte{0},    std::byte{0},    std::byte{1}};
    c.gateway_mac = {std::byte{0x02}, std::byte{0x47}, std::byte{0},
                     std::byte{0},    std::byte{0},    std::byte{1}};
    c.bogons4 = {{.address = ep::ip4(100, 64, 0, 0), .length = 10}};
    return c;
}

struct Rig {
    net::EdgeTable table;
    FakeHosts hosts;
    FakeOutside outside;
    edge::EdgeForwarder fwd;
    edge::EdgeClock::time_point now{std::chrono::seconds{100}};

    explicit Rig(edge::EdgeForwarderConfig c = config())
        : fwd(table, hosts, outside, std::move(c)) {
        proto::EdgeMapping m{};
        m.server_id = 7;
        m.key_id = 1;
        m.kind = proto::EdgeMappingKind::snapshot;
        m.part_count = 1;
        m.snapshot_id = 1;
        m.to_sequence = 1;
        m.entries = entries();
        BOOST_REQUIRE(table.submit(m).has_value());
        table.poll();
    }

    auto host(std::vector<std::byte> frame, std::uint64_t src, std::uint64_t dst,
              std::uint8_t peer = 2, std::uint32_t vni = vpc, bool from_edge = false) -> void {
        fwd.from_host({.peer = vtep(peer),
                       .peer_is_edge = from_edge,
                       .vni = vni,
                       .nics = {.src = geneve::NicId{src}, .dst = geneve::NicId{dst}},
                       .frame = frame},
                      now);
    }
    auto in(std::vector<std::byte> frame) -> void { fwd.from_outside(frame, now); }
    auto delta(std::vector<EdgeEntry> es) -> void {
        proto::EdgeMapping m{};
        m.server_id = 7;
        m.key_id = 1;
        m.kind = proto::EdgeMappingKind::delta;
        m.part_count = 1;
        m.from_sequence = ++sequence;
        m.to_sequence = sequence;
        m.entries = std::move(es);
        BOOST_REQUIRE(table.submit(m).has_value());
        table.poll();
    }
    std::uint64_t sequence{1};
    auto c() const -> const edge::EdgeCounters& { return fwd.counters(); }
};

auto tcp4(const ep::Ip4& s, const ep::Ip4& d, std::uint16_t sp, std::uint16_t dp,
          std::uint8_t ttl = 63) -> std::vector<std::byte> {
    return ep::ethernet(ep::ipv4_packet(s, d, pk::ipproto_tcp, ep::tcp(sp, dp, 20), ttl));
}

auto udp6(const net::Ipv6Address& s, const net::Ipv6Address& d, std::size_t payload = 8)
    -> std::vector<std::byte> {
    return pk::build_ipv6_udp({}, {}, s, d, 1000, 2000, std::vector<std::byte>(payload));
}

auto parsed(const std::vector<std::byte>& f) -> pk::ParsedPacket {
    auto p = pk::parse(f);
    BOOST_REQUIRE(p.has_value());
    return *p;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(edge_forwarder, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(outbound_elastic_ip) {
    Rig r;
    r.host(tcp4(nic_priv, remote, 40000, 443), 0x11, igw);
    BOOST_REQUIRE(r.outside.sent.size() == 1U);
    const auto& f = r.outside.sent[0];
    BOOST_TEST((f == [] {
        auto want = tcp4(nic_pub, remote, 40000, 443);
        std::ranges::copy(config().next_hop_mac, want.begin());
        std::ranges::copy(config().outside_mac, want.begin() + 6);
        return want;
    }()));
    BOOST_TEST(ep::checksums_ok(f));
    BOOST_TEST(r.c().out_packets == 1U);
    const auto* m = r.fwd.meter({.family = 4, .address = pad(nic_pub)});
    BOOST_REQUIRE(m != nullptr);
    BOOST_TEST(m->packets_out == 1U);
    BOOST_TEST(m->bytes_out == 60U);
}

BOOST_AUTO_TEST_CASE(outbound_checks) {
    Rig r;
    r.host(tcp4(nic_priv, remote, 1, 2), 0x12, igw);     // another NIC
    r.host(tcp4(nic_priv, remote, 1, 2), 0x11, igw, 3);  // another peer
    BOOST_TEST(r.c().edge_drop_owner == 2U);
    r.host(tcp4(ep::ip4(10, 0, 1, 99), remote, 1, 2), 0x15, igw);
    BOOST_TEST(r.c().edge_drop_no_public == 1U);
    r.host(tcp4(nic_priv, remote, 1, 2), 0x11, igw, 2, vpc, true);
    BOOST_TEST(r.c().edge_drop_from_edge == 1U);
    r.host(tcp4(nic_priv, remote, 1, 2), 0x11, eigw);               // not this VPC's gateway
    r.host(tcp4(nic_priv, remote, 1, 2), 0x11, 0x11);               // not a gateway
    r.host(tcp4(nic_priv, remote, 1, 2), 0x11, eigw, 2, vpc_eigw);  // IPv4 to an eigw
    BOOST_TEST(r.c().edge_drop_gateway == 3U);
    r.host(std::vector<std::byte>(40, std::byte{0}), 0x11, igw);
    BOOST_TEST(r.c().edge_drop_malformed == 1U);
    BOOST_TEST(r.outside.sent.empty());
    BOOST_TEST(r.hosts.sent.empty());
}

BOOST_AUTO_TEST_CASE(outbound_nat_gateway) {
    Rig r;
    r.host(tcp4(nat_priv, remote, 5200, 443), natgw, igw);
    BOOST_REQUIRE(r.outside.sent.size() == 1U);
    BOOST_TEST((parsed(r.outside.sent[0]).src4 == nat_pub));
    r.host(tcp4(nat_priv, remote, 6200, 443), natgw, igw);     // no block
    r.host(tcp4(nat_priv, remote, 5200, 443), natgw, igw, 3);  // block owned by fd00::2
    r.host(tcp4(nat_priv, remote, 5200, 443), 0x11, igw);      // not the NAT gateway
    BOOST_TEST(r.c().edge_drop_owner == 3U);
    // ICMP echo by identifier.
    const auto echo = ep::ethernet(ep::ipv4_packet(
        nat_priv, remote, pk::ipproto_icmp, ep::icmp(8, 0, ak::test::bytes_of(0x14, 0x0A, 0, 1))));
    r.host(echo, natgw, igw);  // identifier 0x140A = 5130
    BOOST_TEST(r.outside.sent.size() == 2U);
    // A later fragment: any block of the address owned by the peer.
    const auto later = ep::ethernet(ep::ipv4_packet(nat_priv, remote, pk::ipproto_udp,
                                                    ep::udp(1, 2, 16), 63, 0x0010, {}, false));
    r.host(later, natgw, igw);
    BOOST_TEST(r.outside.sent.size() == 3U);
    r.host(later, natgw, igw, 3);
    BOOST_TEST(r.c().edge_drop_owner == 4U);
}

BOOST_AUTO_TEST_CASE(inbound_to_a_nic) {
    Rig r;
    r.in(tcp4(remote, nic_pub, 443, 40000, 50));
    BOOST_REQUIRE(r.hosts.sent.size() == 1U);
    const auto& s = r.hosts.sent[0];
    BOOST_TEST((s.vtep == vtep(2)));
    BOOST_TEST(s.vni == vpc);
    BOOST_TEST(s.nics.src.value == igw);
    BOOST_TEST(s.nics.dst.value == 0x11U);
    auto want = tcp4(remote, nic_priv, 443, 40000, 49);
    std::ranges::copy(config().gateway_mac, want.begin());
    std::ranges::copy(config().gateway_mac, want.begin() + 6);
    BOOST_TEST((s.frame == want));
    BOOST_TEST(r.fwd.meter({.family = 4, .address = pad(nic_pub)})->packets_in == 1U);
    BOOST_TEST(r.c().in_packets == 1U);
}

BOOST_AUTO_TEST_CASE(inbound_to_a_nat_gateway) {
    Rig r;
    r.in(tcp4(remote, nat_pub, 443, 5200));
    BOOST_REQUIRE(r.hosts.sent.size() == 1U);
    BOOST_TEST((r.hosts.sent[0].vtep == vtep(2)));
    BOOST_TEST(r.hosts.sent[0].nics.dst.value == natgw);
    BOOST_TEST((parsed(r.hosts.sent[0].frame).dst4 == nat_priv));
    r.in(tcp4(remote, nat_pub, 443, 80));    // below every block
    r.in(tcp4(remote, nat_pub, 443, 9000));  // no such block
    r.in(ep::ethernet(ep::ipv4_packet(remote, nat_pub, pk::ipproto_udp, ep::udp(1, 2, 16), 63,
                                      0x0010, {}, false)));  // a later fragment
    BOOST_TEST(r.c().edge_drop_no_block == 3U);
    BOOST_TEST(r.fwd.meter({.family = 4, .address = pad(nat_pub)})->drops_no_block == 3U);
}

BOOST_AUTO_TEST_CASE(inbound_filters) {
    Rig r;
    r.in(tcp4(remote, ep::ip4(203, 0, 113, 77), 1, 2));
    BOOST_TEST(r.c().edge_drop_no_entry == 1U);
    for (const auto& src : {ep::ip4(203, 0, 113, 50), ep::ip4(127, 0, 0, 1), ep::ip4(0, 1, 2, 3),
                            ep::ip4(224, 0, 0, 1), ep::ip4(255, 255, 255, 255),
                            ep::ip4(169, 254, 1, 1), ep::ip4(100, 64, 3, 4)}) {
        r.in(tcp4(src, nic_pub, 1, 2));
    }
    BOOST_TEST(r.c().edge_drop_spoofed == 7U);
    r.in(tcp4(ep::ip4(10, 9, 9, 9), nic_pub, 1, 2));  // RFC 1918 is not spoofed (LAN pools)
    BOOST_TEST(r.hosts.sent.size() == 1U);
    // IPv6 spoofing: a pool source, link-local, multicast.
    r.in(udp6(v6(9, 9), v6(2, 5)));
    net::Ipv6Address ll{std::byte{0xFE}, std::byte{0x80}};
    ll[15] = std::byte{1};
    r.in(udp6(ll, v6(2, 5)));
    net::Ipv6Address mc{std::byte{0xFF}, std::byte{0x02}};
    r.in(udp6(mc, v6(2, 5)));
    BOOST_TEST(r.c().edge_drop_spoofed == 10U);
}

BOOST_AUTO_TEST_CASE(own_address) {
    edge::EdgeForwarderConfig c = config();
    c.icmp_outside = {.rate = 1, .burst = 2};
    Rig r{c};
    const auto echo = ep::ethernet(ep::ipv4_packet(remote, outside4, pk::ipproto_icmp,
                                                   ep::icmp(8, 0, ak::test::bytes_of(0, 1, 0, 1))));
    r.in(echo);
    r.in(echo);
    r.in(echo);
    BOOST_TEST(r.c().edge_echo_replies == 2U);
    BOOST_TEST(r.c().edge_icmp_rate_limited == 1U);
    BOOST_REQUIRE(r.outside.sent.size() == 2U);
    BOOST_TEST((parsed(r.outside.sent[0]).dst4 == remote));
    r.now += std::chrono::seconds{1};
    r.in(echo);
    BOOST_TEST(r.c().edge_echo_replies == 3U);
    r.in(tcp4(remote, outside4, 1, 22));
    BOOST_TEST(r.c().edge_drop_own == 1U);
}

BOOST_AUTO_TEST_CASE(ttl_runs_out_inbound) {
    Rig r;
    r.in(tcp4(remote, nic_pub, 443, 40000, 1));
    BOOST_TEST(r.c().edge_drop_ttl == 1U);
    BOOST_TEST(r.c().edge_time_exceeded_sent == 1U);
    BOOST_REQUIRE(r.outside.sent.size() == 1U);
    const auto p = parsed(r.outside.sent[0]);
    BOOST_TEST((p.src4 == outside4));
    BOOST_TEST((p.dst4 == remote));
    BOOST_TEST(p.l4->icmp_type == pk::icmp_time_exceeded);
    BOOST_TEST(r.hosts.sent.empty());
}

BOOST_AUTO_TEST_CASE(outbound_mtu) {
    edge::EdgeForwarderConfig c = config();
    c.icmp_per_source = {.rate = 1, .burst = 2};
    Rig r{c};
    const auto big =
        ep::ethernet(ep::ipv4_packet(nic_priv, remote, pk::ipproto_udp, ep::udp(1, 2, 3000), 63));
    r.host(big, 0x11, igw);
    BOOST_TEST(r.c().edge_frag == 1U);
    BOOST_REQUIRE(r.outside.sent.size() == 3U);
    for (const auto& f : r.outside.sent) {
        BOOST_TEST(f.size() <= 14 + 1500U);
        BOOST_TEST((parsed(f).src4 == nic_pub));
        BOOST_TEST(ep::checksums_ok(f));
    }
    // DF: fragmentation needed back to the NIC, from the outside address.
    const auto df = ep::ethernet(
        ep::ipv4_packet(nic_priv, remote, pk::ipproto_udp, ep::udp(1, 2, 3000), 63, 0x4000));
    r.host(df, 0x11, igw);
    r.host(df, 0x11, igw);
    r.host(df, 0x11, igw);
    BOOST_TEST(r.c().edge_drop_too_big == 3U);
    BOOST_TEST(r.c().edge_ptb_sent == 2U);
    BOOST_TEST(r.c().edge_icmp_rate_limited == 1U);
    BOOST_REQUIRE(r.hosts.sent.size() == 2U);
    const auto& s = r.hosts.sent[0];
    BOOST_TEST((s.vtep == vtep(2)));
    BOOST_TEST(s.nics.src.value == igw);
    BOOST_TEST(s.nics.dst.value == 0x11U);
    const auto p = parsed(s.frame);
    BOOST_TEST((p.src4 == outside4));
    BOOST_TEST((p.dst4 == nic_priv));
    BOOST_TEST(ep::get16(p.l4_data, 6) == 1500U);
    BOOST_TEST((pk::parse_quoted(p)->src4 == nic_priv));  // the packet as the NIC sent it
    BOOST_TEST(r.fwd.meter({.family = 4, .address = pad(nic_pub)})->drops_too_big == 3U);
    // IPv6 too big.
    r.host(udp6(v6(2, 5), far6(), 2000), 0x13, igw);
    BOOST_TEST(r.c().edge_drop_too_big == 4U);
}

BOOST_AUTO_TEST_CASE(inbound_mtu) {
    edge::EdgeForwarderConfig c = config();
    c.inner_mtu = 1000;
    Rig r{c};
    r.in(ep::ethernet(ep::ipv4_packet(remote, nic_pub, pk::ipproto_udp, ep::udp(1, 2, 1400))));
    BOOST_TEST(r.c().edge_frag == 1U);
    BOOST_TEST(r.hosts.sent.size() == 2U);
    r.in(ep::ethernet(
        ep::ipv4_packet(remote, nic_pub, pk::ipproto_udp, ep::udp(1, 2, 1400), 64, 0x4000)));
    BOOST_TEST(r.c().edge_ptb_sent == 1U);
    BOOST_REQUIRE(r.outside.sent.size() == 1U);
    BOOST_TEST((parsed(r.outside.sent[0]).dst4 == remote));
}

BOOST_AUTO_TEST_CASE(ipv6_both_ways) {
    Rig r;
    r.host(udp6(v6(2, 5), far6()), 0x13, igw);
    BOOST_REQUIRE(r.outside.sent.size() == 1U);
    BOOST_TEST((parsed(r.outside.sent[0]).src6 == v6(2, 5)));  // never translated
    r.host(udp6(v6(2, 5), far6()), 0x13, igw, 3);
    r.host(udp6(v6(2, 5), far6()), 0x13, eigw, 2, vpc_eigw);  // the entry's VPC differs
    BOOST_TEST(r.c().edge_drop_owner == 2U);
    // Inbound: the VPC's internet gateway as source.
    net::Ipv6Address src{std::byte{0x24}, std::byte{0x00}};
    src[15] = std::byte{9};
    r.in(udp6(src, v6(2, 5)));
    BOOST_REQUIRE(r.hosts.sent.size() == 1U);
    BOOST_TEST(r.hosts.sent[0].nics.src.value == igw);
    // A VPC with only an egress-only gateway: outbound through it, and
    // inbound frames name it so the host can apply its flow check.
    r.host(udp6(v6(1, 5), far6()), 0x12, eigw, 3, vpc_eigw);
    BOOST_TEST(r.outside.sent.size() == 2U);
    r.in(udp6(src, v6(1, 5)));
    BOOST_REQUIRE(r.hosts.sent.size() == 2U);
    BOOST_TEST(r.hosts.sent[1].nics.src.value == eigw);
    BOOST_TEST((r.hosts.sent[1].vtep == vtep(3)));
}

BOOST_AUTO_TEST_CASE(hairpin) {
    Rig r;
    r.host(tcp4(nic_priv, other_pub, 40000, 80), 0x11, igw);
    BOOST_TEST(r.outside.sent.empty());
    BOOST_TEST(r.c().edge_hairpin == 1U);
    BOOST_REQUIRE(r.hosts.sent.size() == 1U);
    const auto& s = r.hosts.sent[0];
    BOOST_TEST((s.vtep == vtep(3)));
    BOOST_TEST(s.nics.dst.value == 0x14U);
    const auto p = parsed(s.frame);
    BOOST_TEST((p.src4 == nic_pub));     // translated out
    BOOST_TEST((p.dst4 == other_priv));  // and in
    BOOST_TEST(p.hop_limit == 62U);
    BOOST_TEST(ep::checksums_ok(s.frame));
    // Hairpin to an unassociated pool address: no entry.
    r.host(tcp4(nic_priv, ep::ip4(203, 0, 113, 200), 1, 2), 0x11, igw);
    BOOST_TEST(r.c().edge_drop_no_entry == 1U);
}

BOOST_AUTO_TEST_CASE(per_address_rate_limit) {
    edge::EdgeForwarderConfig c = config();
    c.inbound_per_address = {.rate = 1, .burst = 2};
    Rig r{c};
    for (int i = 0; i < 3; ++i) {
        r.in(tcp4(remote, nic_pub, 1, 2));
    }
    r.in(tcp4(remote, other_pub, 1, 2));  // another address has its own bucket
    BOOST_TEST(r.c().edge_drop_rate == 1U);
    BOOST_TEST(r.hosts.sent.size() == 3U);
    BOOST_TEST(r.fwd.meter({.family = 4, .address = pad(nic_pub)})->drops_rate == 1U);
}

BOOST_AUTO_TEST_CASE(outside_refusals_counted) {
    Rig r;
    r.outside.accept = false;
    r.host(tcp4(nic_priv, remote, 1, 2), 0x11, igw);
    BOOST_TEST(r.c().tx_failed == 1U);
    BOOST_TEST(r.c().out_packets == 0U);
}

BOOST_AUTO_TEST_SUITE_END()

// fleet-scale-networking task 15, forward mode: a forward entry sends the
// packet whole to a live role of the owning group, picked by rendezvous;
// the receiving role translates and delivers it, and never sends it on.
BOOST_AUTO_TEST_SUITE(forward_mode, *boost::unit_test::timeout(unit_timeout_seconds))

namespace {

const auto moved_pub = ep::ip4(203, 0, 113, 40);

auto forward_entry(const ep::Ip4& pub, std::uint32_t group) -> EdgeEntry {
    EdgeEntry e{};
    e.kind = EdgeEntryKind::forward;
    e.family = proto::edge_family_ipv4;
    e.length = 32;
    e.public_address = pad(pub);
    e.id = group;
    return e;
}

// Block `port` of the NAT gateway's address forwarded to `group` (task 20).
auto forward_block_entry(std::uint16_t port, std::uint32_t group) -> EdgeEntry {
    EdgeEntry e{};
    e.kind = EdgeEntryKind::forward_block;
    e.family = proto::edge_family_ipv4;
    e.length = 32;
    e.public_address = pad(nat_pub);
    e.id = group;
    e.port = port;
    return e;
}

}  // namespace

BOOST_AUTO_TEST_CASE(inbound_for_another_group_goes_to_one_of_its_roles) {
    Rig r;
    r.delta({forward_entry(moved_pub, 9)});
    // No live role in group 9 yet.
    r.in(tcp4(remote, moved_pub, 443, 40000));
    BOOST_TEST(r.c().edge_drop_no_transit == 1U);
    r.fwd.set_transit_groups(5, {{9, {vtep(0x91), vtep(0x92)}}});
    const auto pkt = tcp4(remote, moved_pub, 443, 40000);
    r.in(pkt);
    BOOST_REQUIRE(r.hosts.sent.size() == 1U);
    const auto s = r.hosts.sent[0];  // a copy: more sends follow
    BOOST_TEST((s.vtep == vtep(0x91) || s.vtep == vtep(0x92)));
    BOOST_TEST(s.vni == 0U);
    BOOST_REQUIRE(s.transit.has_value());
    BOOST_TEST(s.transit->family == 4U);
    BOOST_TEST((s.transit->address == pad(moved_pub)));
    BOOST_TEST((s.frame == pkt));  // whole, untranslated
    BOOST_TEST(r.c().edge_forwarded == 1U);
    // The same flow keeps its role; a lost role moves only its flows.
    r.in(pkt);
    BOOST_TEST((r.hosts.sent[1].vtep == s.vtep));
    const auto chosen = s.vtep;
    r.fwd.set_transit_groups(5, {{9, {chosen == vtep(0x91) ? vtep(0x92) : vtep(0x91)}}});
    r.in(pkt);
    BOOST_TEST((r.hosts.sent[2].vtep != chosen));
    // Flows spread over the group.
    r.fwd.set_transit_groups(5, {{9, {vtep(0x91), vtep(0x92)}}});
    std::size_t to_first = 0;
    for (std::uint16_t port = 1000; port < 1064; ++port) {
        r.in(tcp4(remote, moved_pub, 443, port));
        to_first += r.hosts.sent.back().vtep == vtep(0x91) ? 1U : 0U;
    }
    BOOST_TEST(to_first > 8U);
    BOOST_TEST(to_first < 56U);
    // A forward to this role's own group is a loop.
    r.delta({forward_entry(moved_pub, 5)});
    r.in(pkt);
    BOOST_TEST(r.c().edge_drop_loop == 1U);
    // An address entry for the key wins over a forward one (re-homed).
    r.delta({forward_entry(nic_pub, 9)});
    r.in(tcp4(remote, nic_pub, 443, 40000));
    BOOST_TEST((r.hosts.sent.back().vtep == vtep(2)));
    BOOST_TEST(!r.hosts.sent.back().transit.has_value());
}

// A NAT gateway address whose hosts span groups (task 20): a reply to a
// block another group's host owns goes to that group whole, untranslated;
// the blocks this group's hosts own are delivered here as before.
BOOST_AUTO_TEST_CASE(a_nat_reply_goes_to_the_group_serving_its_block) {
    Rig r;
    r.delta({forward_block_entry(6144, 9), forward_block_entry(5120, 9)});
    r.fwd.set_transit_groups(5, {{9, {vtep(0x91)}}});
    auto pkt = tcp4(remote, nat_pub, 443, 6200);
    r.in(pkt);
    BOOST_REQUIRE(r.hosts.sent.size() == 1U);
    const auto s = r.hosts.sent[0];
    BOOST_TEST((s.vtep == vtep(0x91)));
    BOOST_TEST(s.vni == 0U);
    BOOST_REQUIRE(s.transit.has_value());
    BOOST_TEST((s.transit->address == pad(nat_pub)));
    BOOST_TEST((s.frame == pkt));
    BOOST_TEST(r.c().edge_forwarded == 1U);
    // The group's own block (a nat_block for the same key) wins.
    r.in(tcp4(remote, nat_pub, 443, 5200));
    BOOST_REQUIRE(r.hosts.sent.size() == 2U);
    BOOST_TEST((r.hosts.sent[1].vtep == vtep(2)));
    BOOST_TEST(!r.hosts.sent[1].transit.has_value());
    BOOST_TEST((parsed(r.hosts.sent[1].frame).dst4 == nat_priv));
    // Neither a block of ours nor a forwarded one, and a later fragment
    // (no port to choose a block by): dropped as before.
    r.in(tcp4(remote, nat_pub, 443, 9000));
    r.in(ep::ethernet(ep::ipv4_packet(remote, nat_pub, pk::ipproto_udp, ep::udp(1, 2, 16), 63,
                                      0x0010, {}, false)));
    BOOST_TEST(r.c().edge_drop_no_block == 2U);
    BOOST_TEST(r.hosts.sent.size() == 2U);
    // A forwarded block of this role's own group is a loop.
    r.delta({forward_block_entry(6144, 5)});
    r.in(pkt);
    BOOST_TEST(r.c().edge_drop_loop == 1U);
    // Arriving by transit at a role that forwards the block too: never
    // sent on a second time.
    r.delta({forward_block_entry(6144, 9)});
    r.fwd.from_transit(pkt, geneve::Transit{.family = 4, .address = pad(nat_pub)}, r.now);
    BOOST_TEST(r.c().edge_drop_loop == 2U);
    // Once the block's owner is back in this group, its reply is ours.
    auto own = forward_block_entry(6144, 0);
    own.kind = EdgeEntryKind::nat_block;
    own.vni = vpc;
    own.id = natgw;
    own.owner_vtep = vtep(3);
    r.delta({proto::detail::edge_remove_key(forward_block_entry(6144, 9)), own});
    r.in(pkt);
    BOOST_REQUIRE(r.hosts.sent.size() == 3U);
    BOOST_TEST((r.hosts.sent[2].vtep == vtep(3)));
}

// A forwarded NAT reply is never fragmented: the receiving role could not
// place the later fragments, which carry no port.
BOOST_AUTO_TEST_CASE(a_forwarded_nat_reply_goes_whole_or_not_at_all) {
    edge::EdgeForwarderConfig c = config();
    c.inner_mtu = 1400;
    Rig r{c};
    r.delta({forward_block_entry(6144, 9)});
    r.fwd.set_transit_groups(5, {{9, {vtep(0x91)}}});
    const std::size_t limit = 1400 - 4;
    // DF set: answered with the transit MTU, as any forward.
    r.in(ep::ethernet(ep::ipv4_packet(remote, nat_pub, pk::ipproto_udp,
                                      ep::udp(1, 6200, limit - 20 - 8 + 2), 63, 0x4000)));
    BOOST_TEST(r.c().edge_ptb_sent == 1U);
    // DF clear: dropped, not fragmented.
    r.in(ep::ethernet(ep::ipv4_packet(remote, nat_pub, pk::ipproto_udp,
                                      ep::udp(1, 6200, limit - 20 - 8 + 2), 63)));
    BOOST_TEST(r.hosts.sent.empty());
    BOOST_TEST(r.c().edge_frag == 0U);
    BOOST_TEST(r.c().edge_drop_too_big == 2U);
    // Exactly the limit goes whole.
    r.in(ep::ethernet(
        ep::ipv4_packet(remote, nat_pub, pk::ipproto_udp, ep::udp(1, 6200, limit - 20 - 8), 63)));
    BOOST_TEST(r.hosts.sent.size() == 1U);
}

// The transit option is four bytes longer than the NIC pair: a packet
// that fits the hosts but not the transit frame is fragmented (IPv4
// without DF) or answered with the smaller MTU.
BOOST_AUTO_TEST_CASE(a_forwarded_packet_fits_the_transit_frame) {
    edge::EdgeForwarderConfig c = config();
    c.inner_mtu = 1400;
    Rig r{c};
    r.delta({forward_entry(moved_pub, 9)});
    r.fwd.set_transit_groups(5, {{9, {vtep(0x91)}}});
    const std::size_t limit = 1400 - 4;
    // DF set: answered with the transit MTU.
    r.in(ep::ethernet(ep::ipv4_packet(remote, moved_pub, pk::ipproto_udp,
                                      ep::udp(1, 2, limit - 20 - 8 + 2), 63, 0x4000)));
    BOOST_TEST(r.hosts.sent.empty());
    BOOST_TEST(r.c().edge_ptb_sent == 1U);
    BOOST_REQUIRE(r.outside.sent.size() == 1U);
    // Without DF: fragmented to fit.
    r.in(ep::ethernet(ep::ipv4_packet(remote, moved_pub, pk::ipproto_udp,
                                      ep::udp(1, 2, limit - 20 - 8 + 2), 63)));
    BOOST_REQUIRE(r.hosts.sent.size() == 2U);
    for (const auto& s : r.hosts.sent) {
        BOOST_TEST(s.transit.has_value());
        BOOST_TEST(parsed(s.frame).ip.size() <= limit);
    }
    BOOST_TEST(r.c().edge_frag == 1U);
    // Exactly the limit goes whole.
    r.in(ep::ethernet(
        ep::ipv4_packet(remote, moved_pub, pk::ipproto_udp, ep::udp(1, 2, limit - 20 - 8), 63)));
    BOOST_TEST(r.hosts.sent.size() == 3U);
}

BOOST_AUTO_TEST_CASE(a_transit_frame_is_delivered_like_one_from_outside) {
    Rig r;
    const geneve::Transit to_nic{.family = 4, .address = pad(nic_pub)};
    auto pkt = tcp4(remote, nic_pub, 443, 40000, 50);
    r.fwd.from_transit(pkt, to_nic, r.now);
    BOOST_REQUIRE(r.hosts.sent.size() == 1U);
    const auto& s = r.hosts.sent[0];
    BOOST_TEST((s.vtep == vtep(2)));
    BOOST_TEST(s.vni == vpc);
    BOOST_TEST(s.nics.dst.value == 0x11U);
    BOOST_TEST((parsed(s.frame).dst4 == nic_priv));
    BOOST_TEST(r.c().edge_transit_in == 1U);
    // Not for the destination it names: dropped.
    pkt = tcp4(remote, other_pub, 443, 40000, 50);
    r.fwd.from_transit(pkt, to_nic, r.now);
    BOOST_TEST(r.c().edge_drop_transit == 1U);
    // A forward entry here too: never sent on a second time.
    r.fwd.set_transit_groups(5, {{9, {vtep(0x91)}}});
    r.delta({forward_entry(moved_pub, 9)});
    pkt = tcp4(remote, moved_pub, 443, 40000, 50);
    r.fwd.from_transit(pkt, geneve::Transit{.family = 4, .address = pad(moved_pub)}, r.now);
    BOOST_TEST(r.c().edge_drop_loop == 1U);
    BOOST_TEST(r.hosts.sent.size() == 1U);
}

BOOST_AUTO_TEST_SUITE_END()
