// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 6: the network role in edge
// mode, through helm's requests and both data paths, without a tunnel
// (the tunnel is the host role's and is tested there).

#define BOOST_TEST_MODULE edge_role_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <optional>
#include <vector>

#include "common/wire.hpp"
#include "edge_fixture.hpp"
#include "edge_group_support.hpp"
#include "edge_packets.hpp"
#include "helm/oar_link.hpp"
#include "helm/sideband_binding.hpp"
#include "oar/net/edge/edge_role.hpp"
#include "oar/net/geneve.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/packet.hpp"
#include "proto/edge_group.hpp"
#include "proto/edge_mapping.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace geneve = ak::oar::net::geneve;
namespace nb = ak::oar::net::neighbor;
namespace pk = ak::oar::net::packet;
namespace proto = ak::proto;
namespace oar = ak::helm::oar;
namespace ep = ak::test::edge;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

using namespace ak::test::edge_fixture;  // NOLINT(google-build-using-namespace)

constexpr std::uint64_t server = 7;
constexpr net::MacAddress port_mac{std::byte{0x02}, std::byte{0xED}, std::byte{0},
                                   std::byte{0},    std::byte{0},    std::byte{1}};
constexpr net::MacAddress router_mac{std::byte{0x02}, std::byte{0xAA}, std::byte{0},
                                     std::byte{0},    std::byte{0},    std::byte{1}};
constexpr std::byte good_signature{0x5A};

struct Underlay final : net::DatagramSender {
    struct Sent {
        net::Ipv6Address dst;
        std::vector<std::byte> payload;
    };
    std::vector<Sent> sent;
    auto send_to(const net::Ipv6Address& dst, std::uint16_t /*dst_port*/,
                 std::uint16_t /*flow_port*/, std::span<const std::byte> payload) -> bool override {
        sent.push_back({dst, {payload.begin(), payload.end()}});
        return true;
    }
};

struct Port final : edge::OutsidePort {
    std::vector<std::vector<std::byte>> sent;
    auto send(std::span<const std::byte> frame) -> bool override {
        sent.emplace_back(frame.begin(), frame.end());
        return true;
    }
};

auto edge_config() -> edge::EdgeConfig {
    edge::EdgeConfig c;
    c.interface = "eth1";
    c.outside4 = outside4;  // 192.0.2.7
    c.prefix4 = 24;
    c.next_hop4 = ep::ip4(192, 0, 2, 1);
    c.capacity = 64;
    return c;
}

auto mapping_frame(const proto::EdgeMapping& m) -> std::vector<std::byte> {
    auto f = proto::encode_edge_mapping(m);
    BOOST_REQUIRE(f.has_value());
    return *f;
}

auto snapshot(std::uint64_t id, std::uint64_t sequence) -> proto::EdgeMapping {
    proto::EdgeMapping m{};
    m.server_id = server;
    m.key_id = 1;
    m.kind = proto::EdgeMappingKind::snapshot;
    m.part_count = 1;
    m.snapshot_id = id;
    m.to_sequence = sequence;
    m.entries = entries();
    m.signature.fill(good_signature);
    return m;
}

struct Rig {
    Underlay underlay;
    Port port;
    edge::EdgeClock::time_point now{std::chrono::seconds{1000}};
    std::unique_ptr<edge::EdgeRole> role;

    explicit Rig(edge::EdgeConfig c = edge_config()) {
        auto plan = net::plan_mtu(9000, 0);
        BOOST_REQUIRE(plan.has_value());
        auto r = edge::EdgeRole::create(
            {.vtep = vtep(1),
             .server_id = server,
             .mtu = *plan,
             .vtep_config = {},
             .tunnel = std::nullopt,
             .edge = std::move(c),
             .outside_mac = port_mac,
             .clock = [this] { return now; },
             .epoch = 0x1234},
            [](std::span<const std::byte>, std::span<const std::byte, 64> sig, std::uint16_t) {
                return sig[0] == good_signature;
            },
            underlay, port, nullptr);
        BOOST_REQUIRE_MESSAGE(r.has_value(), (r ? "" : r.error()));
        role = std::move(*r);
    }

    auto load() -> void {
        BOOST_REQUIRE((role->edge_mapping(mapping_frame(snapshot(9, 100))) == oar::Status::ok));
        role->poll();
    }
    auto resolve_router() -> void {
        role->tick(now);
        std::vector<std::byte> reply;
        ak::wire::Writer w{reply};
        w.bytes(port_mac);
        w.bytes(router_mac);
        w.be16(nb::ethertype_arp);
        w.be16(1);
        w.be16(nb::ethertype_ipv4);
        w.u8(6);
        w.u8(4);
        w.be16(nb::arp_op_reply);
        w.bytes(router_mac);
        w.bytes(ep::ip4(192, 0, 2, 1));
        w.bytes(port_mac);
        w.bytes(outside4);
        role->outside(reply, now);
        port.sent.clear();
    }
};

auto tcp4(const ep::Ip4& s, const ep::Ip4& d) -> std::vector<std::byte> {
    return ep::ethernet(ep::ipv4_packet(s, d, pk::ipproto_tcp, ep::tcp(40000, 443, 20), 63));
}

}  // namespace

BOOST_AUTO_TEST_SUITE(edge_role, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(creation_checks) {
    auto plan = net::plan_mtu(9000, 0);
    Underlay u;
    Port p;
    const auto verify = [](std::span<const std::byte>, std::span<const std::byte, 64>,
                           std::uint16_t) { return true; };
    edge::EdgeRoleConfig c;
    c.vtep = vtep(1);
    c.server_id = server;
    c.mtu = *plan;
    c.edge = edge_config();
    auto ok = edge::EdgeRole::create(c, verify, u, p, nullptr);
    BOOST_REQUIRE(ok.has_value());
    BOOST_TEST((*ok)->epoch() != 0U);  // drawn at random
    auto bad = c;
    bad.server_id = 0;
    BOOST_TEST(!edge::EdgeRole::create(bad, verify, u, p, nullptr).has_value());
    bad = c;
    bad.vtep = {};
    BOOST_TEST(!edge::EdgeRole::create(bad, verify, u, p, nullptr).has_value());
    bad = c;
    bad.edge.interface.clear();
    BOOST_TEST(!edge::EdgeRole::create(bad, verify, u, p, nullptr).has_value());
    bad = c;
    bad.tunnel = net::TunnelConfig{};  // a plan without tunnel overhead
    BOOST_TEST(!edge::EdgeRole::create(bad, verify, u, p, nullptr).has_value());
    BOOST_TEST(!edge::EdgeRole::create(c, {}, u, p, nullptr).has_value());
}

BOOST_AUTO_TEST_CASE(helm_sees_an_edge_role) {
    Rig r;
    auto inv = r.role->function_inventory();
    BOOST_REQUIRE(inv.has_value());
    BOOST_TEST((inv->role == oar::Role::edge));
    BOOST_TEST((inv->vtep == vtep(1)));
    BOOST_TEST(inv->functions.empty());
    BOOST_TEST(oar::encode_inventory(*inv).has_value());
    BOOST_TEST((r.role->map_update({}) == oar::Status::unsupported));
    BOOST_TEST((r.role->prepare_function({}) == oar::Status::unsupported));
    BOOST_TEST((r.role->tunnel_peers({}) == oar::Status::unsupported));  // no tunnel here
    // Health: no next hop yet.
    auto h = r.role->health();
    BOOST_REQUIRE(h.has_value());
    BOOST_TEST((h->state == oar::HealthState::degraded));
    BOOST_TEST(h->fault_code == edge::edge_fault_no_next_hop);
    r.resolve_router();
    BOOST_TEST((r.role->health()->state == oar::HealthState::ok));
}

BOOST_AUTO_TEST_CASE(edge_mappings_are_checked_then_applied) {
    Rig r;
    auto st = r.role->edge_status();
    BOOST_REQUIRE(st.has_value());
    BOOST_TEST(st->epoch == 0x1234U);
    BOOST_TEST(st->snapshot_id == 0U);
    BOOST_TEST(st->capacity == 64U);
    BOOST_TEST(oar::encode_edge_status(*st).has_value());

    BOOST_TEST((r.role->edge_mapping(std::vector<std::byte>(10)) == oar::Status::failed));
    auto other = snapshot(9, 100);
    other.server_id = 8;
    BOOST_TEST((r.role->edge_mapping(mapping_frame(other)) == oar::Status::failed));
    auto unsigned_frame = snapshot(9, 100);
    unsigned_frame.signature.fill(std::byte{0});
    BOOST_TEST((r.role->edge_mapping(mapping_frame(unsigned_frame)) == oar::Status::failed));
    BOOST_TEST(r.role->counters().mapping_undecodable == 1U);
    BOOST_TEST(r.role->counters().mapping_wrong_server == 1U);
    BOOST_TEST(r.role->counters().mapping_bad_signature == 1U);

    r.load();
    st = r.role->edge_status();
    BOOST_TEST(st->snapshot_id == 9U);
    BOOST_TEST(st->applied_sequence == 100U);
    BOOST_TEST(st->entries == entries().size());
    BOOST_TEST(!st->gap);

    // A delta past the next sequence is held: ok, with the gap flagged.
    proto::EdgeMapping d{};
    d.server_id = server;
    d.key_id = 1;
    d.kind = proto::EdgeMappingKind::delta;
    d.from_sequence = 105;
    d.to_sequence = 105;
    d.entries = {entries()[0]};
    d.signature.fill(good_signature);
    BOOST_TEST((r.role->edge_mapping(mapping_frame(d)) == oar::Status::ok));
    BOOST_TEST(r.role->edge_status()->gap);
    // A snapshot too big for the table is refused and flags overflow.
    auto big = snapshot(10, 200);
    for (std::uint8_t i = 1; i <= 64; ++i) {
        proto::EdgeEntry e = entries()[4];  // nic_pub's address entry
        e.public_address[3] = std::byte{i};
        e.private_address[3] = std::byte{i};
        e.public_address[2] = std::byte{200};
        big.entries.push_back(e);
    }
    BOOST_TEST((r.role->edge_mapping(mapping_frame(big)) == oar::Status::failed));
    BOOST_TEST(r.role->counters().mapping_refused == 1U);
    BOOST_TEST(r.role->edge_status()->overflow);
}

// fleet-scale-networking Requirement 8.3 (task 14): an edge role takes
// the group that lists its VTEP and then only that group's slice (or the
// whole region's, group 0); a group that drops it leaves it in none.
BOOST_AUTO_TEST_CASE(edge_roles_take_only_their_groups_slice) {
    Rig r;
    const auto group_frame = [](std::uint32_t id, std::uint64_t version,
                                std::initializer_list<std::uint8_t> roles, bool good = true) {
        auto g = ak::test::edge_group::group(id, version, roles);
        g.signature.fill(good ? good_signature : std::byte{0});
        auto f = proto::encode_edge_group(g);
        BOOST_REQUIRE(f.has_value());
        return *f;
    };
    const auto grouped = [](std::uint64_t id, std::uint32_t group) {
        auto m = snapshot(id, id * 10);
        m.edge_group_id = group;
        return m;
    };
    // No group yet: group 7's slice is refused, the regional table taken.
    BOOST_TEST(!r.role->group_id().has_value());
    BOOST_TEST((r.role->edge_mapping(mapping_frame(grouped(1, 7))) == oar::Status::failed));
    BOOST_TEST(r.role->counters().mapping_wrong_group == 1U);
    BOOST_TEST((r.role->edge_mapping(mapping_frame(grouped(2, 0))) == oar::Status::ok));

    // vtep(1) is this role: group 7 lists it.
    BOOST_TEST((r.role->edge_group(group_frame(7, 1, {1, 2})) == oar::Status::ok));
    BOOST_TEST((r.role->group_id() == std::optional<std::uint32_t>{7}));
    BOOST_TEST((r.role->edge_mapping(mapping_frame(grouped(3, 7))) == oar::Status::ok));
    BOOST_TEST((r.role->edge_mapping(mapping_frame(grouped(4, 8))) == oar::Status::failed));
    BOOST_TEST(r.role->counters().mapping_wrong_group == 2U);
    r.role->poll();
    BOOST_TEST(r.role->edge_status()->snapshot_id == 3U);

    // Forged, or no newer: nothing changes.
    BOOST_TEST((r.role->edge_group(group_frame(7, 2, {2}, false)) == oar::Status::failed));
    BOOST_TEST((r.role->edge_group(group_frame(7, 1, {2})) == oar::Status::ok));
    BOOST_TEST((r.role->group_id() == std::optional<std::uint32_t>{7}));
    BOOST_TEST(r.role->counters().group_bad_signature == 1U);
    BOOST_TEST(r.role->counters().group_redelivered == 1U);

    // A newer version without this role: in no group again.
    BOOST_TEST((r.role->edge_group(group_frame(7, 2, {2})) == oar::Status::ok));
    BOOST_TEST(!r.role->group_id().has_value());
    BOOST_TEST((r.role->edge_mapping(mapping_frame(grouped(5, 7))) == oar::Status::failed));
    BOOST_TEST((r.role->edge_group(std::vector<std::byte>(8)) == oar::Status::failed));
    BOOST_TEST(r.role->counters().group_undecodable == 1U);
    BOOST_TEST(r.role->counters().group_applied == 2U);
}

// fleet-scale-networking task 15: a group flagged peer is kept as a
// forward target and never changes the role's own group; a transit frame
// from one of its roles is delivered, one from an unknown sender refused.
BOOST_AUTO_TEST_CASE(peer_groups_are_forward_targets_and_transit_is_delivered) {
    Rig r;
    r.load();
    const auto group_frame = [](std::uint32_t id, std::uint64_t version,
                                std::initializer_list<std::uint8_t> roles, bool peer) {
        auto g = ak::test::edge_group::group(id, version, roles);
        g.flags = peer ? proto::edge_group_flag_peer : 0;
        g.signature.fill(good_signature);
        auto f = proto::encode_edge_group(g);
        BOOST_REQUIRE(f.has_value());
        return *f;
    };
    BOOST_TEST((r.role->edge_group(group_frame(7, 1, {1}, false)) == oar::Status::ok));
    BOOST_TEST((r.role->edge_group(group_frame(9, 1, {0x91, 0x92}, true)) == oar::Status::ok));
    BOOST_TEST((r.role->edge_group(group_frame(9, 1, {0x93}, true)) == oar::Status::ok));  // stale
    BOOST_TEST((r.role->group_id() == std::optional<std::uint32_t>{7}));
    BOOST_TEST(r.role->peer_group_count() == 1U);
    BOOST_TEST(r.role->counters().peer_groups_applied == 1U);
    BOOST_TEST(r.role->counters().group_redelivered == 1U);
    const auto& transit = r.role->forwarder().transit_groups();
    BOOST_REQUIRE(transit.contains(9));
    BOOST_TEST((transit.at(9) == std::vector<net::Ipv6Address>{vtep(0x91), vtep(0x92)}));
    // The peer group's roles get keepalives, so forward mode sees them go.
    r.role->tick(r.now);
    BOOST_TEST(r.role->vtep().peers().size() >= 2U);

    const auto wrapped =
        geneve::encode({.vni = 0,
                        .nics = {},
                        .oam = false,
                        .transit = geneve::Transit{.family = 4, .address = pad(nic_pub)}},
                       tcp4(remote, nic_pub));
    BOOST_REQUIRE(wrapped.has_value());
    r.underlay.sent.clear();
    BOOST_TEST(r.role->receive(*wrapped, vtep(0x91), r.now));
    BOOST_REQUIRE(r.underlay.sent.size() == 1U);
    BOOST_TEST((r.underlay.sent[0].dst == vtep(2)));
    auto delivered = geneve::decode(r.underlay.sent[0].payload);
    BOOST_REQUIRE(delivered.has_value());
    BOOST_TEST(delivered->nics->dst.value == 0x11U);
    BOOST_TEST(r.role->forwarder().counters().edge_transit_in == 1U);
    BOOST_TEST(!r.role->receive(*wrapped, vtep(0x99), r.now));
    BOOST_TEST(r.role->counters().transit_refused == 1U);
}

BOOST_AUTO_TEST_CASE(host_traffic_goes_out_through_the_next_hop) {
    Rig r;
    r.load();
    auto datagram = geneve::encode(
        {.vni = vpc, .nics = {.src = geneve::NicId{0x11}, .dst = geneve::NicId{igw}}},
        tcp4(nic_priv, remote));
    BOOST_REQUIRE(datagram.has_value());
    // Before the router answers the frame cannot leave.
    BOOST_TEST(r.role->receive(*datagram, vtep(2), r.now));
    BOOST_TEST(r.role->link().counters().unresolved == 1U);
    r.resolve_router();
    BOOST_TEST(r.role->receive(*datagram, vtep(2), r.now));
    BOOST_REQUIRE(r.port.sent.size() == 1U);
    const auto& f = r.port.sent[0];
    BOOST_TEST(std::ranges::equal(std::span{f}.first(6), router_mac));
    BOOST_TEST(std::ranges::equal(std::span{f}.subspan(6, 6), port_mac));
    auto p = pk::parse(f);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST((p->src4 == nic_pub));
    BOOST_TEST(r.role->counters().host_frames == 2U);

    // The meter shows up in edge_usage.
    auto page = r.role->edge_usage(0);
    BOOST_REQUIRE(page.has_value());
    BOOST_REQUIRE(page->total == 1U);
    // Metered when the forwarder accepted it, the unresolved one included.
    BOOST_TEST(page->entries[0].packets_out == 2U);
    BOOST_TEST(std::to_integer<int>(page->entries[0].address[3]) == 9);
    BOOST_TEST(oar::encode_edge_usage_page(*page, 0).has_value());
}

BOOST_AUTO_TEST_CASE(outside_traffic_goes_to_the_owner) {
    Rig r;
    r.load();
    auto f = tcp4(remote, nic_pub);
    r.role->outside(f, r.now);
    BOOST_REQUIRE(r.underlay.sent.size() == 1U);
    BOOST_TEST((r.underlay.sent[0].dst == vtep(2)));
    auto g = geneve::decode(r.underlay.sent[0].payload);
    BOOST_REQUIRE(g.has_value());
    BOOST_TEST(g->vni == vpc);
    BOOST_TEST(g->nics->src.value == igw);
    BOOST_TEST(g->nics->dst.value == 0x11U);
    // ARP for the outside address is answered, never forwarded.
    std::vector<std::byte> ask;
    ak::wire::Writer w{ask};
    w.bytes(net::MacAddress{std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF},
                            std::byte{0xFF}, std::byte{0xFF}});
    w.bytes(router_mac);
    w.be16(nb::ethertype_arp);
    w.be16(1);
    w.be16(nb::ethertype_ipv4);
    w.u8(6);
    w.u8(4);
    w.be16(nb::arp_op_request);
    w.bytes(router_mac);
    w.bytes(ep::ip4(192, 0, 2, 1));
    w.bytes(net::MacAddress{});
    w.bytes(outside4);
    r.role->outside(ask, r.now);
    BOOST_TEST(r.role->link().counters().arp_replies == 1U);
    BOOST_TEST(r.underlay.sent.size() == 1U);
}

BOOST_AUTO_TEST_CASE(lan_edges_feed_the_responder) {
    auto c = edge_config();
    c.mode = edge::EdgeMode::on_link;
    c.lan_edges = {vtep(1), vtep(8)};
    Rig r{c};
    r.load();
    // The other LAN edge is a Vtep peer: keepalives go to it.
    r.role->tick(r.now);
    BOOST_TEST(std::ranges::any_of(r.underlay.sent,
                                   [](const Underlay::Sent& s) { return s.dst == vtep(8); }));
    // A pending peer counts: the role claims only what it wins against
    // vtep(8) until vtep(8) is known down, then it owns everything and
    // announces what it gained.
    const net::EdgeAddress eip{.family = 4, .address = pad(nic_pub)};
    BOOST_TEST(r.role->link().counters().gratuitous_arp == 0U);
    r.now += std::chrono::seconds{10};  // past the keepalive grace, no keepalive heard
    r.role->tick(r.now);
    BOOST_TEST(r.role->link().owns(eip));
    // vtep(8) won some of the table's addresses while it counted (had it
    // not counted, the role would have owned them all along and announced
    // nothing): the role announces them now.
    BOOST_TEST(r.role->link().counters().gratuitous_arp >= 1U);
}

// The whole OarLink path: helm reads status and meters from a live role.
BOOST_AUTO_TEST_CASE(over_the_sideband) {
    Rig r;
    r.load();
    auto [helm_b, oar_b] = ak::helm::InProcessBinding::make_pair();
    const ak::helm::LinkAddress addr{
        .local_addr = 0x10, .peer_addr = 0x20, .local_eid = 8, .peer_eid = 9};
    ak::helm::OarLink link{*helm_b, {.address = addr, .mtu = 64, .timeout = 2s}};
    ak::helm::OarEndpoint endpoint{*oar_b, {.address = addr.reversed(), .mtu = 64, .timeout = {}}};
    std::jthread serve{[&](const std::stop_token& stop) {
        while (!stop.stop_requested()) {
            static_cast<void>(endpoint.serve_one(*r.role, 20ms));
        }
    }};
    auto st = link.edge_status();
    BOOST_REQUIRE(st.has_value());
    BOOST_TEST(st->snapshot_id == 9U);
    BOOST_TEST(link.edge_mapping(mapping_frame(snapshot(11, 300))).has_value());
    auto usage = link.edge_usage();
    BOOST_REQUIRE(usage.has_value());
    BOOST_TEST(usage->empty());
    auto inv = link.function_inventory();
    BOOST_REQUIRE(inv.has_value());
    BOOST_TEST((inv->role == oar::Role::edge));
}

BOOST_AUTO_TEST_SUITE_END()
