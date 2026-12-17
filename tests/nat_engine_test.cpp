// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ Requirement 5 (task 8): the NAT
// engine on a fake clock: translation both ways with every checksum
// checked whole, port choice and reuse per destination, exhaustion and
// pressure, timeouts, ICMP echo and errors, fragments, and block, gateway
// and NIC removal.

#define BOOST_TEST_MODULE nat_engine_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <set>
#include <vector>

#include "edge_packets.hpp"
#include "oar/net/flow_table.hpp"
#include "oar/net/nat_engine.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/security_engine.hpp"
#include "test_support.hpp"

namespace nat = ak::oar::net::nat;
namespace pk = ak::oar::net::packet;
namespace sec = ak::oar::net::security;
namespace ep = ak::test::edge;
using ak::test::unit_timeout_seconds;

namespace {

constexpr ak::oar::net::SipKey test_key{1, 2};
constexpr std::uint32_t vni = 7;
constexpr std::uint64_t gw_id = 0x9001;
constexpr std::uint64_t nic_a = 0x100;
constexpr std::uint64_t nic_b = 0x200;

const auto priv_a = ep::ip4(10, 0, 1, 5);
const auto priv_b = ep::ip4(10, 0, 1, 6);
const auto nat1 = ep::ip4(10, 0, 0, 9);
const auto nat2 = ep::ip4(10, 0, 0, 10);
const auto remote = ep::ip4(198, 51, 100, 20);
const auto remote2 = ep::ip4(198, 51, 100, 21);
const auto router = ep::ip4(192, 0, 2, 1);

struct Fixture {
    explicit Fixture(std::uint32_t budget = 4096)
        : engine{{.budget = budget, .default_nic_flows = budget}, test_key}, nat{engine, 1} {
        engine.attach(nic_a);
        engine.attach(nic_b);
        nat.set_gateways(vni, std::vector<nat::NatGateway>{
                                  {.id = gw_id, .addresses = {nat1, nat2}, .blocks = {{0, 0}}}});
    }
    sec::SecurityEngine engine;
    nat::NatEngine nat;
};

auto frame(const ep::Ip4& src, const ep::Ip4& dst, std::uint8_t protocol, std::vector<std::byte> l4,
           std::uint16_t flags_offset = 0, bool fill = true) -> std::vector<std::byte> {
    return ep::ethernet(
        ep::ipv4_packet(src, dst, protocol, std::move(l4), 64, flags_offset, {}, fill));
}

auto echo(std::uint8_t type, std::uint16_t id) -> std::vector<std::byte> {
    std::vector<std::byte> rest(4 + 8);
    ep::put16(rest, 0, id);
    ep::put16(rest, 2, 1);
    return ep::icmp(type, 0, rest);
}

auto parsed(const std::vector<std::byte>& f) -> pk::ParsedPacket {
    auto p = pk::parse(f);
    BOOST_REQUIRE(p.has_value());
    return *p;
}

// Sends `f` from `nic` and returns the translated frame, which must pass
// every checksum.
auto out(Fixture& fx, std::uint64_t nic, std::vector<std::byte> f, sec::Seconds now)
    -> std::vector<std::byte> {
    const auto p = parsed(f);
    const auto r = fx.nat.outbound(nic, vni, gw_id, f, p, now);
    BOOST_REQUIRE_MESSAGE(r.has_value(), nat::to_string(r.error()));
    BOOST_TEST(ep::checksums_ok(f));
    return f;
}

auto src_of(const std::vector<std::byte>& f) -> ep::Ip4 {
    return parsed(f).src4;
}

auto sport_of(const std::vector<std::byte>& f) -> std::uint16_t {
    const auto p = parsed(f);
    return p.protocol == pk::ipproto_icmp ? p.l4->icmp_id : p.l4->src_port;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(nat_engine, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(udp_out_and_back) {
    Fixture fx;
    const auto sent =
        out(fx, nic_a, frame(priv_a, remote, pk::ipproto_udp, ep::udp(40000, 53, 20)), 10);
    const auto nat_address = src_of(sent);
    const auto port = sport_of(sent);
    BOOST_TEST((nat_address == nat1));  // block 0 of the first address
    BOOST_TEST(port >= 1024U);
    BOOST_TEST(port < 2048U);
    BOOST_TEST((sent == frame(nat1, remote, pk::ipproto_udp, ep::udp(port, 53, 20))));
    // The flow keeps its port.
    const auto again =
        out(fx, nic_a, frame(priv_a, remote, pk::ipproto_udp, ep::udp(40000, 53, 3)), 11);
    BOOST_TEST(sport_of(again) == port);
    // The reply goes back to the NIC, translated whole.
    auto reply = frame(remote, nat1, pk::ipproto_udp, ep::udp(53, port, 40));
    const auto r = fx.nat.inbound(vni, gw_id, reply, parsed(reply), 12);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(*r == nic_a);
    BOOST_TEST((reply == frame(remote, priv_a, pk::ipproto_udp, ep::udp(53, 40000, 40))));
    const auto m = fx.nat.meter(gw_id);
    BOOST_REQUIRE(m.has_value());
    BOOST_TEST(m->blocks_held == 1U);
    BOOST_TEST(m->flows_in_use == 1U);
    BOOST_TEST(m->busiest_ports == 1U);
    // From another remote port, nothing comes in.
    auto stray = frame(remote, nat1, pk::ipproto_udp, ep::udp(54, port, 4));
    BOOST_TEST(
        (fx.nat.inbound(vni, gw_id, stray, parsed(stray), 12).error() == nat::NatDrop::no_flow));
}

BOOST_AUTO_TEST_CASE(tcp_times_out_at_350_seconds_established) {
    Fixture fx;
    const auto tcp = [](std::uint16_t sport, std::uint16_t dport, std::uint8_t flags) {
        auto t = ep::tcp(sport, dport);
        t[13] = std::byte{flags};
        return t;
    };
    const auto sent =
        out(fx, nic_a, frame(priv_a, remote, pk::ipproto_tcp, tcp(40000, 443, pk::tcp_syn)), 0);
    const auto port = sport_of(sent);
    const auto in = [&](std::uint8_t flags, sec::Seconds now) {
        auto f = frame(remote, nat1, pk::ipproto_tcp, tcp(443, port, flags));
        return fx.nat.inbound(vni, gw_id, f, parsed(f), now).has_value();
    };
    BOOST_TEST(in(pk::tcp_syn | pk::tcp_ack, 1));
    static_cast<void>(
        out(fx, nic_a, frame(priv_a, remote, pk::ipproto_tcp, tcp(40000, 443, pk::tcp_ack)), 2));
    BOOST_TEST(in(pk::tcp_ack, 2 + 349));
    BOOST_TEST(!in(pk::tcp_ack, 2 + 349 + 350));
}

BOOST_AUTO_TEST_CASE(udp_times_out_at_60_seconds) {
    Fixture fx;
    const auto sent = out(fx, nic_a, frame(priv_a, remote, pk::ipproto_udp, ep::udp(40000, 53)), 0);
    auto reply = frame(remote, nat1, pk::ipproto_udp, ep::udp(53, sport_of(sent)));
    auto copy = reply;
    BOOST_TEST(fx.nat.inbound(vni, gw_id, copy, parsed(copy), 59).has_value());
    BOOST_TEST(!fx.nat.inbound(vni, gw_id, reply, parsed(reply), 59 + 60).has_value());
    fx.engine.poll(59 + 60);
    BOOST_TEST(fx.nat.meter(gw_id)->flows_in_use == 0U);
    BOOST_TEST(fx.nat.meter(gw_id)->busiest_ports == 0U);
}

// Endpoint-dependent mapping (Requirement 5.5): one block gives 1,024
// flows per destination, ports are reused across destinations, and the
// 1,025th flow to one destination is drop_nat_ports with pressure.
BOOST_AUTO_TEST_CASE(ports_per_destination_and_exhaustion) {
    Fixture fx;
    std::set<std::uint16_t> ports;
    for (std::uint16_t i = 0; i < nat::block_ports; ++i) {
        const auto sent = out(fx, nic_a,
                              frame(priv_a, remote, pk::ipproto_udp,
                                    ep::udp(static_cast<std::uint16_t>(20000 + i), 53)),
                              0);
        BOOST_TEST((src_of(sent) == nat1));
        ports.insert(sport_of(sent));
    }
    BOOST_TEST(ports.size() == nat::block_ports);
    BOOST_TEST(*ports.begin() == 1024U);
    BOOST_TEST(*ports.rbegin() == 2047U);
    auto full = frame(priv_a, remote, pk::ipproto_udp, ep::udp(30000, 53));
    const auto before = full;
    BOOST_TEST(
        (fx.nat.outbound(nic_a, vni, gw_id, full, parsed(full), 0).error() == nat::NatDrop::ports));
    BOOST_TEST((full == before));
    // Another destination still has every port.
    for (std::uint16_t i = 0; i < 16; ++i) {
        static_cast<void>(out(fx, nic_b,
                              frame(priv_b, remote2, pk::ipproto_udp,
                                    ep::udp(static_cast<std::uint16_t>(20000 + i), 53)),
                              0));
    }
    const auto usage = fx.nat.usage();
    BOOST_REQUIRE(usage.size() == 1U);
    BOOST_TEST(usage.front().vni == vni);
    BOOST_TEST(usage.front().gateway_id == gw_id);
    BOOST_TEST(usage.front().meter.flows_in_use == nat::block_ports + 16U);
    BOOST_TEST(usage.front().meter.busiest_ports == nat::block_ports);
    BOOST_TEST(usage.front().meter.drop_nat_ports == 1U);
    BOOST_TEST(usage.front().meter.pressure);
    BOOST_TEST(!fx.nat.usage().front().meter.pressure);  // cleared by the read
}

BOOST_AUTO_TEST_CASE(icmp_echo_by_identifier) {
    Fixture fx;
    const auto sent = out(fx, nic_a, frame(priv_a, remote, pk::ipproto_icmp, echo(8, 0x4242)), 0);
    const auto id = sport_of(sent);
    BOOST_TEST(id >= 1024U);
    BOOST_TEST((sent == frame(nat1, remote, pk::ipproto_icmp, echo(8, id))));
    auto reply = frame(remote, nat1, pk::ipproto_icmp, echo(0, id));
    const auto r = fx.nat.inbound(vni, gw_id, reply, parsed(reply), 1);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((reply == frame(remote, priv_a, pk::ipproto_icmp, echo(0, 0x4242))));
    // An echo request from outside opens nothing.
    auto ping_in = frame(remote, nat1, pk::ipproto_icmp, echo(8, id));
    BOOST_TEST(!fx.nat.inbound(vni, gw_id, ping_in, parsed(ping_in), 1).has_value());
}

BOOST_AUTO_TEST_CASE(other_protocols_are_dropped) {
    Fixture fx;
    auto gre = frame(priv_a, remote, 47, std::vector<std::byte>(8), 0, false);
    BOOST_TEST((fx.nat.outbound(nic_a, vni, gw_id, gre, parsed(gre), 0).error() ==
                nat::NatDrop::protocol));
    // An echo reply from a guest is no echo request.
    auto pong = frame(priv_a, remote, pk::ipproto_icmp, echo(0, 1));
    BOOST_TEST((fx.nat.outbound(nic_a, vni, gw_id, pong, parsed(pong), 0).error() ==
                nat::NatDrop::protocol));
    BOOST_TEST(fx.nat.meter(gw_id)->drop_nat_protocol == 2U);
    // Unknown gateway, or the gateway of another VNI.
    auto u = frame(priv_a, remote, pk::ipproto_udp, ep::udp(1, 2));
    BOOST_TEST(
        (fx.nat.outbound(nic_a, vni, 0x9999, u, parsed(u), 0).error() == nat::NatDrop::no_gateway));
    BOOST_TEST((fx.nat.outbound(nic_a, vni + 1, gw_id, u, parsed(u), 0).error() ==
                nat::NatDrop::no_gateway));
    // An unattached NIC holds no flows.
    BOOST_TEST(
        (fx.nat.outbound(0x999, vni, gw_id, u, parsed(u), 0).error() == nat::NatDrop::no_flow));
}

// Path MTU discovery both ways (Requirement 9 through Requirement 5).
BOOST_AUTO_TEST_CASE(icmp_errors_through_their_quotes) {
    Fixture fx;
    const auto guest_packet =
        ep::ipv4_packet(priv_a, remote, pk::ipproto_tcp, ep::tcp(40000, 443, 1400));
    const auto sent = out(fx, nic_a, ep::ethernet(guest_packet), 0);
    const auto port = sport_of(sent);
    const auto as_sent = ep::ipv4_packet(nat1, remote, pk::ipproto_tcp, ep::tcp(port, 443, 1400));
    // A router's "fragmentation needed" about it comes back to the guest
    // quoting the packet the guest sent.
    auto ptb = frame(router, nat1, pk::ipproto_icmp, ep::icmp_error(3, 4, as_sent, 548));
    const auto r = fx.nat.inbound(vni, gw_id, ptb, parsed(ptb), 1);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(*r == nic_a);
    BOOST_TEST(
        (ptb == frame(router, priv_a, pk::ipproto_icmp, ep::icmp_error(3, 4, guest_packet, 548))));
    // An error quoting another port of the NAT address finds nothing.
    const auto other = ep::ipv4_packet(nat1, remote, pk::ipproto_tcp,
                                       ep::tcp(static_cast<std::uint16_t>(port ^ 1U), 443));
    auto stray = frame(router, nat1, pk::ipproto_icmp, ep::icmp_error(3, 4, other, 48));
    BOOST_TEST(!fx.nat.inbound(vni, gw_id, stray, parsed(stray), 1).has_value());
    // A guest's error about a reply it received goes out quoting the
    // reply as the remote sent it.
    const auto reply_seen =
        ep::ipv4_packet(remote, priv_a, pk::ipproto_tcp, ep::tcp(443, 40000, 9));
    const auto reply_sent = ep::ipv4_packet(remote, nat1, pk::ipproto_tcp, ep::tcp(443, port, 9));
    const auto guest_error =
        out(fx, nic_a,
            frame(priv_a, remote, pk::ipproto_icmp, ep::icmp_error(3, 3, reply_seen, 48)), 2);
    BOOST_TEST((guest_error ==
                frame(nat1, remote, pk::ipproto_icmp, ep::icmp_error(3, 3, reply_sent, 48))));
    // One about a packet no NAT flow carried is dropped.
    const auto unknown = ep::ipv4_packet(remote, priv_a, pk::ipproto_udp, ep::udp(9, 9));
    auto bad = frame(priv_a, remote, pk::ipproto_icmp, ep::icmp_error(3, 3, unknown, 28));
    BOOST_TEST(
        (fx.nat.outbound(nic_a, vni, gw_id, bad, parsed(bad), 2).error() == nat::NatDrop::no_flow));
}

// Later fragments follow their first fragment's translation (Requirement 5.5).
BOOST_AUTO_TEST_CASE(fragments_follow_the_first) {
    Fixture fx;
    const auto l4 = ep::udp(40000, 53, 100);
    const auto first = out(fx, nic_a, frame(priv_a, remote, pk::ipproto_udp, l4, 0x2000), 0);
    const auto port = sport_of(first);
    const auto later = out(fx, nic_a, frame(priv_a, remote, pk::ipproto_udp, l4, 0x0010, false), 1);
    BOOST_TEST((later == frame(nat1, remote, pk::ipproto_udp, l4, 0x0010, false)));
    // A later fragment of an unknown datagram is dropped.
    auto orphan = frame(priv_b, remote, pk::ipproto_udp, l4, 0x0010, false);
    BOOST_TEST((fx.nat.outbound(nic_b, vni, gw_id, orphan, parsed(orphan), 1).error() ==
                nat::NatDrop::no_flow));
    // Inbound: the reply's first fragment, then its later one.
    const auto rl4 = ep::udp(53, port, 100);
    auto rfirst = frame(remote, nat1, pk::ipproto_udp, rl4, 0x2000);
    BOOST_TEST(fx.nat.inbound(vni, gw_id, rfirst, parsed(rfirst), 2).value() == nic_a);
    auto rlater = frame(remote, nat1, pk::ipproto_udp, rl4, 0x0010, false);
    BOOST_TEST(fx.nat.inbound(vni, gw_id, rlater, parsed(rlater), 2).value() == nic_a);
    BOOST_TEST((rlater == frame(remote, priv_a, pk::ipproto_udp, rl4, 0x0010, false)));
    // After 30 s the record is gone.
    auto stale = frame(remote, nat1, pk::ipproto_udp, rl4, 0x0010, false);
    BOOST_TEST(
        !fx.nat.inbound(vni, gw_id, stale, parsed(stale), 2 + nat::fragment_timeout).has_value());
}

// Blocks taken away flush their flows; a gateway removed flushes all.
BOOST_AUTO_TEST_CASE(block_and_gateway_removal) {
    Fixture fx;
    nat::NatGateway g{.id = gw_id, .addresses = {nat1, nat2}, .blocks = {{0, 0}, {1, 3}}};
    fx.nat.set_gateways(vni, std::vector{g});
    std::set<std::pair<std::uint8_t, std::uint16_t>> seen;  // (address last byte, block)
    std::vector<std::vector<std::byte>> sent;
    for (std::uint16_t i = 0; i < 64; ++i) {
        sent.push_back(out(fx, nic_a,
                           frame(priv_a, remote, pk::ipproto_udp,
                                 ep::udp(static_cast<std::uint16_t>(20000 + i), 53)),
                           0));
        const auto a = src_of(sent.back());
        const auto port = sport_of(sent.back());
        seen.emplace(std::to_integer<std::uint8_t>(a[3]), (port - 1024U) / 1024U);
    }
    // Both owned blocks are used, and only they.
    BOOST_TEST((seen == std::set<std::pair<std::uint8_t, std::uint16_t>>{{9, 0}, {10, 3}}));
    const std::uint32_t total = fx.nat.meter(gw_id)->flows_in_use;
    BOOST_TEST(total == 64U);
    // Take away (nat2, block 3).
    g.blocks = {{0, 0}};
    fx.nat.set_gateways(vni, std::vector{g});
    BOOST_TEST(fx.nat.meter(gw_id)->blocks_held == 1U);
    std::uint32_t kept = 0;
    for (const auto& s : sent) {
        auto reply = frame(remote, src_of(s), pk::ipproto_udp, ep::udp(53, sport_of(s)));
        const bool live = fx.nat.inbound(vni, gw_id, reply, parsed(reply), 1).has_value();
        BOOST_TEST(live == (src_of(s) == nat1));
        kept += live ? 1U : 0U;
    }
    BOOST_TEST(fx.nat.meter(gw_id)->flows_in_use == kept);
    // The gateway removed: every flow goes, the engine's table too.
    fx.nat.clear(vni);
    BOOST_TEST(!fx.nat.meter(gw_id).has_value());
    BOOST_TEST(fx.engine.flows().size() == 0U);
    auto u = frame(priv_a, remote, pk::ipproto_udp, ep::udp(1, 2));
    BOOST_TEST(
        (fx.nat.outbound(nic_a, vni, gw_id, u, parsed(u), 2).error() == nat::NatDrop::no_gateway));
}

// A NIC that detaches (moves away, or the role restarts) loses its NAT
// flows; new connections work at once (Requirement 5.8).
BOOST_AUTO_TEST_CASE(nic_detach_loses_its_flows) {
    Fixture fx;
    const auto sent = out(fx, nic_a, frame(priv_a, remote, pk::ipproto_udp, ep::udp(40000, 53)), 0);
    static_cast<void>(
        out(fx, nic_b, frame(priv_b, remote, pk::ipproto_udp, ep::udp(40000, 53)), 0));
    BOOST_TEST(fx.nat.meter(gw_id)->flows_in_use == 2U);
    fx.engine.detach(nic_a);
    BOOST_TEST(fx.nat.meter(gw_id)->flows_in_use == 1U);
    auto reply = frame(remote, nat1, pk::ipproto_udp, ep::udp(53, sport_of(sent)));
    BOOST_TEST(!fx.nat.inbound(vni, gw_id, reply, parsed(reply), 1).has_value());
    fx.engine.attach(nic_a);
    static_cast<void>(
        out(fx, nic_a, frame(priv_a, remote, pk::ipproto_udp, ep::udp(40000, 53)), 1));
}

// NAT flows share the role's budget (Requirement 5.7).
BOOST_AUTO_TEST_CASE(flow_budget_is_shared) {
    Fixture fx{4};
    for (std::uint16_t i = 0; i < 4; ++i) {
        // Replied, so not embryonic: nothing to evict.
        const auto sent = out(fx, nic_a,
                              frame(priv_a, remote, pk::ipproto_udp,
                                    ep::udp(static_cast<std::uint16_t>(100 + i), 53)),
                              0);
        auto reply = frame(remote, nat1, pk::ipproto_udp, ep::udp(53, sport_of(sent)));
        BOOST_REQUIRE(fx.nat.inbound(vni, gw_id, reply, parsed(reply), 0).has_value());
    }
    auto u = frame(priv_a, remote, pk::ipproto_udp, ep::udp(999, 53));
    const auto r = fx.nat.outbound(nic_a, vni, gw_id, u, parsed(u), 0);
    BOOST_TEST((r.error() == nat::NatDrop::flow_limit || r.error() == nat::NatDrop::flow_budget));
    BOOST_TEST(fx.nat.meter(gw_id)->flows_in_use == 4U);
}

BOOST_AUTO_TEST_SUITE_END()
