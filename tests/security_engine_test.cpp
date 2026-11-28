// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-security-groups/ Requirements 1.4-1.6, 2, 3, 4.5 and 6
// (task 5): the SecurityEngine's verdicts, flows, fragments, related ICMP,
// membership flushing and meters, then the VSwitch hooks: where rules run
// on transmit and receive, the enforcement bit, local responders, group
// frames and policy refusal.

#define BOOST_TEST_MODULE security_engine_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <vector>

#include "common/wire.hpp"
#include "net_frames.hpp"
#include "oar/net/geneve.hpp"
#include "oar/net/mapping_table.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/security_engine.hpp"
#include "oar/net/vswitch.hpp"
#include "proto/security_policy.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace geneve = ak::oar::net::geneve;
namespace nb = ak::oar::net::neighbor;
namespace pk = ak::oar::net::packet;
namespace sec = ak::oar::net::security;
namespace proto = ak::proto;
namespace fr = ak::test::frames;
using ak::test::unit_timeout_seconds;
using geneve::NicId;
using proto::SecurityRule;
using sec::Direction;
using sec::Verdict;

namespace {

constexpr std::uint32_t vpc = 100;
constexpr std::uint64_t web = 0x5600;
constexpr std::uint64_t app = 0x5601;
constexpr std::uint16_t ssh = 22;
constexpr std::uint16_t https = 443;
constexpr std::uint16_t dns = 53;
constexpr std::uint16_t client = 40000;
constexpr std::size_t ethernet_header_size = 14;
constexpr std::uint16_t more_fragments = 0x2000;

// NICs: a (1) and b (2) are local in the VSwitch tests, c (3) remote.
constexpr NicId nic_a{1};
constexpr NicId nic_b{2};
constexpr NicId nic_c{3};

auto mac_of(NicId id) -> net::MacAddress {
    net::MacAddress m{};
    m[0] = std::byte{0x02};
    m[5] = static_cast<std::byte>(id.value);
    return m;
}

auto ip4(std::uint64_t last) -> nb::Ipv4Address {
    return {std::byte{10}, std::byte{0}, std::byte{0}, static_cast<std::byte>(last)};
}

auto ip6(std::uint64_t last) -> net::Ipv6Address {
    net::Ipv6Address a{};
    a[0] = std::byte{0xfd};
    a[1] = std::byte{0x10};
    a[15] = static_cast<std::byte>(last);
    return a;
}

// Keeps a frame alive to the end of the run: parsed packets are views.
auto kept(std::vector<std::byte> frame) -> std::span<const std::byte> {
    static std::deque<std::vector<std::byte>> frames;
    return frames.emplace_back(std::move(frame));
}

auto parsed(std::vector<std::byte> frame) -> pk::ParsedPacket {
    auto p = pk::parse(kept(std::move(frame)));
    BOOST_REQUIRE(p.has_value());
    return *p;
}

// A TCP segment between the guest addresses of two NICs.
auto tcp4(NicId from, NicId to, std::uint16_t sport, std::uint16_t dport,
          std::uint8_t flags = pk::tcp_syn) -> std::vector<std::byte> {
    return fr::ipv4(mac_of(to), mac_of(from), ip4(from.value), ip4(to.value), pk::ipproto_tcp,
                    fr::tcp(sport, dport, {}, flags));
}

auto udp4(NicId from, NicId to, std::uint16_t sport, std::uint16_t dport,
          std::uint16_t fragment = fr::ipv4_dont_fragment, std::uint16_t id = 0)
    -> std::vector<std::byte> {
    return fr::ipv4(mac_of(to), mac_of(from), ip4(from.value), ip4(to.value), pk::ipproto_udp,
                    fr::udp(sport, dport, std::vector<std::byte>(16)), fragment, id);
}

auto udp6(NicId from, NicId to, std::uint16_t sport, std::uint16_t dport)
    -> std::vector<std::byte> {
    return fr::ipv6(mac_of(to), mac_of(from), ip6(from.value), ip6(to.value), pk::ipproto_udp,
                    fr::udp(sport, dport, {}));
}

auto ping4(NicId from, NicId to, std::uint8_t type, std::uint16_t id) -> std::vector<std::byte> {
    std::vector<std::byte> m;
    ak::wire::Writer w{m};
    w.u8(type);
    w.u8(0);
    w.be16(0);
    w.be16(id);
    w.be16(1);
    return fr::ipv4(mac_of(to), mac_of(from), ip4(from.value), ip4(to.value), pk::ipproto_icmp, m);
}

// An ICMPv4 destination unreachable from `from` to `to` quoting `sent`
// (an Ethernet frame), cut to the IP header and eight L4 bytes.
auto unreachable4(NicId from, NicId to, const std::vector<std::byte>& sent)
    -> std::vector<std::byte> {
    std::vector<std::byte> m;
    ak::wire::Writer w{m};
    w.u8(pk::icmp_destination_unreachable);
    w.u8(3);
    w.be16(0);
    w.be32(0);
    w.bytes(std::span{sent}.subspan(ethernet_header_size,
                                    pk::ipv4_min_header_size + pk::quoted_l4_size));
    return fr::ipv4(mac_of(to), mac_of(from), ip4(from.value), ip4(to.value), pk::ipproto_icmp, m);
}

auto rule(std::uint8_t protocol, std::uint16_t from, std::uint16_t to, std::uint8_t length = 0,
          const net::Ipv6Address& peer = {}, bool ipv6 = false) -> SecurityRule {
    SecurityRule r{.protocol = protocol,
                   .family = ipv6 ? proto::security_family_ipv6 : proto::security_family_ipv4,
                   .length = length,
                   .from = from,
                   .to = to};
    std::ranges::copy(peer, r.peer.begin());
    return r;
}

auto group_peer(std::uint8_t protocol, std::uint16_t from, std::uint16_t to, std::uint64_t group)
    -> SecurityRule {
    return {.protocol = protocol,
            .flags = proto::security_rule_peer_group,
            .from = from,
            .to = to,
            .peer = proto::security_group_peer(group)};
}

auto all_rule(bool ipv6 = false) -> SecurityRule {
    return {.flags = proto::security_rule_all_protocols,
            .family = ipv6 ? proto::security_family_ipv6 : proto::security_family_ipv4};
}

using Members = std::vector<proto::SecurityMember>;

auto policy(std::uint64_t version, std::vector<proto::SecurityGroup> groups, Members members,
            std::vector<proto::SecurityTracking> tracking = {})
    -> std::shared_ptr<const proto::SecurityPolicy> {
    return std::make_shared<const proto::SecurityPolicy>(
        proto::SecurityPolicy{.server_id = 1,
                              .key_id = 1,
                              .vni = vpc,
                              .policy_version = version,
                              .groups = std::move(groups),
                              .members = std::move(members),
                              .tracking = std::move(tracking)});
}

// web: inbound TCP 22 and 443 from anywhere, outbound UDP 53 anywhere.
auto web_group() -> proto::SecurityGroup {
    return {.group_id = web,
            .inbound = {rule(proto::security_protocol_tcp, ssh, ssh),
                        rule(proto::security_protocol_tcp, https, https)},
            .outbound = {rule(proto::security_protocol_udp, dns, dns)}};
}

// app: inbound TCP 443 from members of web only, ICMP echo out.
auto app_group() -> proto::SecurityGroup {
    return {.group_id = app,
            .inbound = {group_peer(proto::security_protocol_tcp, https, https, web)},
            .outbound = {rule(proto::security_protocol_icmp, pk::icmp_echo_request,
                              proto::security_icmp_any)}};
}

struct EngineFixture {
    EngineFixture() {
        engine.attach(nic_a.value);
        BOOST_REQUIRE(engine.set_policy(
            vpc,
            policy(1, {web_group(), app_group()}, {{nic_a.value, {web}}, {nic_c.value, {web}}}),
            locals));
    }

    auto check(Direction d, const pk::ParsedPacket& p, std::uint64_t owner = 0) -> Verdict {
        return engine.check(nic_a.value, vpc, d, p, owner, now);
    }
    [[nodiscard]] auto meter() const -> sec::SecurityMeter {
        const auto m = engine.meter(nic_a.value);
        BOOST_REQUIRE(m.has_value());
        return *m;
    }

    sec::SecurityEngine engine{
        {.budget = 64, .default_nic_flows = 16, .nic_fragments = 4, .role_fragments = 8},
        net::SipKey{1, 2}};
    std::vector<std::uint64_t> locals{nic_a.value};
    sec::Seconds now{1000};
};

}  // namespace

BOOST_AUTO_TEST_SUITE(engine, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(no_membership_denies_everything) {
    sec::SecurityEngine e{{.budget = 8}, net::SipKey{}};
    e.attach(nic_a.value);
    const auto out = parsed(udp4(nic_a, nic_c, client, dns));
    // No policy for the VNI at all.
    BOOST_TEST(
        (e.check(nic_a.value, vpc, Direction::outbound, out, 0, 1) == Verdict::drop_no_group));
    // A policy that lists the NIC in no group.
    BOOST_REQUIRE(e.set_policy(vpc, policy(1, {web_group()}, {{nic_c.value, {web}}}),
                               std::vector<std::uint64_t>{nic_a.value}));
    BOOST_TEST(
        (e.check(nic_a.value, vpc, Direction::outbound, out, 0, 1) == Verdict::drop_no_group));
    BOOST_TEST(e.meter(nic_a.value)->drop_no_group == 2U);
    // An unattached NIC is refused and counted nowhere.
    BOOST_TEST(
        (e.check(nic_b.value, vpc, Direction::outbound, out, 0, 1) == Verdict::drop_no_group));
    BOOST_TEST(!e.meter(nic_b.value).has_value());
}

BOOST_FIXTURE_TEST_CASE(replies_follow_an_outbound_flow, EngineFixture) {
    // a resolves a name: allowed out by the UDP 53 rule, the reply comes
    // back with no inbound UDP rule.
    BOOST_TEST(
        (check(Direction::outbound, parsed(udp4(nic_a, nic_c, client, dns))) == Verdict::allow));
    BOOST_TEST(
        (check(Direction::inbound, parsed(udp4(nic_c, nic_a, dns, client))) == Verdict::allow));
    // Another port from the same server is not part of the flow.
    BOOST_TEST((check(Direction::inbound, parsed(udp4(nic_c, nic_a, dns, client + 1))) ==
                Verdict::drop_rule));
    // Nor is new outbound traffic no rule allows.
    BOOST_TEST((check(Direction::outbound, parsed(udp4(nic_a, nic_c, client, dns + 1))) ==
                Verdict::drop_rule));
    const auto m = meter();
    BOOST_TEST(m.allowed_out == 1U);
    BOOST_TEST(m.allowed_in == 1U);
    BOOST_TEST(m.drop_in_rule == 1U);
    BOOST_TEST(m.drop_out_rule == 1U);
    BOOST_TEST(m.flows_in_use == 1U);
    const auto flows = engine.flows().flows();
    BOOST_REQUIRE(flows.size() == 1U);
    BOOST_TEST((flows[0].state == sec::FlowState::replied));
}

BOOST_FIXTURE_TEST_CASE(accepted_connections_answer_without_outbound_rules, EngineFixture) {
    BOOST_TEST(
        (check(Direction::inbound, parsed(tcp4(nic_c, nic_a, client, ssh))) == Verdict::allow));
    BOOST_TEST((check(Direction::outbound,
                      parsed(tcp4(nic_a, nic_c, ssh, client, pk::tcp_syn | pk::tcp_ack))) ==
                Verdict::allow));
    BOOST_TEST((check(Direction::inbound, parsed(tcp4(nic_c, nic_a, client, ssh, pk::tcp_ack))) ==
                Verdict::allow));
    const auto info = engine.flows().flows();
    BOOST_REQUIRE(info.size() == 1U);
    BOOST_TEST((info[0].state == sec::FlowState::tcp_established));
    BOOST_TEST(info[0].initiated_inbound);
    // a may not open a TCP connection of its own.
    BOOST_TEST((check(Direction::outbound, parsed(tcp4(nic_a, nic_c, client, ssh))) ==
                Verdict::drop_rule));
}

BOOST_FIXTURE_TEST_CASE(loose_pickup_starts_established, EngineFixture) {
    // A mid-stream segment the rules allow (after a role restart).
    BOOST_TEST((check(Direction::inbound, parsed(tcp4(nic_c, nic_a, client, https, pk::tcp_ack))) ==
                Verdict::allow));
    const auto info = engine.flows().flows();
    BOOST_REQUIRE(info.size() == 1U);
    BOOST_TEST((info[0].state == sec::FlowState::tcp_established));
    // One the rules do not allow starts nothing.
    BOOST_TEST((check(Direction::outbound, parsed(tcp4(nic_a, nic_c, client, https,
                                                       pk::tcp_ack))) == Verdict::drop_rule));
    BOOST_TEST(engine.flows().size() == 1U);
}

BOOST_AUTO_TEST_CASE(untracked_traffic_records_no_flow) {
    sec::SecurityEngine e{{.budget = 8}, net::SipKey{}};
    e.attach(nic_a.value);
    const proto::SecurityGroup open{.group_id = web,
                                    .inbound = {rule(proto::security_protocol_tcp, 0, 0xFFFF)},
                                    .outbound = {all_rule()}};
    BOOST_REQUIRE(e.set_policy(vpc, policy(1, {open}, {{nic_a.value, {web}}}),
                               std::vector<std::uint64_t>{nic_a.value}));
    // TCP: every port from and to anywhere both ways, so untracked.
    BOOST_TEST((e.check(nic_a.value, vpc, Direction::inbound, parsed(tcp4(nic_c, nic_a, 1, 2)), 0,
                        1) == Verdict::allow));
    BOOST_TEST(e.flows().size() == 0U);
    BOOST_TEST(sec::untracked(*e.rules(nic_a.value), pk::IpFamily::ipv4, pk::ipproto_tcp));
    // UDP is allowed out but not in: tracked, and its reply passes by the flow.
    BOOST_TEST(!sec::untracked(*e.rules(nic_a.value), pk::IpFamily::ipv4, pk::ipproto_udp));
    BOOST_TEST((e.check(nic_a.value, vpc, Direction::outbound, parsed(udp4(nic_a, nic_c, 5, 6)), 0,
                        1) == Verdict::allow));
    BOOST_TEST(e.flows().size() == 1U);
    // ICMP is always tracked, even though every protocol may leave.
    BOOST_TEST(
        (e.check(nic_a.value, vpc, Direction::outbound,
                 parsed(ping4(nic_a, nic_c, pk::icmp_echo_request, 7)), 0, 1) == Verdict::allow));
    BOOST_TEST(e.flows().size() == 2U);
    BOOST_TEST(
        (e.check(nic_a.value, vpc, Direction::inbound,
                 parsed(ping4(nic_c, nic_a, pk::icmp_echo_reply, 7)), 0, 1) == Verdict::allow));
    BOOST_TEST(
        (e.check(nic_a.value, vpc, Direction::inbound,
                 parsed(ping4(nic_c, nic_a, pk::icmp_echo_reply, 8)), 0, 1) == Verdict::drop_rule));
}

BOOST_FIXTURE_TEST_CASE(group_peers_match_by_owner, EngineFixture) {
    // a joins app as well: TCP 443 in from web members only.
    BOOST_REQUIRE(engine.set_policy(
        vpc, policy(2, {web_group(), app_group()}, {{nic_a.value, {app}}, {nic_c.value, {web}}}),
        locals));
    const auto syn = parsed(tcp4(nic_c, nic_a, client, https));
    BOOST_TEST((check(Direction::inbound, syn, nic_c.value) == Verdict::allow));
    const auto other = parsed(tcp4(nic_c, nic_a, client + 1, https));
    BOOST_TEST((check(Direction::inbound, other, 0) == Verdict::drop_rule));            // no owner
    BOOST_TEST((check(Direction::inbound, other, nic_b.value) == Verdict::drop_rule));  // no member
}

BOOST_FIXTURE_TEST_CASE(related_icmp_follows_its_flow, EngineFixture) {
    const auto sent = udp4(nic_a, nic_c, client, dns);
    BOOST_TEST((check(Direction::outbound, parsed(sent)) == Verdict::allow));
    // The far end answers port unreachable: no inbound ICMP rule needed.
    BOOST_TEST(
        (check(Direction::inbound, parsed(unreachable4(nic_c, nic_a, sent))) == Verdict::allow));
    // An error quoting a packet a never sent is judged by the rules.
    const auto never = udp4(nic_a, nic_c, client, dns + 1);
    BOOST_TEST((check(Direction::inbound, parsed(unreachable4(nic_c, nic_a, never))) ==
                Verdict::drop_rule));
    // The related error opened no flow of its own.
    BOOST_TEST(engine.flows().size() == 1U);
    // Errors a sends about a flow it accepted pass outbound the same way.
    const auto in = tcp4(nic_c, nic_a, client, ssh);
    BOOST_TEST((check(Direction::inbound, parsed(in)) == Verdict::allow));
    BOOST_TEST(
        (check(Direction::outbound, parsed(unreachable4(nic_a, nic_c, in))) == Verdict::allow));
}

BOOST_FIXTURE_TEST_CASE(fragments_follow_their_first, EngineFixture) {
    constexpr std::uint16_t id = 0x1234;
    const auto first = parsed(udp4(nic_a, nic_c, client, dns, more_fragments, id));
    BOOST_REQUIRE(first.fragment);
    BOOST_TEST((check(Direction::outbound, first) == Verdict::allow));
    const std::vector<std::byte> tail(24, std::byte{0x77});
    const auto rest = parsed(fr::ipv4(mac_of(nic_c), mac_of(nic_a), ip4(nic_a.value),
                                      ip4(nic_c.value), pk::ipproto_udp, tail, 0x0003, id));
    BOOST_REQUIRE(!rest.first_fragment);
    BOOST_TEST((check(Direction::outbound, rest) == Verdict::allow));
    // Another datagram's tail, or the same one inbound, is dropped.
    const auto stray = parsed(fr::ipv4(mac_of(nic_c), mac_of(nic_a), ip4(nic_a.value),
                                       ip4(nic_c.value), pk::ipproto_udp, tail, 0x0003, id + 1));
    BOOST_TEST((check(Direction::outbound, stray) == Verdict::drop_fragment));
    const auto back = parsed(fr::ipv4(mac_of(nic_a), mac_of(nic_c), ip4(nic_c.value),
                                      ip4(nic_a.value), pk::ipproto_udp, tail, 0x0003, id));
    BOOST_TEST((check(Direction::inbound, back) == Verdict::drop_fragment));
    BOOST_TEST(meter().drop_fragment == 2U);
    // A first fragment the rules refuse records nothing.
    const auto refused = parsed(udp4(nic_a, nic_c, client, dns + 1, more_fragments, id + 2));
    BOOST_TEST((check(Direction::outbound, refused) == Verdict::drop_rule));
    const auto refused_tail = parsed(fr::ipv4(mac_of(nic_c), mac_of(nic_a), ip4(nic_a.value),
                                              ip4(nic_c.value), pk::ipproto_udp, tail, 3, id + 2));
    BOOST_TEST((check(Direction::outbound, refused_tail) == Verdict::drop_fragment));
}

BOOST_FIXTURE_TEST_CASE(membership_changes_flush_rule_changes_keep, EngineFixture) {
    BOOST_TEST(
        (check(Direction::inbound, parsed(tcp4(nic_c, nic_a, client, ssh))) == Verdict::allow));
    BOOST_TEST(engine.flows().size() == 1U);
    // web loses its SSH rule: the flow stays (EC2 keeps tracked flows).
    auto fewer = web_group();
    fewer.inbound.erase(fewer.inbound.begin());
    BOOST_REQUIRE(engine.set_policy(
        vpc, policy(2, {fewer, app_group()}, {{nic_a.value, {web}}, {nic_c.value, {web}}}),
        locals));
    BOOST_TEST(engine.flows().size() == 1U);
    BOOST_TEST((check(Direction::outbound,
                      parsed(tcp4(nic_a, nic_c, ssh, client, pk::tcp_syn | pk::tcp_ack))) ==
                Verdict::allow));
    // New SSH connections are refused at once.
    BOOST_TEST((check(Direction::inbound, parsed(tcp4(nic_c, nic_a, client + 1, ssh))) ==
                Verdict::drop_rule));
    // a moves to app as well: its membership changed, so its flows go.
    BOOST_REQUIRE(engine.set_policy(
        vpc, policy(3, {fewer, app_group()}, {{nic_a.value, {web, app}}, {nic_c.value, {web}}}),
        locals));
    BOOST_TEST(engine.flows().size() == 0U);
    // The policy going away is a membership change too.
    BOOST_TEST(
        (check(Direction::outbound, parsed(udp4(nic_a, nic_c, client, dns))) == Verdict::allow));
    BOOST_REQUIRE(engine.set_policy(vpc, nullptr, locals));
    BOOST_TEST(engine.flows().size() == 0U);
    BOOST_TEST((check(Direction::inbound, parsed(udp4(nic_c, nic_a, dns, client))) ==
                Verdict::drop_no_group));
}

BOOST_FIXTURE_TEST_CASE(nics_not_given_catch_up_on_their_next_packet, EngineFixture) {
    BOOST_TEST(
        (check(Direction::outbound, parsed(udp4(nic_a, nic_c, client, dns))) == Verdict::allow));
    // A policy change that did not list a (its mapping arrived later).
    BOOST_REQUIRE(engine.set_policy(
        vpc, policy(2, {web_group(), app_group()}, {{nic_a.value, {app}}, {nic_c.value, {web}}}),
        {}));
    BOOST_TEST(engine.flows().size() == 1U);
    // Its next packet sees the new membership: flows gone, app's rules apply.
    BOOST_TEST(
        (check(Direction::inbound, parsed(udp4(nic_c, nic_a, dns, client))) == Verdict::drop_rule));
    BOOST_TEST(engine.flows().size() == 0U);
}

BOOST_FIXTURE_TEST_CASE(refused_policies_change_nothing, EngineFixture) {
    BOOST_TEST(
        (check(Direction::inbound, parsed(tcp4(nic_c, nic_a, client, ssh))) == Verdict::allow));
    const auto* before = engine.policy(vpc);
    // a is listed in a group the frame does not carry.
    const auto missing = policy(2, {app_group()}, {{nic_a.value, {web}}});
    BOOST_TEST(
        (engine.set_policy(vpc, missing, locals).error() == sec::SetPolicyError::missing_group));
    BOOST_TEST(engine.policy(vpc) == before);
    BOOST_TEST(engine.flows().size() == 1U);
    // A NIC not attached here may be in a group it does not carry.
    BOOST_TEST(
        engine
            .set_policy(vpc, policy(2, {web_group()}, {{nic_a.value, {web}}, {nic_c.value, {app}}}),
                        locals)
            .has_value());
    // Another VNI's policy is refused.
    auto other = std::make_shared<proto::SecurityPolicy>(*policy(3, {web_group()}, {}));
    other->vni = vpc + 1;
    BOOST_TEST(
        (engine.set_policy(vpc, other, locals).error() == sec::SetPolicyError::vni_mismatch));
    // Too many rules for one NIC.
    proto::SecurityGroup big{.group_id = app};
    for (std::uint16_t port = 1; port <= proto::max_nic_rules_per_direction + 1; ++port) {
        big.inbound.push_back(rule(proto::security_protocol_tcp, port, port));
    }
    BOOST_TEST(
        (engine.set_policy(vpc, policy(4, {web_group(), big}, {{nic_a.value, {web, app}}}), locals)
             .error() == sec::SetPolicyError::too_many_rules));
}

BOOST_FIXTURE_TEST_CASE(flow_limits_refuse_and_count, EngineFixture) {
    BOOST_REQUIRE(engine.set_policy(
        vpc,
        policy(2, {web_group(), app_group()}, {{nic_a.value, {web}}, {nic_c.value, {web}}},
               {{.nic_id = nic_a.value, .max_flows = 1}}),
        locals));
    // An established flow fills a's one slot; nothing embryonic to evict.
    BOOST_TEST((check(Direction::inbound, parsed(tcp4(nic_c, nic_a, client, https, pk::tcp_ack))) ==
                Verdict::allow));
    BOOST_TEST((check(Direction::inbound, parsed(tcp4(nic_c, nic_a, client + 1, https))) ==
                Verdict::drop_flow_limit));
    BOOST_TEST(meter().drop_flow_limit == 1U);
    // Existing flows are untouched.
    BOOST_TEST((check(Direction::outbound,
                      parsed(tcp4(nic_a, nic_c, https, client, pk::tcp_ack))) == Verdict::allow));
}

BOOST_FIXTURE_TEST_CASE(embryonic_flows_are_evicted_and_counted, EngineFixture) {
    BOOST_REQUIRE(engine.set_policy(
        vpc,
        policy(2, {web_group(), app_group()}, {{nic_a.value, {web}}, {nic_c.value, {web}}},
               {{.nic_id = nic_a.value, .max_flows = 2}}),
        locals));
    for (std::uint16_t i = 0; i < 5; ++i) {
        BOOST_TEST((check(Direction::inbound,
                          parsed(tcp4(nic_c, nic_a, static_cast<std::uint16_t>(client + i),
                                      ssh))) == Verdict::allow));
    }
    const auto m = meter();
    BOOST_TEST(m.flows_in_use == 2U);
    BOOST_TEST(m.flows_evicted == 3U);
}

BOOST_FIXTURE_TEST_CASE(expiry_and_unenforced_flushes, EngineFixture) {
    BOOST_TEST(
        (check(Direction::outbound, parsed(udp4(nic_a, nic_c, client, dns))) == Verdict::allow));
    now += proto::default_udp_timeout + 1;
    BOOST_TEST(engine.poll(now) == 1U);
    BOOST_TEST(
        (check(Direction::inbound, parsed(udp4(nic_c, nic_a, dns, client))) == Verdict::drop_rule));
    BOOST_TEST(
        (check(Direction::outbound, parsed(udp4(nic_a, nic_c, client, dns))) == Verdict::allow));
    engine.unenforced(nic_a.value);
    BOOST_TEST(engine.flows().size() == 0U);
    // Detaching forgets the meter; attaching again starts it at zero.
    engine.detach(nic_a.value);
    BOOST_TEST(!engine.meter(nic_a.value).has_value());
    engine.attach(nic_a.value);
    BOOST_TEST((meter() == sec::SecurityMeter{}));
}

BOOST_FIXTURE_TEST_CASE(stateless_checks_track_nothing, EngineFixture) {
    const auto in = parsed(udp6(nic_c, nic_a, dns, client));
    BOOST_TEST((engine.check_stateless(nic_a.value, vpc, Direction::inbound, in, 0) ==
                Verdict::drop_rule));
    const auto out = parsed(udp4(nic_a, nic_c, client, dns));
    BOOST_TEST(
        (engine.check_stateless(nic_a.value, vpc, Direction::outbound, out, 0) == Verdict::allow));
    BOOST_TEST(engine.flows().size() == 0U);
    BOOST_TEST(meter().allowed_out == 1U);
    BOOST_TEST(meter().drop_in_rule == 1U);
}

BOOST_AUTO_TEST_CASE(neighbor_discovery_is_exempt) {
    const auto ns =
        parsed(fr::ipv6(mac_of(nic_a), mac_of(nic_c), ip6(3), ip6(1), pk::ipproto_icmpv6,
                        fr::icmpv6(ip6(3), ip6(1), 135, 0, std::vector<std::byte>(20)), 255));
    BOOST_TEST(sec::exempt(ns));
    const auto echo = parsed(fr::ipv6(
        mac_of(nic_a), mac_of(nic_c), ip6(3), ip6(1), pk::ipproto_icmpv6,
        fr::icmpv6(ip6(3), ip6(1), pk::icmpv6_echo_request, 0, std::vector<std::byte>(4))));
    BOOST_TEST(!sec::exempt(echo));
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// The VSwitch hooks.

namespace {

class FakePort final : public net::RxPort {
public:
    auto deliver(std::span<const std::byte> f) -> net::RxResult override {
        frames.emplace_back(f.begin(), f.end());
        return net::RxResult::delivered;
    }
    std::vector<std::vector<std::byte>> frames;
};

class FakeUnderlay final : public net::Underlay {
public:
    auto send(const net::RemoteFrame& f) -> void override {
        sent.emplace_back(f.frame.begin(), f.frame.end());
    }
    std::vector<std::vector<std::byte>> sent;
};

auto vtep(std::uint8_t tail) -> net::Ipv6Address {
    net::Ipv6Address a{};
    a[0] = std::byte{0xfd};
    a[15] = std::byte{tail};
    return a;
}

// a and b on this VTEP (1), c on the peer (2). a and c enforce; b does not
// unless a test says so.
struct SwitchFixture {
    SwitchFixture() {
        map(true, false);
        BOOST_REQUIRE(sw.attach(nic_a, port_a));
        BOOST_REQUIRE(sw.attach(nic_b, port_b));
        net::NeighborUpdate n{.vni = vpc};
        for (const NicId id : {nic_a, nic_b, nic_c}) {
            n.ipv4.push_back({ip4(id.value), id});
            n.ipv6.push_back({ip6(id.value), id});
        }
        BOOST_REQUIRE(sw.set_neighbors(n));
    }

    auto map(bool a_enforced, bool b_enforced) -> void {
        BOOST_REQUIRE(table.apply({.vni = vpc,
                                   .version = ++version,
                                   .entries = {{.nic_id = nic_a,
                                                .mac = mac_of(nic_a),
                                                .owner_vtep = vtep(1),
                                                .security_groups_enforced = a_enforced},
                                               {.nic_id = nic_b,
                                                .mac = mac_of(nic_b),
                                                .owner_vtep = vtep(1),
                                                .security_groups_enforced = b_enforced},
                                               {.nic_id = nic_c,
                                                .mac = mac_of(nic_c),
                                                .owner_vtep = vtep(2),
                                                .security_groups_enforced = true}}}));
    }

    auto send(NicId from, const std::vector<std::byte>& f) -> void {
        sw.transmit({.source = from, .frame = f});
    }

    auto receive(NicId src, NicId dst, const std::vector<std::byte>& inner)
        -> std::expected<NicId, net::PolicyError> {
        auto enc = geneve::encode({.vni = vpc, .nics = {.src = src, .dst = dst}}, inner);
        BOOST_REQUIRE(enc.has_value());
        const auto dec = geneve::decode(*enc);
        BOOST_REQUIRE(dec.has_value());
        return sw.receive(*dec, vtep(2));
    }

    net::MappingTable table{vtep(1)};
    std::uint64_t version{0};
    FakeUnderlay underlay;
    net::VSwitch::Clock::time_point now{std::chrono::seconds{1000}};
    net::VSwitch sw{table, underlay, [this] { return now; },
                    sec::FlowTableConfig{.budget = 64, .default_nic_flows = 16}};
    FakePort port_a;
    FakePort port_b;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(vswitch, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_FIXTURE_TEST_CASE(unenforced_nics_are_unfiltered, SwitchFixture) {
    // b does not enforce and nothing holds a policy: no engine at all.
    send(nic_b, udp4(nic_b, nic_c, client, dns));
    BOOST_TEST(underlay.sent.size() == 1U);
    BOOST_TEST(sw.security() == nullptr);
    BOOST_TEST(!sw.security_meter(nic_b).has_value());
}

BOOST_FIXTURE_TEST_CASE(enforced_nics_fail_closed_without_a_policy, SwitchFixture) {
    send(nic_a, udp4(nic_a, nic_c, client, dns));
    BOOST_TEST(underlay.sent.empty());
    BOOST_TEST(sw.counters().tx_drop_security == 1U);
    BOOST_TEST(sw.security_meter(nic_a)->drop_no_group == 1U);
    // Received traffic likewise.
    BOOST_TEST(receive(nic_c, nic_a, udp4(nic_c, nic_a, dns, client)).has_value());
    BOOST_TEST(port_a.frames.empty());
    BOOST_TEST(sw.counters().rx_drop_security == 1U);
}

BOOST_FIXTURE_TEST_CASE(egress_and_ingress_on_the_underlay, SwitchFixture) {
    BOOST_REQUIRE(sw.set_security_policy(vpc, policy(1, {web_group()}, {{nic_a.value, {web}}})));
    send(nic_a, udp4(nic_a, nic_c, client, dns));
    BOOST_TEST(underlay.sent.size() == 1U);
    // The reply comes back through a's flow.
    BOOST_TEST(receive(nic_c, nic_a, udp4(nic_c, nic_a, dns, client)).has_value());
    BOOST_TEST(port_a.frames.size() == 1U);
    // Unsolicited UDP from c is refused at a's VTEP whatever c's did.
    BOOST_TEST(receive(nic_c, nic_a, udp4(nic_c, nic_a, dns, client + 9)).has_value());
    BOOST_TEST(port_a.frames.size() == 1U);
    BOOST_TEST(sw.counters().rx_drop_security == 1U);
    // SSH in is allowed by web's rule.
    BOOST_TEST(receive(nic_c, nic_a, tcp4(nic_c, nic_a, client, ssh)).has_value());
    BOOST_TEST(port_a.frames.size() == 2U);
    const auto m = sw.security_meter(nic_a);
    BOOST_REQUIRE(m.has_value());
    BOOST_TEST(m->allowed_out == 1U);
    BOOST_TEST(m->allowed_in == 2U);
    BOOST_TEST(m->drop_in_rule == 1U);
    BOOST_TEST(m->flows_in_use == 2U);
}

BOOST_FIXTURE_TEST_CASE(local_targets_meet_both_nics_rules, SwitchFixture) {
    map(true, true);
    BOOST_REQUIRE(sw.set_security_policy(
        vpc, policy(1, {web_group(), app_group()}, {{nic_a.value, {web}}, {nic_b.value, {app}}})));
    // a may not send TCP at all.
    send(nic_a, tcp4(nic_a, nic_b, client, https));
    BOOST_TEST(port_b.frames.empty());
    // b sends DNS? app has no UDP rule out.
    send(nic_b, udp4(nic_b, nic_a, client, dns));
    BOOST_TEST(port_a.frames.empty());
    // a sends DNS to b: a's outbound allows it, b's inbound does not.
    send(nic_a, udp4(nic_a, nic_b, client, dns));
    BOOST_TEST(port_b.frames.empty());
    BOOST_TEST(sw.counters().tx_drop_security == 3U);
    BOOST_TEST(sw.security_meter(nic_a)->allowed_out == 1U);
    BOOST_TEST(sw.security_meter(nic_b)->drop_in_rule == 1U);
    // b pings a: app allows echo out; a's web rules have no ICMP in.
    send(nic_b, ping4(nic_b, nic_a, pk::icmp_echo_request, 1));
    BOOST_TEST(port_a.frames.empty());
    // With b unenforced, a's outbound DNS reaches it.
    map(true, false);
    send(nic_a, udp4(nic_a, nic_b, client, dns));
    BOOST_TEST(port_b.frames.size() == 1U);
}

BOOST_FIXTURE_TEST_CASE(policy_refusal_and_membership_flush, SwitchFixture) {
    BOOST_REQUIRE(sw.set_security_policy(vpc, policy(1, {web_group()}, {{nic_a.value, {web}}})));
    send(nic_a, udp4(nic_a, nic_c, client, dns));
    BOOST_TEST(sw.security()->flows().size() == 1U);
    // a is local: a frame naming a group it lacks is refused whole.
    BOOST_TEST(
        (sw.set_security_policy(vpc, policy(2, {web_group()}, {{nic_a.value, {app}}})).error() ==
         sec::SetPolicyError::missing_group));
    BOOST_TEST(sw.security_policy(vpc)->policy_version == 1U);
    BOOST_TEST(sw.security()->flows().size() == 1U);
    // A membership change flushes a's flows at once.
    BOOST_REQUIRE(sw.set_security_policy(
        vpc, policy(3, {web_group(), app_group()}, {{nic_a.value, {web, app}}})));
    BOOST_TEST(sw.security()->flows().size() == 0U);
    // Leaving the enforced set flushes on the next packet.
    send(nic_a, udp4(nic_a, nic_c, client, dns));
    BOOST_TEST(sw.security()->flows().size() == 1U);
    map(false, false);
    send(nic_a, udp4(nic_a, nic_c, client + 1, dns + 1));
    BOOST_TEST(sw.security()->flows().size() == 0U);
    BOOST_TEST(underlay.sent.size() == 3U);
    // Detaching drops the meter.
    BOOST_TEST(sw.detach(nic_a));
    BOOST_TEST(!sw.security_meter(nic_a).has_value());
}

BOOST_FIXTURE_TEST_CASE(poll_expires_flows, SwitchFixture) {
    BOOST_REQUIRE(sw.set_security_policy(vpc, policy(1, {web_group()}, {{nic_a.value, {web}}})));
    send(nic_a, udp4(nic_a, nic_c, client, dns));
    now += std::chrono::seconds{proto::default_udp_timeout + 1};
    sw.poll();
    BOOST_TEST(sw.security()->flows().size() == 0U);
    BOOST_TEST(receive(nic_c, nic_a, udp4(nic_c, nic_a, dns, client)).has_value());
    BOOST_TEST(port_a.frames.empty());
}

BOOST_FIXTURE_TEST_CASE(local_responders_and_arp_ignore_rules, SwitchFixture) {
    // a is enforced and in no group, yet ARP for b is still answered by
    // the proxy and ND between guests passes.
    std::vector<std::byte> arp;
    ak::wire::Writer w{arp};
    net::MacAddress bcast{};
    bcast.fill(std::byte{0xff});
    w.bytes(bcast);
    w.bytes(mac_of(nic_a));
    w.be16(nb::ethertype_arp);
    w.be16(1);
    w.be16(nb::ethertype_ipv4);
    w.u8(6);
    w.u8(4);
    w.be16(nb::arp_op_request);
    w.bytes(mac_of(nic_a));
    w.bytes(ip4(nic_a.value));
    w.bytes(net::MacAddress{});
    w.bytes(ip4(nic_b.value));
    send(nic_a, arp);
    BOOST_TEST(port_a.frames.size() == 1U);
    BOOST_TEST(sw.counters().arp_replies == 1U);
    // A unicast neighbor solicitation (unreachability detection) to b.
    std::vector<std::byte> body(20);
    std::ranges::copy(ip6(nic_b.value), body.begin() + 4);
    send(nic_a, fr::ipv6(mac_of(nic_b), mac_of(nic_a), ip6(nic_a.value), ip6(nic_b.value),
                         pk::ipproto_icmpv6,
                         fr::icmpv6(ip6(nic_a.value), ip6(nic_b.value), 135, 0, body), 255));
    BOOST_TEST(port_b.frames.size() == 1U);
    BOOST_TEST(sw.counters().tx_drop_security == 0U);
}

BOOST_FIXTURE_TEST_CASE(group_frames_are_checked_statelessly, SwitchFixture) {
    map(true, true);
    BOOST_REQUIRE(sw.set_group_policy(vpc, {.mode = net::GroupMode::multicast,
                                            .rate_frames = 100,
                                            .burst_frames = 100,
                                            .rate_bytes = 1'000'000,
                                            .burst_bytes = 1'000'000,
                                            .max_remote_vteps = 4}));
    // a may send UDP 53 anywhere; b takes UDP 53 in from anywhere.
    proto::SecurityGroup recv{.group_id = app,
                              .inbound = {rule(proto::security_protocol_udp, dns, dns)}};
    BOOST_REQUIRE(sw.set_security_policy(
        vpc, policy(1, {web_group(), recv}, {{nic_a.value, {web}}, {nic_b.value, {app}}})));
    const net::MacAddress group_mac{std::byte{0x01}, std::byte{0x00}, std::byte{0x5e},
                                    std::byte{0x00}, std::byte{0x00}, std::byte{0xfb}};
    const nb::Ipv4Address group_ip{std::byte{224}, std::byte{0}, std::byte{0}, std::byte{251}};
    auto mcast = [&](std::uint16_t dport) {
        return fr::ipv4(group_mac, mac_of(nic_a), ip4(nic_a.value), group_ip, pk::ipproto_udp,
                        fr::udp(client, dport, {}));
    };
    send(nic_a, mcast(dns));
    BOOST_TEST(port_b.frames.size() == 1U);
    BOOST_TEST(underlay.sent.size() == 1U);
    BOOST_TEST(sw.security()->flows().size() == 0U);
    // Another port: a's outbound rules refuse it once, nothing goes out.
    send(nic_a, mcast(dns + 1));
    BOOST_TEST(port_b.frames.size() == 1U);
    BOOST_TEST(underlay.sent.size() == 1U);
    // From the fabric: b's inbound rules per copy.
    BOOST_TEST(receive(nic_c, geneve::nic_broadcast,
                       fr::ipv4(group_mac, mac_of(nic_c), ip4(nic_c.value), group_ip,
                                pk::ipproto_udp, fr::udp(client, dns + 2, {})))
                   .has_value());
    BOOST_TEST(port_b.frames.size() == 1U);
    BOOST_TEST(port_a.frames.empty());  // a: in no inbound UDP rule either
    BOOST_TEST(sw.counters().rx_drop_security == 2U);
}

BOOST_AUTO_TEST_SUITE_END()
