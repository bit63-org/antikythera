// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-security-groups/ Requirements 1.1-1.3, 2.7 and 4.6
// (task 3): the rule compiler and evaluator, checked against the naive
// reference as well as by hand.

#define BOOST_TEST_MODULE security_rules_test
#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <span>
#include <vector>

#include "net_frames.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/security_rules.hpp"
#include "proto/security_policy.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace pk = ak::oar::net::packet;
namespace sec = ak::oar::net::security;
namespace proto = ak::proto;
namespace fr = ak::test::frames;
using ak::test::unit_timeout_seconds;
using proto::SecurityRule;
using sec::Direction;

namespace {

constexpr std::uint64_t web = 0x5600;
constexpr std::uint64_t app = 0x5601;
constexpr std::uint64_t db = 0x5602;
constexpr std::uint16_t any = proto::security_icmp_any;

auto v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> net::Ipv6Address {
    net::Ipv6Address r{};
    r[0] = std::byte{a};
    r[1] = std::byte{b};
    r[2] = std::byte{c};
    r[3] = std::byte{d};
    return r;
}

auto v6(std::uint8_t first, std::uint8_t last) -> net::Ipv6Address {
    net::Ipv6Address r{};
    r[0] = std::byte{first};
    r[15] = std::byte{last};
    return r;
}

auto prefix_rule(std::uint8_t protocol, std::uint16_t from, std::uint16_t to,
                 const net::Ipv6Address& peer, std::uint8_t length, bool ipv6 = false)
    -> SecurityRule {
    SecurityRule r{.protocol = protocol,
                   .family = ipv6 ? proto::security_family_ipv6 : proto::security_family_ipv4,
                   .length = length,
                   .from = from,
                   .to = to};
    std::ranges::copy(peer, r.peer.begin());
    return r;
}

auto tcp(std::uint16_t from, std::uint16_t to, const net::Ipv6Address& peer = {},
         std::uint8_t length = 0, bool ipv6 = false) -> SecurityRule {
    return prefix_rule(proto::security_protocol_tcp, from, to, peer, length, ipv6);
}

auto udp(std::uint16_t from, std::uint16_t to, const net::Ipv6Address& peer = {},
         std::uint8_t length = 0, bool ipv6 = false) -> SecurityRule {
    return prefix_rule(proto::security_protocol_udp, from, to, peer, length, ipv6);
}

auto group_rule(std::uint8_t protocol, std::uint16_t from, std::uint16_t to, std::uint64_t group,
                bool all = false) -> SecurityRule {
    return {.protocol = all ? std::uint8_t{0} : protocol,
            .flags = static_cast<std::uint8_t>(proto::security_rule_peer_group |
                                               (all ? proto::security_rule_all_protocols : 0)),
            .from = from,
            .to = to,
            .peer = proto::security_group_peer(group)};
}

auto all_rule(const net::Ipv6Address& peer = {}, std::uint8_t length = 0, bool ipv6 = false)
    -> SecurityRule {
    SecurityRule r{.flags = proto::security_rule_all_protocols,
                   .family = ipv6 ? proto::security_family_ipv6 : proto::security_family_ipv4,
                   .length = length};
    std::ranges::copy(peer, r.peer.begin());
    return r;
}

auto policy(std::vector<proto::SecurityGroup> groups) -> proto::SecurityPolicy {
    return {.server_id = 1, .key_id = 1, .vni = 1, .policy_version = 1, .groups = groups};
}

auto packet(std::uint8_t protocol, std::uint16_t dst_port, const net::Ipv6Address& remote,
            bool ipv6 = false) -> sec::PacketView {
    return {.family = ipv6 ? pk::IpFamily::ipv6 : pk::IpFamily::ipv4,
            .protocol = protocol,
            .has_l4 = true,
            .dst_port = dst_port,
            .icmp_type = 0,
            .icmp_code = 0,
            .remote = remote};
}

auto icmp(std::uint8_t type, std::uint8_t code, const net::Ipv6Address& remote, bool ipv6 = false)
    -> sec::PacketView {
    return {.family = ipv6 ? pk::IpFamily::ipv6 : pk::IpFamily::ipv4,
            .protocol = ipv6 ? proto::security_protocol_icmpv6 : proto::security_protocol_icmp,
            .has_l4 = true,
            .dst_port = 0,
            .icmp_type = type,
            .icmp_code = code,
            .remote = remote};
}

// Compiles `groups` from `p` and checks every answer against the naive
// reference before returning it.
struct Checked {
    proto::SecurityPolicy p;
    std::vector<std::uint64_t> groups;
    sec::CompiledRules rules;

    Checked(proto::SecurityPolicy policy_in, std::vector<std::uint64_t> groups_in)
        : p(std::move(policy_in)), groups(std::move(groups_in)) {
        auto c = sec::compile(p, groups);
        BOOST_REQUIRE(c.has_value());
        rules = std::move(*c);
    }

    [[nodiscard]] auto allows(Direction d, const sec::PacketView& v,
                              std::span<const std::uint64_t> remote = {}) const -> bool {
        const bool got = sec::allows(rules.direction(d, v.family), v, remote);
        BOOST_TEST(got == sec::naive::allows(p, groups, d, v, remote));
        return got;
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(security_rules, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(ports_and_prefixes) {
    const Checked c{policy({{.group_id = web,
                             .inbound = {tcp(80, 80), tcp(1000, 2000, v4(10, 0, 0, 0), 8)},
                             .outbound = {udp(53, 53, v4(10, 0, 0, 2), 32)}}}),
                    {web}};
    const auto anywhere = v4(192, 0, 2, 1);
    const auto inside = v4(10, 9, 8, 7);
    BOOST_TEST(c.allows(Direction::inbound, packet(6, 80, anywhere)));
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 81, anywhere)));
    BOOST_TEST(!c.allows(Direction::inbound, packet(17, 80, anywhere)));
    BOOST_TEST(c.allows(Direction::inbound, packet(6, 1500, inside)));
    BOOST_TEST(c.allows(Direction::inbound, packet(6, 2000, inside)));
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 2001, inside)));
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 1500, anywhere)));
    // IPv4 rules say nothing about IPv6.
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 80, v6(0xfd, 1), true)));
    // Outbound: the remote is the destination, the port its port.
    BOOST_TEST(c.allows(Direction::outbound, packet(17, 53, v4(10, 0, 0, 2))));
    BOOST_TEST(!c.allows(Direction::outbound, packet(17, 53, v4(10, 0, 0, 3))));
    BOOST_TEST(!c.allows(Direction::outbound, packet(6, 80, anywhere)));
    // A packet without its L4 header (a later fragment) meets no port rule.
    auto frag = packet(6, 80, anywhere);
    frag.has_l4 = false;
    BOOST_TEST(!c.allows(Direction::inbound, frag));
}

BOOST_AUTO_TEST_CASE(view_reads_the_remote_side) {
    const auto f = fr::ipv4(net::MacAddress{}, net::MacAddress{},
                            {std::byte{10}, std::byte{0}, std::byte{0}, std::byte{1}},
                            {std::byte{10}, std::byte{0}, std::byte{0}, std::byte{2}},
                            pk::ipproto_tcp, fr::tcp(40000, 443));
    const auto p = pk::parse(f);
    BOOST_REQUIRE(p.has_value());
    const auto in = sec::view(*p, Direction::inbound);
    BOOST_TEST((in.remote == v4(10, 0, 0, 1)));
    BOOST_TEST(in.dst_port == 443U);
    BOOST_TEST(in.has_l4);
    const auto out = sec::view(*p, Direction::outbound);
    BOOST_TEST((out.remote == v4(10, 0, 0, 2)));
    BOOST_TEST(out.dst_port == 443U);

    const auto f6 = fr::ipv6(net::MacAddress{}, net::MacAddress{}, v6(0xfd, 1), v6(0xfd, 2),
                             pk::ipproto_udp, fr::udp(5000, 53, {}));
    const auto p6 = pk::parse(f6);
    BOOST_REQUIRE(p6.has_value());
    const auto in6 = sec::view(*p6, Direction::inbound);
    BOOST_TEST((in6.family == pk::IpFamily::ipv6));
    BOOST_TEST((in6.remote == v6(0xfd, 1)));
    BOOST_TEST(in6.protocol == pk::ipproto_udp);
}

BOOST_AUTO_TEST_CASE(group_peers_match_both_families) {
    const Checked c{policy({{.group_id = app,
                             .inbound = {group_rule(6, 8080, 8080, web)},
                             .outbound = {group_rule(0, 0, 0, db, true)}}}),
                    {app}};
    const std::vector<std::uint64_t> in_web{web};
    const std::vector<std::uint64_t> in_web_and_db{web, db};
    const std::vector<std::uint64_t> in_other{0x9999};
    BOOST_TEST(c.allows(Direction::inbound, packet(6, 8080, v4(10, 0, 0, 5)), in_web));
    BOOST_TEST(c.allows(Direction::inbound, packet(6, 8080, v6(0xfd, 5), true), in_web));
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 8080, v4(10, 0, 0, 5)), in_other));
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 8080, v4(10, 0, 0, 5))));  // no owner
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 8081, v4(10, 0, 0, 5)), in_web));
    // All protocols to db's members, either family.
    BOOST_TEST(c.allows(Direction::outbound, packet(47, 0, v4(10, 0, 0, 6)), in_web_and_db));
    BOOST_TEST(c.allows(Direction::outbound, icmp(8, 0, v6(0xfd, 6), true), in_web_and_db));
    BOOST_TEST(!c.allows(Direction::outbound, packet(6, 1, v4(10, 0, 0, 6)), in_web));
    // A group peer is never "any address": nothing goes untracked.
    BOOST_TEST(!c.rules.outbound4.all);
    BOOST_TEST(!c.rules.outbound6.all);
}

BOOST_AUTO_TEST_CASE(icmp_types_and_codes) {
    const Checked c{policy({{.group_id = web,
                             .inbound = {prefix_rule(1, 8, any, {}, 0),
                                         prefix_rule(1, 3, 4, v4(10, 0, 0, 0), 8),
                                         prefix_rule(58, any, any, {}, 0, true)},
                             .outbound = {group_rule(1, 0, any, app)}}}),
                    {web}};
    const auto far = v4(192, 0, 2, 1);
    BOOST_TEST(c.allows(Direction::inbound, icmp(8, 0, far)));
    BOOST_TEST(c.allows(Direction::inbound, icmp(8, 7, far)));
    BOOST_TEST(!c.allows(Direction::inbound, icmp(0, 0, far)));
    BOOST_TEST(c.allows(Direction::inbound, icmp(3, 4, v4(10, 1, 1, 1))));
    BOOST_TEST(!c.allows(Direction::inbound, icmp(3, 3, v4(10, 1, 1, 1))));
    BOOST_TEST(c.allows(Direction::inbound, icmp(135, 0, v6(0xfd, 1), true)));
    // ICMP rules never meet ICMPv6 and the reverse, even through a group.
    const std::vector<std::uint64_t> in_app{app};
    BOOST_TEST(c.allows(Direction::outbound, icmp(0, 0, far), in_app));
    BOOST_TEST(!c.allows(Direction::outbound, icmp(0, 0, v6(0xfd, 1), true), in_app));
    auto opaque = packet(1, 0, v6(0xfd, 1), true);  // ICMP in IPv6: no header
    opaque.has_l4 = false;
    BOOST_TEST(!c.allows(Direction::outbound, opaque, in_app));
}

BOOST_AUTO_TEST_CASE(other_protocols_and_all) {
    const Checked c{policy({{.group_id = web,
                             .inbound = {prefix_rule(47, 0, 0, v4(10, 0, 0, 0), 8),
                                         all_rule(v6(0xfd, 0), 8, true)},
                             .outbound = {all_rule()}}}),
                    {web}};
    BOOST_TEST(c.allows(Direction::inbound, packet(47, 0, v4(10, 2, 3, 4))));
    BOOST_TEST(!c.allows(Direction::inbound, packet(50, 0, v4(10, 2, 3, 4))));
    BOOST_TEST(c.allows(Direction::inbound, packet(6, 22, v6(0xfd, 9), true)));
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 22, v6(0xfe, 9), true)));
    auto frag = packet(6, 22, v6(0xfd, 9), true);
    frag.has_l4 = false;  // all-protocols rules need no ports
    BOOST_TEST(c.allows(Direction::inbound, frag));
    // Outbound IPv4 allows everything, untracked; IPv6 has no rule at all.
    BOOST_TEST(c.rules.outbound4.all);
    BOOST_TEST(c.rules.outbound4.tcp_all);
    BOOST_TEST(c.rules.outbound4.size() == 0U);
    BOOST_TEST(c.allows(Direction::outbound, packet(132, 0, v4(1, 2, 3, 4))));
    BOOST_TEST(!c.rules.outbound6.all);
    BOOST_TEST(!c.allows(Direction::outbound, packet(6, 80, v6(0xfd, 1), true)));
}

BOOST_AUTO_TEST_CASE(untracked_flags_are_exact) {
    const auto p =
        policy({{.group_id = web,
                 .inbound = {tcp(0, 65535), udp(0, 65534), tcp(0, 65535, {}, 0, true)},
                 .outbound = {udp(0, 65535, v4(10, 0, 0, 0), 8), group_rule(6, 0, 65535, app)}}});
    const Checked c{p, {web}};
    BOOST_TEST(c.rules.inbound4.tcp_all);
    BOOST_TEST(!c.rules.inbound4.udp_all);  // one port short
    BOOST_TEST(!c.rules.inbound4.all);
    BOOST_TEST(c.rules.inbound6.tcp_all);
    BOOST_TEST(!c.rules.inbound6.udp_all);
    BOOST_TEST(!c.rules.outbound4.udp_all);  // not every address
    BOOST_TEST(!c.rules.outbound4.tcp_all);  // a group, not every address
    for (const auto d : {Direction::inbound, Direction::outbound}) {
        for (const auto f : {pk::IpFamily::ipv4, pk::IpFamily::ipv6}) {
            const auto& cd = c.rules.direction(d, f);
            BOOST_TEST(cd.all == sec::naive::all(p, c.groups, d, f));
            BOOST_TEST(cd.tcp_all == sec::naive::all_ports(p, c.groups, d, f, 6));
            BOOST_TEST(cd.udp_all == sec::naive::all_ports(p, c.groups, d, f, 17));
        }
    }
    // tcp_all needs the L4 header, as the rule it stands for does.
    auto frag = packet(6, 80, v4(1, 1, 1, 1));
    frag.has_l4 = false;
    BOOST_TEST(!c.allows(Direction::inbound, frag));
}

BOOST_AUTO_TEST_CASE(duplicates_and_covered_rules_collapse) {
    // Two groups repeating each other, plus narrower rules the any-address
    // ones cover.
    const auto p = policy(
        {{.group_id = web,
          .inbound = {tcp(80, 80), tcp(80, 80, v4(10, 0, 0, 0), 8), tcp(1, 1000),
                      tcp(443, 443, v4(10, 0, 0, 0), 8), prefix_rule(1, 8, 0, v4(10, 0, 0, 0), 8),
                      prefix_rule(1, 8, any, {}, 0), prefix_rule(47, 0, 0, {}, 0),
                      prefix_rule(47, 0, 0, v4(10, 0, 0, 0), 8)},
          .outbound = {}},
         {.group_id = app, .inbound = {tcp(80, 80), tcp(1, 1000)}, .outbound = {}}});
    const Checked c{p, {web, app}};
    // Left: TCP 1-1000 (covers 80 and 443 from 10/8), ICMP 8/any, protocol 47.
    BOOST_TEST(c.rules.inbound4.tcp.size() == 1U);
    BOOST_TEST(c.rules.inbound4.icmp.size() == 1U);
    BOOST_TEST(c.rules.inbound4.other.size() == 1U);
    BOOST_TEST(c.rules.inbound4.size() == 3U);
    BOOST_TEST(c.allows(Direction::inbound, packet(6, 443, v4(10, 1, 1, 1))));
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 1001, v4(10, 1, 1, 1))));
    BOOST_TEST(c.allows(Direction::inbound, icmp(8, 3, v4(10, 1, 1, 1))));
    BOOST_TEST(c.allows(Direction::inbound, packet(47, 0, v4(10, 1, 1, 1))));
    // A group rule is never dropped by a prefix rule of the same ports
    // unless the prefix is every address.
    const auto q =
        policy({{.group_id = web,
                 .inbound = {group_rule(6, 80, 80, app), tcp(80, 80, v4(10, 0, 0, 0), 8)},
                 .outbound = {}}});
    const Checked g{q, {web}};
    BOOST_TEST(g.rules.inbound4.tcp.size() == 2U);
    BOOST_TEST(g.rules.inbound6.tcp.size() == 1U);
}

BOOST_AUTO_TEST_CASE(nothing_without_groups) {
    const Checked c{policy({{.group_id = web, .inbound = {all_rule()}, .outbound = {all_rule()}}}),
                    {}};
    BOOST_TEST(!c.allows(Direction::inbound, packet(6, 80, v4(1, 1, 1, 1))));
    BOOST_TEST(!c.allows(Direction::outbound, packet(6, 80, v4(1, 1, 1, 1))));
    BOOST_TEST(!c.rules.inbound4.all);
}

BOOST_AUTO_TEST_CASE(refusals) {
    const auto p = policy({{.group_id = web, .inbound = {tcp(80, 80)}, .outbound = {}}});
    const std::vector<std::uint64_t> missing{web, app};
    BOOST_TEST((sec::compile(p, missing).error() == sec::CompileError::missing_group));
    BOOST_TEST((sec::naive::check(p, missing).error() == sec::CompileError::missing_group));

    // 1,000 rules per direction across a NIC's groups, counted before
    // collapsing; 1,001 is refused.
    proto::SecurityGroup a{.group_id = web};
    proto::SecurityGroup b{.group_id = app};
    for (std::uint16_t i = 0; i < 600; ++i) {
        a.inbound.push_back(tcp(i, i));
        b.outbound.push_back(tcp(i, i));
    }
    for (std::uint16_t i = 0; i < 400; ++i) {
        b.inbound.push_back(tcp(i, i));
    }
    auto big = policy({a, b});
    const std::vector<std::uint64_t> both{web, app};
    BOOST_TEST(sec::compile(big, both).has_value());
    big.groups[1].inbound.push_back(tcp(9999, 9999));
    BOOST_TEST((sec::compile(big, both).error() == sec::CompileError::too_many_rules));
    // Either group alone is fine.
    const std::vector<std::uint64_t> one{app};
    BOOST_TEST(sec::compile(big, one).has_value());
    BOOST_TEST(std::string_view{sec::to_string(sec::CompileError::missing_group)} != "unknown");
    BOOST_TEST(std::string_view{sec::to_string(sec::CompileError::too_many_rules)} != "unknown");
}

BOOST_AUTO_TEST_CASE(member_groups_lookup) {
    auto p = policy({});
    p.members = {{.nic_id = 0x10, .groups = {web, app}}, {.nic_id = 0x20, .groups = {db}}};
    BOOST_TEST((std::vector<std::uint64_t>(sec::member_groups(p, 0x10).begin(),
                                           sec::member_groups(p, 0x10).end()) ==
                std::vector<std::uint64_t>{web, app}));
    BOOST_TEST(sec::member_groups(p, 0x20).size() == 1U);
    BOOST_TEST(sec::member_groups(p, 0x15).empty());
    BOOST_TEST(sec::member_groups(p, 0x30).empty());
}

BOOST_AUTO_TEST_SUITE_END()
