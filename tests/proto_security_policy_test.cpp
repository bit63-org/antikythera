// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-security-groups/ Requirement 5.1-5.3 (task 2): the
// signed SecurityPolicy frame, its layout, its rules both ways, and
// signing.

#define BOOST_TEST_MODULE proto_security_policy_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/link.hpp"
#include "proto/security_policy.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;
using proto::SecurityRule;

namespace {

constexpr std::uint64_t sample_server = 0x0102'0304'0506'0708;
constexpr proto::KeyId sample_key = 1;
constexpr std::uint32_t sample_vni = 0x00AB'CDEF;
constexpr std::uint64_t web = 0x5600;
constexpr std::uint64_t app = 0x5601;
constexpr std::size_t off_group_count = 0x14;
constexpr std::size_t off_tracking_count = 0x16;
constexpr std::size_t off_rule_count = 0x20;
constexpr std::size_t off_member_count = 0x22;
constexpr std::size_t off_membership_count = 0x24;
constexpr std::size_t off_reserved = 0x26;
constexpr std::size_t off_groups = 0x28;

auto tcp4(std::uint16_t from, std::uint16_t to, std::uint8_t a = 0, std::uint8_t length = 0)
    -> SecurityRule {
    SecurityRule r{.protocol = proto::security_protocol_tcp,
                   .family = proto::security_family_ipv4,
                   .length = length,
                   .from = from,
                   .to = to};
    r.peer[0] = std::byte{a};
    return r;
}

auto from_group(std::uint8_t protocol, std::uint16_t from, std::uint16_t to, std::uint64_t group)
    -> SecurityRule {
    return {.protocol = protocol,
            .flags = proto::security_rule_peer_group,
            .from = from,
            .to = to,
            .peer = proto::security_group_peer(group)};
}

auto all4() -> SecurityRule {
    return {.flags = proto::security_rule_all_protocols, .family = proto::security_family_ipv4};
}

auto icmp6(std::uint16_t type, std::uint16_t code) -> SecurityRule {
    return {.protocol = proto::security_protocol_icmpv6,
            .family = proto::security_family_ipv6,
            .from = type,
            .to = code};
}

// Two groups (web: two inbound, one outbound; app: two inbound), three
// members (five memberships), one tracking entry.
auto sample() -> proto::SecurityPolicy {
    return {
        .server_id = sample_server,
        .key_id = sample_key,
        .vni = sample_vni,
        .policy_version = 9,
        .groups = {{.group_id = web,
                    .inbound = {tcp4(80, 80), tcp4(443, 443)},
                    .outbound = {all4()}},
                   {.group_id = app,
                    .inbound = {from_group(proto::security_protocol_tcp, 8080, 8080, web),
                                icmp6(128, proto::security_icmp_any)},
                    .outbound = {}}},
        .members = {{.nic_id = 0x10, .groups = {web, app}},
                    {.nic_id = 0x11, .groups = {app}},
                    {.nic_id = 0x20, .groups = {web, app}}},
        .tracking = {{.nic_id = 0x10,
                      .tcp_established = 3600,
                      .udp_stream = 120,
                      .udp = 45,
                      .max_flows = 1000}},
    };
}

auto encoded(const proto::SecurityPolicy& p) -> std::vector<std::byte> {
    auto b = proto::encode_security_policy(p);
    BOOST_REQUIRE_MESSAGE(b.has_value(), (b ? "" : proto::to_string(b.error())));
    return *b;
}

auto decode_error(std::span<const std::byte> b) -> DecodeError {
    auto r = proto::decode_security_policy(b);
    BOOST_REQUIRE(!r.has_value());
    return r.error();
}

auto encode_error(const proto::SecurityPolicy& p) -> DecodeError {
    auto r = proto::encode_security_policy(p);
    BOOST_REQUIRE(!r.has_value());
    return r.error();
}

// The sample with its first rule of web's inbound list replaced by `r`.
auto with_rule(const SecurityRule& r) -> proto::SecurityPolicy {
    auto p = sample();
    p.groups[0].inbound = {r};
    return p;
}

auto offset_of_rules() -> std::size_t {
    return off_groups + (2 * proto::security_group_entry_size);
}

auto offset_of_members() -> std::size_t {
    return offset_of_rules() + (5 * proto::security_rule_size);
}

auto offset_of_tracking() -> std::size_t {
    return offset_of_members() + (3 * proto::security_member_entry_size) +
           (5 * proto::security_membership_size);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(security_policy, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(layout) {
    static_assert(proto::min_security_policy_size == 104);
    static_assert(proto::max_security_policy_size == 368'744);
    static_assert(proto::max_security_policy_size <= proto::max_record_payload);
    const auto b = encoded(sample());
    BOOST_REQUIRE_EQUAL(b.size(), proto::security_policy_size(2, 5, 3, 5, 1));
    const auto header =
        ak::test::bytes_of('A', 'K', 'S', 'P', 0x01, 0x00, 0x01, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04,
                           0x03, 0x02, 0x01, 0xEF, 0xCD, 0xAB, 0x00, 0x02, 0x00, 0x01, 0x00, 0x09,
                           0, 0, 0, 0, 0, 0, 0, 0x05, 0x00, 0x03, 0x00, 0x05, 0x00, 0x00, 0x00);
    BOOST_TEST(std::ranges::equal(std::span{b}.first(proto::security_policy_header_size), header));
    // web: two inbound, one outbound.
    BOOST_TEST(std::ranges::equal(
        std::span{b}.subspan(off_groups, 16),
        ak::test::bytes_of(0x00, 0x56, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0)));
    // web's first inbound rule: TCP 80 from 0.0.0.0/0.
    BOOST_TEST(
        std::ranges::equal(std::span{b}.subspan(offset_of_rules(), proto::security_rule_size),
                           ak::test::bytes_of(6, 0, 4, 0, 80, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                              0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)));
    // app's group-peer rule names web in the peer's first eight bytes.
    const std::size_t group_rule = offset_of_rules() + (3 * proto::security_rule_size);
    BOOST_TEST(std::ranges::equal(
        std::span{b}.subspan(group_rule, proto::security_rule_size),
        ak::test::bytes_of(6, 2, 0, 0, 0x90, 0x1F, 0x90, 0x1F, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x56,
                           0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)));
    BOOST_TEST(
        std::ranges::equal(std::span{b}.subspan(offset_of_members(), 16),
                           ak::test::bytes_of(0x10, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0)));
    BOOST_TEST(std::ranges::equal(
        std::span{b}.subspan(offset_of_tracking(), proto::security_tracking_size),
        ak::test::bytes_of(0x10, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x0E, 0, 0, 120, 0, 45, 0, 0xE8, 0x03,
                           0, 0, 0, 0, 0, 0)));
}

BOOST_AUTO_TEST_CASE(round_trips_including_empty) {
    for (auto p : {sample(), proto::SecurityPolicy{
                                 .server_id = 1, .key_id = 2, .vni = 3, .policy_version = 1}}) {
        p.signature[0] = std::byte{0x5A};
        const auto b = encoded(p);
        const auto back = proto::decode_security_policy(b);
        BOOST_REQUIRE(back.has_value());
        BOOST_TEST((*back == p));
        BOOST_TEST((encoded(*back) == b));
    }
}

BOOST_AUTO_TEST_CASE(largest_frame_round_trips) {
    proto::SecurityPolicy p{.server_id = 1, .key_id = 1, .vni = 1, .policy_version = 1};
    constexpr std::size_t rules_per_group = proto::max_security_rules / proto::max_security_groups;
    for (std::size_t g = 0; g < proto::max_security_groups; ++g) {
        proto::SecurityGroup group{.group_id = g + 1};
        for (std::size_t r = 0; r < rules_per_group; ++r) {
            group.inbound.push_back(tcp4(static_cast<std::uint16_t>(r), 1000));
        }
        p.groups.push_back(std::move(group));
    }
    constexpr std::size_t per_member =
        proto::max_security_memberships / proto::max_security_members;
    for (std::size_t m = 0; m < proto::max_security_members; ++m) {
        proto::SecurityMember member{.nic_id = m + 1};
        for (std::size_t g = 0; g < per_member; ++g) {
            member.groups.push_back(g + 1);
        }
        p.members.push_back(std::move(member));
    }
    for (std::size_t t = 0; t < proto::max_security_tracking; ++t) {
        p.tracking.push_back({.nic_id = t + 1});
    }
    const auto b = encoded(p);
    BOOST_TEST(b.size() == proto::max_security_policy_size);
    const auto back = proto::decode_security_policy(b);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == p));
    // One more of anything is too many.
    auto more = p;
    more.groups.back().outbound.push_back(all4());
    BOOST_TEST((encode_error(more) == DecodeError::too_many_entries));
    more = p;
    more.members.back().groups.push_back(per_member + 1);
    BOOST_TEST((encode_error(more) == DecodeError::too_many_entries));
    more = p;
    more.tracking.push_back({.nic_id = proto::max_security_tracking + 1});
    BOOST_TEST((encode_error(more) == DecodeError::too_many_entries));
    more = p;
    more.groups.push_back({.group_id = proto::max_security_groups + 1});
    BOOST_TEST((encode_error(more) == DecodeError::too_many_entries));
}

BOOST_AUTO_TEST_CASE(header_rules) {
    auto p = sample();
    p.key_id = proto::no_key_id;
    BOOST_TEST((encode_error(p) == DecodeError::bad_key_id));
    p = sample();
    p.server_id = 0;
    BOOST_TEST((encode_error(p) == DecodeError::bad_server_id));
    p = sample();
    p.vni = proto::max_vni + 1;
    BOOST_TEST((encode_error(p) == DecodeError::bad_vni));
    p = sample();
    p.vni = 0;
    BOOST_TEST((encode_error(p) == DecodeError::bad_vni));
    p = sample();
    p.policy_version = 0;
    BOOST_TEST((encode_error(p) == DecodeError::bad_policy_version));
}

BOOST_AUTO_TEST_CASE(group_member_and_tracking_rules) {
    auto p = sample();
    p.groups[0].group_id = 0;
    BOOST_TEST((encode_error(p) == DecodeError::bad_security_policy));
    p = sample();
    std::swap(p.groups[0], p.groups[1]);
    BOOST_TEST((encode_error(p) == DecodeError::not_ascending));
    p = sample();
    p.groups[1].group_id = web;
    BOOST_TEST((encode_error(p) == DecodeError::not_ascending));

    p = sample();
    p.members[0].nic_id = 0;
    BOOST_TEST((encode_error(p) == DecodeError::bad_nic_id));
    p = sample();
    std::swap(p.members[0], p.members[1]);
    BOOST_TEST((encode_error(p) == DecodeError::nic_ids_not_ascending));
    p = sample();
    p.members[0].groups.clear();
    BOOST_TEST((encode_error(p) == DecodeError::bad_security_policy));
    p = sample();
    p.members[0].groups.clear();
    for (std::uint64_t g = 1; g <= proto::max_groups_per_member + 1; ++g) {
        p.members[0].groups.push_back(g);
    }
    BOOST_TEST((encode_error(p) == DecodeError::bad_security_policy));
    p = sample();
    p.members[0].groups = {app, web};
    BOOST_TEST((encode_error(p) == DecodeError::not_ascending));
    p = sample();
    p.members[0].groups = {web, web};
    BOOST_TEST((encode_error(p) == DecodeError::not_ascending));
    p = sample();
    p.members[0].groups = {0, web};
    BOOST_TEST((encode_error(p) == DecodeError::bad_security_policy));
    // A member's groups and a rule's peer group need not be listed.
    p = sample();
    p.members[2].groups = {0x9999};
    p.groups[1].inbound[0].peer = proto::security_group_peer(0x9998);
    BOOST_TEST(proto::encode_security_policy(p).has_value());

    struct TrackCase {
        proto::SecurityTracking t;
        DecodeError want;
    };
    const proto::SecurityTracking ok{.nic_id = 0x10};
    auto with = [&ok](auto f) {
        auto t = ok;
        f(t);
        return t;
    };
    const TrackCase cases[] = {
        {with([](auto& t) { t.nic_id = 0; }), DecodeError::bad_nic_id},
        {with([](auto& t) { t.tcp_established = 59; }), DecodeError::bad_security_policy},
        {with([](auto& t) { t.tcp_established = 432'001; }), DecodeError::bad_security_policy},
        {with([](auto& t) { t.udp_stream = 59; }), DecodeError::bad_security_policy},
        {with([](auto& t) { t.udp_stream = 181; }), DecodeError::bad_security_policy},
        {with([](auto& t) { t.udp = 29; }), DecodeError::bad_security_policy},
        {with([](auto& t) { t.udp = 61; }), DecodeError::bad_security_policy},
        {with([](auto& t) { t.max_flows = proto::max_nic_flows + 1; }),
         DecodeError::bad_security_policy},
    };
    for (const auto& c : cases) {
        p = sample();
        p.tracking = {c.t};
        BOOST_TEST((encode_error(p) == c.want));
    }
    // The range ends themselves are fine.
    p = sample();
    p.tracking = {{.nic_id = 1,
                   .tcp_established = 60,
                   .udp_stream = 60,
                   .udp = 60,
                   .max_flows = proto::max_nic_flows}};
    BOOST_TEST(proto::encode_security_policy(p).has_value());
    p = sample();
    p.tracking = {{.nic_id = 2}, {.nic_id = 1}};
    BOOST_TEST((encode_error(p) == DecodeError::nic_ids_not_ascending));
}

BOOST_AUTO_TEST_CASE(rule_rules) {
    // Allowed shapes.
    SecurityRule icmp_any{.protocol = proto::security_protocol_icmp,
                          .family = proto::security_family_ipv4,
                          .from = proto::security_icmp_any,
                          .to = proto::security_icmp_any};
    SecurityRule v6_prefix{.protocol = proto::security_protocol_udp,
                           .family = proto::security_family_ipv6,
                           .length = 128,
                           .from = 53,
                           .to = 53};
    v6_prefix.peer.fill(std::byte{0xFD});
    const SecurityRule other{
        .protocol = 47, .family = proto::security_family_ipv4, .length = 0, .from = 0, .to = 0};
    for (const auto& r : {icmp_any, v6_prefix, other, tcp4(0, 65535), tcp4(1, 1, 10, 8),
                          icmp6(1, 4), from_group(proto::security_protocol_icmp, 8, 0, web),
                          from_group(proto::security_protocol_icmpv6, 128, 0, web)}) {
        BOOST_TEST(proto::encode_security_policy(with_rule(r)).has_value());
    }

    // Refused shapes, all bad_security_rule.
    auto r = tcp4(80, 79);
    std::vector<SecurityRule> bad{r};
    r = all4();
    r.protocol = 6;
    bad.push_back(r);
    r = all4();
    r.to = 1;
    bad.push_back(r);
    r = tcp4(80, 80);
    r.flags = 0x04;  // unknown flag
    bad.push_back(r);
    bad.push_back(icmp6(256, 0));
    bad.push_back(icmp6(1, 256));
    bad.push_back(icmp6(proto::security_icmp_any, 0));  // a code without a type
    r = icmp6(1, 0);
    r.family = proto::security_family_ipv4;  // ICMPv6 from an IPv4 prefix
    bad.push_back(r);
    r = icmp_any;
    r.family = proto::security_family_ipv6;  // ICMP from an IPv6 prefix
    r.length = 0;
    bad.push_back(r);
    r = other;
    r.from = 1;
    bad.push_back(r);
    r = tcp4(80, 80, 10, 33);  // IPv4 longer than 32
    bad.push_back(r);
    r = tcp4(80, 80, 10, 6);  // 10/6 has a host bit
    bad.push_back(r);
    r = tcp4(80, 80);
    r.peer[4] = std::byte{1};  // bytes past the IPv4 address
    r.length = 32;
    bad.push_back(r);
    r = v6_prefix;
    r.length = 129;
    bad.push_back(r);
    r = tcp4(80, 80);
    r.family = 5;
    bad.push_back(r);
    r = from_group(6, 80, 80, 0);  // group 0
    bad.push_back(r);
    r = from_group(6, 80, 80, web);
    r.family = proto::security_family_ipv4;
    bad.push_back(r);
    r = from_group(6, 80, 80, web);
    r.length = 1;
    bad.push_back(r);
    r = from_group(6, 80, 80, web);
    r.peer[8] = std::byte{1};
    bad.push_back(r);
    for (const auto& b : bad) {
        BOOST_TEST((encode_error(with_rule(b)) == DecodeError::bad_security_rule));
    }

    // Lists are strictly ascending by encoded bytes, in each direction.
    auto p = sample();
    std::swap(p.groups[0].inbound[0], p.groups[0].inbound[1]);
    BOOST_TEST((encode_error(p) == DecodeError::not_ascending));
    p = sample();
    p.groups[0].inbound[1] = p.groups[0].inbound[0];
    BOOST_TEST((encode_error(p) == DecodeError::not_ascending));
    // The same rule inbound and outbound is fine.
    p = sample();
    p.groups[0].outbound = p.groups[0].inbound;
    BOOST_TEST(proto::encode_security_policy(p).has_value());
}

BOOST_AUTO_TEST_CASE(strict_decode) {
    const auto good = encoded(sample());
    BOOST_REQUIRE(proto::decode_security_policy(good).has_value());
    for (std::size_t n = 0; n < good.size(); ++n) {
        const auto e = decode_error(std::span{good}.first(n));
        BOOST_TEST((e == DecodeError::truncated));
    }
    auto b = good;
    b.push_back(std::byte{0});
    BOOST_TEST((decode_error(b) == DecodeError::trailing_bytes));
    b = good;
    b[0] = std::byte{'X'};
    BOOST_TEST((decode_error(b) == DecodeError::bad_magic));
    b = good;
    b[4] = std::byte{2};
    BOOST_TEST((decode_error(b) == DecodeError::bad_version));
    b = good;
    b[off_reserved] = std::byte{1};
    BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[off_groups + 12] = std::byte{1};  // a group's reserved bytes
    BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[offset_of_rules() + 8] = std::byte{1};  // a rule's reserved bytes
    BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[offset_of_members() + 9] = std::byte{1};  // a member's reserved bytes
    BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[offset_of_tracking() + 20] = std::byte{1};  // tracking reserved
    BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero));

    // Counts past their bounds.
    for (const auto& [off, value] :
         {std::pair{off_group_count, 1025}, std::pair{off_tracking_count, 1025},
          std::pair{off_rule_count, 4097}, std::pair{off_member_count, 4097},
          std::pair{off_membership_count, 16385}}) {
        b = good;
        b[off] = static_cast<std::byte>(value & 0xFF);
        b[off + 1] = static_cast<std::byte>(value >> 8);
        BOOST_TEST((decode_error(b) == DecodeError::too_many_entries));
    }
    // rule_count and membership_count must equal their sums.
    b = good;
    b[off_rule_count] = std::byte{6};
    BOOST_TEST((decode_error(b) == DecodeError::bad_security_policy));
    b = good;
    b[off_rule_count] = std::byte{4};
    BOOST_TEST((decode_error(b) == DecodeError::too_many_entries));
    b = good;
    b[off_membership_count] = std::byte{6};
    BOOST_TEST((decode_error(b) == DecodeError::bad_security_policy));
    b = good;
    b[off_membership_count] = std::byte{4};
    BOOST_TEST((decode_error(b) == DecodeError::too_many_entries));
    // A member's group_count of 0 or 17.
    b = good;
    b[offset_of_members() + 8] = std::byte{0};
    BOOST_TEST((decode_error(b) == DecodeError::bad_security_policy));
    b = good;
    b[offset_of_members() + 8] = std::byte{17};
    BOOST_TEST((decode_error(b) == DecodeError::bad_security_policy));

    std::vector<std::byte> huge(proto::max_security_policy_size + 1);
    BOOST_TEST((decode_error(huge) == DecodeError::trailing_bytes));
}

// Signed like the controller signs it, verified like oar-net verifies it.
BOOST_AUTO_TEST_CASE(signature_covers_rules_and_membership) {
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    const std::array keys{ak::test::controller_key(sample_key, ak::test::rfc_test1_public)};
    auto verifier = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(verifier.has_value());

    auto frame = encoded(sample());
    proto::set_security_policy_signature(frame,
                                         signer.sign(proto::security_policy_signed_bytes(frame)));
    const auto decoded = proto::decode_security_policy(frame);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(verifier
                   ->verify(proto::security_policy_signed_bytes(frame), decoded->signature,
                            decoded->key_id)
                   .has_value());
    // Opening web to port 81 after signing breaks it, and so does moving
    // a NIC into another group.
    for (const std::size_t at : {offset_of_rules() + 6, offset_of_members() + (3 * 16) + (2 * 8)}) {
        auto tampered = frame;
        tampered[at] = static_cast<std::byte>(std::to_integer<int>(tampered[at]) + 1);
        const auto t = proto::decode_security_policy(tampered);
        BOOST_REQUIRE(t.has_value());
        BOOST_TEST(
            !verifier
                 ->verify(proto::security_policy_signed_bytes(tampered), t->signature, t->key_id)
                 .has_value());
    }
}

BOOST_AUTO_TEST_CASE(errors_have_names) {
    for (auto e : {DecodeError::bad_security_rule, DecodeError::bad_security_policy}) {
        BOOST_TEST(std::string_view{proto::to_string(e)} != "unknown");
    }
}

BOOST_AUTO_TEST_SUITE_END()
