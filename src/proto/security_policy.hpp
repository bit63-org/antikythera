// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// SecurityPolicy: one VPC's security groups as one server needs them
// (.kiro/specs/vpc-security-groups/ Requirement 5, design "SecurityPolicy
// frame"). The controller signs one per VPC per server hosting a NIC in
// it: the rules of every group with a member on that server, the
// membership of every NIC in the VPC (so a rule naming a group can match
// a remote NIC's addresses through the mapping), and the connection
// tracking settings of the server's own NICs. helm forwards it unmodified,
// in OarLink chunks, to the network roles, which check the signature and
// compile each local NIC's rules.
//
// It is a full per-VNI snapshot at `policy_version`, so applying it is
// idempotent and a server that missed versions catches up from the newest
// alone. Server and key IDs are inside the signed bytes, so it cannot be
// replayed to another server. Whether a NIC is filtered at all is not up
// to this frame: MapUpdate version 4's flags bit 1 says so, and a NIC
// marked enforced with no membership here is denied everything.
//
// Layout (little-endian):
//   0x00  magic             u32  'AKSP'
//   0x04  version           u16  frame format version (1)
//   0x06  key_id            u16  controller key that signed it; non-zero
//   0x08  server_id         u64  target server; non-zero
//   0x10  vni               u32  VPC's 24-bit Geneve VNI; non-zero
//   0x14  group_count       u16  at most max_security_groups
//   0x16  tracking_count    u16  at most max_security_tracking
//   0x18  policy_version    u64  per VPC, starts at 1, strictly increasing
//   0x20  rule_count        u16  at most max_security_rules; the sum of
//                                every group's two counts
//   0x22  member_count      u16  at most max_security_members
//   0x24  membership_count  u16  at most max_security_memberships; the sum
//                                of every member's group_count
//   0x26  reserved          u16  zero
//   0x28  groups x group_count, group_id strictly ascending (16 bytes):
//           group_id u64 | inbound_count u16 | outbound_count u16 |
//           reserved u32
//         rules x rule_count, group by group, inbound then outbound, each
//         list strictly ascending by its 32 encoded bytes:
//           protocol u8 | flags u8 (bit 0 all protocols, bit 1 peer is a
//           group) | family u8 (4, 6; 0 for a group peer) | length u8 |
//           from u16 | to u16 | reserved [8] | peer [16]
//         members x member_count, nic_id strictly ascending (16 bytes):
//           nic_id u64 | group_count u8 (1..16) | reserved [7]
//         memberships x membership_count, member by member (8 bytes):
//           group_id u64, strictly ascending within a member
//         tracking x tracking_count, nic_id strictly ascending (24 bytes):
//           nic_id u64 | tcp_established u32 (60..432000) |
//           udp_stream u16 (60..180) | udp u16 (30..60) |
//           max_flows u32 (0: the role's default, else 1..2^24) |
//           reserved u32
//   then  signature         64 bytes, Ed25519 over every byte before it
//
// Rules: group and NIC IDs are non-zero. With the all-protocols flag,
// protocol, from and to are zero. TCP (6) and UDP (17) carry a port range
// with from <= to. ICMP (1) and ICMPv6 (58) carry a type in `from` and a
// code in `to`, each 0..255 or 0xFFFF for any; a specific code needs a
// specific type, and the protocol must match the peer's family (ICMP 4,
// ICMPv6 6) unless the peer is a group. Every other protocol has from and
// to zero. A prefix peer has family 4 or 6, a length within the family and
// no bit set past it (IPv4 in the first four bytes, the rest zero). A
// group peer has family 0, length 0, a non-zero group ID little-endian in
// the first eight bytes and the rest zero. A rule's peer group need not be
// listed, and neither need a remote member's groups.
//
// Two checks need the receiving role's own state and are made there, not
// here: every group a local NIC belongs to is listed, and no local NIC has
// more than max_nic_rules_per_direction rules per direction across its
// groups (security_rules.hpp).
//
// The largest frame is max_security_policy_size, 368,744 bytes: below the
// largest MapUpdate, so max_record_payload does not grow.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"
#include "proto/map_update.hpp"
#include "proto/vpc_config.hpp"

namespace ak::proto {

inline constexpr std::uint32_t security_policy_magic = 0x5053'4B41;  // "AKSP" as LE bytes
inline constexpr std::uint16_t security_policy_version = 1;
inline constexpr std::size_t security_policy_header_size = 0x28;
inline constexpr std::size_t security_group_entry_size = 16;
inline constexpr std::size_t security_rule_size = 32;
inline constexpr std::size_t security_member_entry_size = 16;
inline constexpr std::size_t security_membership_size = 8;
inline constexpr std::size_t security_tracking_size = 24;
inline constexpr std::size_t security_peer_size = 16;

inline constexpr std::size_t max_security_groups = 1024;
inline constexpr std::size_t max_security_tracking = 1024;
inline constexpr std::size_t max_security_rules = 4096;
inline constexpr std::size_t max_security_members = 4096;
inline constexpr std::size_t max_security_memberships = 16384;
inline constexpr std::size_t max_groups_per_member = 16;  // EC2's quota per NIC
inline constexpr std::size_t max_nic_rules_per_direction = 1000;

inline constexpr std::uint8_t security_rule_all_protocols = 0x01;
inline constexpr std::uint8_t security_rule_peer_group = 0x02;
inline constexpr std::uint8_t security_rule_known_flags =
    security_rule_all_protocols | security_rule_peer_group;
inline constexpr std::uint16_t security_icmp_any = 0xFFFF;

inline constexpr std::uint8_t security_protocol_icmp = 1;
inline constexpr std::uint8_t security_protocol_tcp = 6;
inline constexpr std::uint8_t security_protocol_udp = 17;
inline constexpr std::uint8_t security_protocol_icmpv6 = 58;
inline constexpr std::uint8_t security_family_group = 0;
inline constexpr std::uint8_t security_family_ipv4 = 4;
inline constexpr std::uint8_t security_family_ipv6 = 6;

// EC2's ConnectionTrackingSpecification ranges and defaults, in seconds.
inline constexpr std::uint32_t min_tcp_established_timeout = 60;
inline constexpr std::uint32_t max_tcp_established_timeout = 432'000;
inline constexpr std::uint16_t min_udp_stream_timeout = 60;
inline constexpr std::uint16_t max_udp_stream_timeout = 180;
inline constexpr std::uint16_t min_udp_timeout = 30;
inline constexpr std::uint16_t max_udp_timeout = 60;
inline constexpr std::uint32_t default_tcp_established_timeout = max_tcp_established_timeout;
inline constexpr std::uint16_t default_udp_stream_timeout = max_udp_stream_timeout;
inline constexpr std::uint16_t default_udp_timeout = min_udp_timeout;
inline constexpr std::uint32_t max_nic_flows = std::uint32_t{1} << 24U;

using SecurityPeer = std::array<std::byte, security_peer_size>;

// One allow rule, as on the wire. `peer` holds a prefix (IPv4 in the first
// four bytes) or, with security_rule_peer_group, a group ID.
struct SecurityRule {
    std::uint8_t protocol{0};
    std::uint8_t flags{0};
    std::uint8_t family{0};
    std::uint8_t length{0};
    std::uint16_t from{0};
    std::uint16_t to{0};
    SecurityPeer peer{};

    [[nodiscard]] auto all_protocols() const noexcept -> bool {
        return (flags & security_rule_all_protocols) != 0;
    }
    [[nodiscard]] auto peer_is_group() const noexcept -> bool {
        return (flags & security_rule_peer_group) != 0;
    }
    // The peer's group ID (zero unless peer_is_group()).
    [[nodiscard]] auto peer_group() const noexcept -> std::uint64_t {
        if (!peer_is_group()) {
            return 0;
        }
        std::uint64_t id = 0;
        for (std::size_t i = 0; i < sizeof(id); ++i) {
            id |= std::uint64_t{std::to_integer<std::uint8_t>(peer[i])} << (8U * i);
        }
        return id;
    }

    friend auto operator==(const SecurityRule&, const SecurityRule&) -> bool = default;
};

// A peer field naming group `id`.
[[nodiscard]] inline auto security_group_peer(std::uint64_t id) noexcept -> SecurityPeer {
    SecurityPeer p{};
    for (std::size_t i = 0; i < sizeof(id); ++i) {
        p[i] = static_cast<std::byte>((id >> (8U * i)) & 0xFFU);
    }
    return p;
}

struct SecurityGroup {
    std::uint64_t group_id{0};
    std::vector<SecurityRule> inbound{};   // strictly ascending by encoded bytes
    std::vector<SecurityRule> outbound{};  // likewise

    friend auto operator==(const SecurityGroup&, const SecurityGroup&) -> bool = default;
};

struct SecurityMember {
    std::uint64_t nic_id{0};
    std::vector<std::uint64_t> groups{};  // 1..16, strictly ascending

    friend auto operator==(const SecurityMember&, const SecurityMember&) -> bool = default;
};

struct SecurityTracking {
    std::uint64_t nic_id{0};
    std::uint32_t tcp_established{default_tcp_established_timeout};
    std::uint16_t udp_stream{default_udp_stream_timeout};
    std::uint16_t udp{default_udp_timeout};
    std::uint32_t max_flows{0};  // 0: the role's default

    friend auto operator==(const SecurityTracking&, const SecurityTracking&) -> bool = default;
};

struct SecurityPolicy {
    std::uint64_t server_id{0};
    KeyId key_id{no_key_id};
    std::uint32_t vni{0};
    std::uint64_t policy_version{0};
    std::vector<SecurityGroup> groups{};       // strictly ascending group_id
    std::vector<SecurityMember> members{};     // strictly ascending nic_id
    std::vector<SecurityTracking> tracking{};  // strictly ascending nic_id
    Ed25519Signature signature{};

    friend auto operator==(const SecurityPolicy&, const SecurityPolicy&) -> bool = default;
};

[[nodiscard]] inline constexpr auto security_policy_size(std::size_t groups, std::size_t rules,
                                                         std::size_t members,
                                                         std::size_t memberships,
                                                         std::size_t tracking) noexcept
    -> std::size_t {
    return security_policy_header_size + (groups * security_group_entry_size) +
           (rules * security_rule_size) + (members * security_member_entry_size) +
           (memberships * security_membership_size) + (tracking * security_tracking_size) +
           ed25519_signature_size;
}

inline constexpr std::size_t min_security_policy_size = security_policy_size(0, 0, 0, 0, 0);
inline constexpr std::size_t max_security_policy_size =
    security_policy_size(max_security_groups, max_security_rules, max_security_members,
                         max_security_memberships, max_security_tracking);
static_assert(max_security_policy_size == 368'744);
static_assert(max_security_policy_size <= max_map_update_size);

// The bytes a SecurityPolicy signature covers: all but the trailing 64.
[[nodiscard]] inline auto security_policy_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return frame.first(
        frame.size() >= ed25519_signature_size ? frame.size() - ed25519_signature_size : 0);
}

inline auto set_security_policy_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (frame.size() >= min_security_policy_size) {
        std::ranges::copy(signature, frame.end() - ed25519_signature_size);
    }
}

namespace detail {

[[nodiscard]] inline auto security_rule_bytes(const SecurityRule& r) noexcept
    -> std::array<std::byte, security_rule_size> {
    std::array<std::byte, security_rule_size> b{};
    b[0] = std::byte{r.protocol};
    b[1] = std::byte{r.flags};
    b[2] = std::byte{r.family};
    b[3] = std::byte{r.length};
    b[4] = static_cast<std::byte>(r.from & 0xFFU);
    b[5] = static_cast<std::byte>(r.from >> 8U);
    b[6] = static_cast<std::byte>(r.to & 0xFFU);
    b[7] = static_cast<std::byte>(r.to >> 8U);
    std::ranges::copy(r.peer, b.begin() + 16);
    return b;
}

[[nodiscard]] inline auto valid_icmp_selector(const SecurityRule& r) noexcept -> bool {
    constexpr std::uint16_t max_value = 0xFF;
    const bool type_ok = r.from <= max_value || r.from == security_icmp_any;
    const bool code_ok = r.to <= max_value || r.to == security_icmp_any;
    const bool specific_code_needs_type = r.from != security_icmp_any || r.to == security_icmp_any;
    return type_ok && code_ok && specific_code_needs_type;
}

[[nodiscard]] inline auto valid_security_rule(const SecurityRule& r) noexcept -> bool {
    if ((r.flags & static_cast<std::uint8_t>(~security_rule_known_flags)) != 0) {
        return false;
    }
    if (r.peer_is_group()) {
        if (r.family != security_family_group || r.length != 0 || r.peer_group() == 0 ||
            !all_zero(std::span{r.peer}.subspan(sizeof(std::uint64_t)))) {
            return false;
        }
    } else {
        constexpr std::size_t ipv4_bits = 32;
        constexpr std::size_t ipv6_bits = 128;
        const std::size_t limit = r.family == security_family_ipv4   ? ipv4_bits
                                  : r.family == security_family_ipv6 ? ipv6_bits
                                                                     : 0;
        if (limit == 0 || r.length > limit || !vpc_host_bits_clear(r.peer, r.length)) {
            return false;
        }
    }
    if (r.all_protocols()) {
        return r.protocol == 0 && r.from == 0 && r.to == 0;
    }
    switch (r.protocol) {
        case security_protocol_tcp:
        case security_protocol_udp:
            return r.from <= r.to;
        case security_protocol_icmp:
            return valid_icmp_selector(r) &&
                   (r.peer_is_group() || r.family == security_family_ipv4);
        case security_protocol_icmpv6:
            return valid_icmp_selector(r) &&
                   (r.peer_is_group() || r.family == security_family_ipv6);
        default:
            return r.from == 0 && r.to == 0;
    }
}

[[nodiscard]] inline auto check_security_rules(const std::vector<SecurityRule>& rules) noexcept
    -> std::expected<void, DecodeError> {
    for (std::size_t i = 0; i < rules.size(); ++i) {
        if (!valid_security_rule(rules[i])) {
            return std::unexpected(DecodeError::bad_security_rule);
        }
        if (i > 0 && !(security_rule_bytes(rules[i - 1]) < security_rule_bytes(rules[i]))) {
            return std::unexpected(DecodeError::not_ascending);
        }
    }
    return {};
}

[[nodiscard]] inline auto valid_security_tracking(const SecurityTracking& t) noexcept -> bool {
    return t.nic_id != 0 && t.tcp_established >= min_tcp_established_timeout &&
           t.tcp_established <= max_tcp_established_timeout &&
           t.udp_stream >= min_udp_stream_timeout && t.udp_stream <= max_udp_stream_timeout &&
           t.udp >= min_udp_timeout && t.udp <= max_udp_timeout && t.max_flows <= max_nic_flows;
}

[[nodiscard]] inline auto check_security_policy(const SecurityPolicy& p) noexcept
    -> std::expected<void, DecodeError> {
    if (p.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (p.server_id == 0) {
        return std::unexpected(DecodeError::bad_server_id);
    }
    if (p.vni == 0 || p.vni > max_vni) {
        return std::unexpected(DecodeError::bad_vni);
    }
    if (p.policy_version == 0) {
        return std::unexpected(DecodeError::bad_policy_version);
    }
    if (p.groups.size() > max_security_groups || p.members.size() > max_security_members ||
        p.tracking.size() > max_security_tracking) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    std::size_t rules = 0;
    for (std::size_t i = 0; i < p.groups.size(); ++i) {
        const SecurityGroup& g = p.groups[i];
        if (g.group_id == 0) {
            return std::unexpected(DecodeError::bad_security_policy);
        }
        if (i > 0 && p.groups[i - 1].group_id >= g.group_id) {
            return std::unexpected(DecodeError::not_ascending);
        }
        rules += g.inbound.size() + g.outbound.size();
        if (rules > max_security_rules) {
            return std::unexpected(DecodeError::too_many_entries);
        }
        if (auto ok = check_security_rules(g.inbound); !ok) {
            return ok;
        }
        if (auto ok = check_security_rules(g.outbound); !ok) {
            return ok;
        }
    }
    std::size_t memberships = 0;
    for (std::size_t i = 0; i < p.members.size(); ++i) {
        const SecurityMember& m = p.members[i];
        if (m.nic_id == 0) {
            return std::unexpected(DecodeError::bad_nic_id);
        }
        if (i > 0 && p.members[i - 1].nic_id >= m.nic_id) {
            return std::unexpected(DecodeError::nic_ids_not_ascending);
        }
        if (m.groups.empty() || m.groups.size() > max_groups_per_member) {
            return std::unexpected(DecodeError::bad_security_policy);
        }
        memberships += m.groups.size();
        if (memberships > max_security_memberships) {
            return std::unexpected(DecodeError::too_many_entries);
        }
        for (std::size_t g = 0; g < m.groups.size(); ++g) {
            if (m.groups[g] == 0) {
                return std::unexpected(DecodeError::bad_security_policy);
            }
            if (g > 0 && m.groups[g - 1] >= m.groups[g]) {
                return std::unexpected(DecodeError::not_ascending);
            }
        }
    }
    for (std::size_t i = 0; i < p.tracking.size(); ++i) {
        const SecurityTracking& t = p.tracking[i];
        if (t.nic_id == 0) {
            return std::unexpected(DecodeError::bad_nic_id);
        }
        if (i > 0 && p.tracking[i - 1].nic_id >= t.nic_id) {
            return std::unexpected(DecodeError::nic_ids_not_ascending);
        }
        if (!valid_security_tracking(t)) {
            return std::unexpected(DecodeError::bad_security_policy);
        }
    }
    return {};
}

[[nodiscard]] inline auto read_security_rule(wire::Reader& r)
    -> std::expected<SecurityRule, DecodeError> {
    auto protocol = r.u8();
    auto flags = r.u8();
    auto family = r.u8();
    auto length = r.u8();
    auto from = r.le16();
    auto to = r.le16();
    auto reserved = r.bytes(8);
    auto peer = r.bytes(security_peer_size);
    if (!protocol || !flags || !family || !length || !from || !to || !reserved || !peer) {
        return std::unexpected(DecodeError::truncated);
    }
    if (!all_zero(*reserved)) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    SecurityRule rule{.protocol = *protocol,
                      .flags = *flags,
                      .family = *family,
                      .length = *length,
                      .from = *from,
                      .to = *to};
    std::ranges::copy(*peer, rule.peer.begin());
    return rule;
}

}  // namespace detail

// Strict decode. Does not verify the signature: the receiver verifies
// security_policy_signed_bytes(frame) against `signature` under `key_id`
// before acting on anything else in the result.
[[nodiscard]] inline auto decode_security_policy(std::span<const std::byte> bytes)
    -> std::expected<SecurityPolicy, DecodeError> {
    if (bytes.size() > max_security_policy_size) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    wire::Reader r{bytes};
    auto magic = r.le32();
    auto version = r.le16();
    auto key_id = r.le16();
    auto server_id = r.le64();
    auto vni = r.le32();
    auto group_count = r.le16();
    auto tracking_count = r.le16();
    auto policy_version = r.le64();
    auto rule_count = r.le16();
    auto member_count = r.le16();
    auto membership_count = r.le16();
    auto reserved = r.le16();
    if (!magic || !version || !key_id || !server_id || !vni || !group_count || !tracking_count ||
        !policy_version || !rule_count || !member_count || !membership_count || !reserved) {
        return std::unexpected(DecodeError::truncated);
    }
    if (*magic != security_policy_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (*version != security_policy_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (*reserved != 0) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (*group_count > max_security_groups || *tracking_count > max_security_tracking ||
        *rule_count > max_security_rules || *member_count > max_security_members ||
        *membership_count > max_security_memberships) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    SecurityPolicy out{
        .server_id = *server_id, .key_id = *key_id, .vni = *vni, .policy_version = *policy_version};

    // Group entries first, then their rules in the same order.
    struct Counts {
        std::uint16_t inbound;
        std::uint16_t outbound;
    };
    std::vector<Counts> counts;
    counts.reserve(*group_count);
    out.groups.reserve(*group_count);
    std::size_t rules = 0;
    for (std::uint16_t i = 0; i < *group_count; ++i) {
        auto id = r.le64();
        auto inbound = r.le16();
        auto outbound = r.le16();
        auto pad = r.le32();
        if (!id || !inbound || !outbound || !pad) {
            return std::unexpected(DecodeError::truncated);
        }
        if (*pad != 0) {
            return std::unexpected(DecodeError::reserved_not_zero);
        }
        rules += std::size_t{*inbound} + *outbound;
        if (rules > *rule_count) {
            return std::unexpected(DecodeError::too_many_entries);
        }
        out.groups.push_back(SecurityGroup{.group_id = *id});
        counts.push_back(Counts{.inbound = *inbound, .outbound = *outbound});
    }
    if (rules != *rule_count) {
        return std::unexpected(DecodeError::bad_security_policy);
    }
    for (std::size_t i = 0; i < out.groups.size(); ++i) {
        for (auto* list : {&out.groups[i].inbound, &out.groups[i].outbound}) {
            const std::uint16_t n =
                list == &out.groups[i].inbound ? counts[i].inbound : counts[i].outbound;
            list->reserve(n);
            for (std::uint16_t k = 0; k < n; ++k) {
                auto rule = detail::read_security_rule(r);
                if (!rule) {
                    return std::unexpected(rule.error());
                }
                list->push_back(*rule);
            }
        }
    }

    // Member entries, then the memberships they count.
    std::vector<std::uint8_t> group_counts;
    group_counts.reserve(*member_count);
    out.members.reserve(*member_count);
    std::size_t memberships = 0;
    for (std::uint16_t i = 0; i < *member_count; ++i) {
        auto nic = r.le64();
        auto n = r.u8();
        auto pad = r.bytes(7);
        if (!nic || !n || !pad) {
            return std::unexpected(DecodeError::truncated);
        }
        if (!detail::all_zero(*pad)) {
            return std::unexpected(DecodeError::reserved_not_zero);
        }
        if (*n == 0 || *n > max_groups_per_member) {
            return std::unexpected(DecodeError::bad_security_policy);
        }
        memberships += *n;
        if (memberships > *membership_count) {
            return std::unexpected(DecodeError::too_many_entries);
        }
        out.members.push_back(SecurityMember{.nic_id = *nic});
        group_counts.push_back(*n);
    }
    if (memberships != *membership_count) {
        return std::unexpected(DecodeError::bad_security_policy);
    }
    for (std::size_t i = 0; i < out.members.size(); ++i) {
        out.members[i].groups.reserve(group_counts[i]);
        for (std::uint8_t k = 0; k < group_counts[i]; ++k) {
            auto id = r.le64();
            if (!id) {
                return std::unexpected(DecodeError::truncated);
            }
            out.members[i].groups.push_back(*id);
        }
    }

    out.tracking.reserve(*tracking_count);
    for (std::uint16_t i = 0; i < *tracking_count; ++i) {
        auto nic = r.le64();
        auto tcp = r.le32();
        auto stream = r.le16();
        auto udp = r.le16();
        auto max_flows = r.le32();
        auto pad = r.le32();
        if (!nic || !tcp || !stream || !udp || !max_flows || !pad) {
            return std::unexpected(DecodeError::truncated);
        }
        if (*pad != 0) {
            return std::unexpected(DecodeError::reserved_not_zero);
        }
        out.tracking.push_back(SecurityTracking{.nic_id = *nic,
                                                .tcp_established = *tcp,
                                                .udp_stream = *stream,
                                                .udp = *udp,
                                                .max_flows = *max_flows});
    }

    auto signature = r.bytes(ed25519_signature_size);
    if (!signature) {
        return std::unexpected(DecodeError::truncated);
    }
    if (r.remaining() != 0) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    std::ranges::copy(*signature, out.signature.begin());
    if (auto ok = detail::check_security_policy(out); !ok) {
        return std::unexpected(ok.error());
    }
    return out;
}

// Encodes a SecurityPolicy frame (with whatever is in `signature`),
// enforcing every rule decode_security_policy checks.
[[nodiscard]] inline auto encode_security_policy(const SecurityPolicy& p)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_security_policy(p); !ok) {
        return std::unexpected(ok.error());
    }
    std::size_t rules = 0;
    for (const auto& g : p.groups) {
        rules += g.inbound.size() + g.outbound.size();
    }
    std::size_t memberships = 0;
    for (const auto& m : p.members) {
        memberships += m.groups.size();
    }
    std::vector<std::byte> out;
    out.reserve(security_policy_size(p.groups.size(), rules, p.members.size(), memberships,
                                     p.tracking.size()));
    wire::Writer w{out};
    w.le32(security_policy_magic);
    w.le16(security_policy_version);
    w.le16(p.key_id);
    w.le64(p.server_id);
    w.le32(p.vni);
    w.le16(static_cast<std::uint16_t>(p.groups.size()));
    w.le16(static_cast<std::uint16_t>(p.tracking.size()));
    w.le64(p.policy_version);
    w.le16(static_cast<std::uint16_t>(rules));
    w.le16(static_cast<std::uint16_t>(p.members.size()));
    w.le16(static_cast<std::uint16_t>(memberships));
    w.le16(0);
    for (const auto& g : p.groups) {
        w.le64(g.group_id);
        w.le16(static_cast<std::uint16_t>(g.inbound.size()));
        w.le16(static_cast<std::uint16_t>(g.outbound.size()));
        w.le32(0);
    }
    for (const auto& g : p.groups) {
        for (const auto* list : {&g.inbound, &g.outbound}) {
            for (const auto& rule : *list) {
                w.bytes(detail::security_rule_bytes(rule));
            }
        }
    }
    for (const auto& m : p.members) {
        w.le64(m.nic_id);
        w.u8(static_cast<std::uint8_t>(m.groups.size()));
        w.bytes(std::array<std::byte, 7>{});
    }
    for (const auto& m : p.members) {
        for (const std::uint64_t g : m.groups) {
            w.le64(g);
        }
    }
    for (const auto& t : p.tracking) {
        w.le64(t.nic_id);
        w.le32(t.tcp_established);
        w.le16(t.udp_stream);
        w.le16(t.udp);
        w.le32(t.max_flows);
        w.le32(0);
    }
    w.bytes(p.signature);
    return out;
}

}  // namespace ak::proto
