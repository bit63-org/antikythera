// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Security group rules: the compiler and evaluator
// (.kiro/specs/vpc-security-groups/ Requirement 1, design "Rule compiler",
// task 3).
//
// Pure functions. compile() takes one local NIC's groups from a decoded
// SecurityPolicy and produces, per direction and address family, the rules
// that can match a packet of that family, bucketed by protocol:
//
//   - a rule with a prefix peer goes to its prefix's family; a rule naming
//     a group goes to both, since a group's members own addresses of both
//     families (Requirement 1.3);
//   - all-protocols rules go to any_protocol, TCP and UDP to their own
//     buckets, ICMP and ICMPv6 to icmp, every other protocol to other;
//   - duplicates collapse, and a rule covered by an any-address rule of
//     the same bucket is dropped (an any-address all-protocols rule covers
//     everything). `all`, `tcp_all` and `udp_all` are exact: true exactly
//     when one rule allows every packet (or every TCP or UDP packet with
//     ports) from or to every address of the family, which is EC2's test
//     for untracked connections (Requirement 2.7).
//
// A NIC's groups must all be in the policy (else missing_group: the role
// refuses the frame whole, Requirement 5.5), and their rules may number at
// most proto::max_nic_rules_per_direction per direction, counted before
// collapsing, as EC2's quota counts them (Requirement 4.6).
//
// Matching (Requirement 1.2): the packet's remote address is its source
// inbound and its destination outbound. TCP and UDP rules match the
// destination port in both directions (EC2's rules name the port on the
// NIC's side inbound and the peer's side outbound, which is the
// destination either way), and only a packet carrying its L4 header (a
// later fragment has none; the flow table's fragment cache handles
// those). ICMP and ICMPv6 rules match type and code, each a value or any,
// likewise only with the header; the packet parser leaves ICMP in IPv6
// and ICMPv6 in IPv4 headerless, so those never match an ICMP rule. Other
// protocols and all-protocols rules match on the protocol number alone. A
// group peer matches when the remote address's owner (the caller looks it
// up in the VNI's mapping) is a member of the group: the caller passes the
// owner's sorted memberships, empty for no owner.
//
// security_rules_naive evaluates the same thing straight from the policy's
// rules, with no compilation; fuzz_security_rules compares the two.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include "oar/net/packet.hpp"
#include "proto/security_policy.hpp"

namespace ak::oar::net::security {

enum class Direction : std::uint8_t {
    inbound,   // the NIC receives
    outbound,  // the NIC sends
};

struct Prefix {
    bool ipv6{false};
    Ipv6Address address{};  // IPv4 in the first four bytes, the rest zero
    std::uint8_t length{0};

    friend auto operator==(const Prefix&, const Prefix&) -> bool = default;
};

struct CompiledRule {
    Prefix peer{};              // unused with peer_is_group
    std::uint64_t group_id{0};  // the peer group with peer_is_group
    bool peer_is_group{false};
    std::uint16_t from{0};     // ports, or ICMP type with 0xFFFF any
    std::uint16_t to{0};       // ports, or ICMP code with 0xFFFF any
    std::uint8_t protocol{0};  // for icmp and other: the protocol number

    friend auto operator==(const CompiledRule&, const CompiledRule&) -> bool = default;
};

struct CompiledDirection {
    bool all{false};      // all protocols, any address: everything is allowed
    bool tcp_all{false};  // every TCP port from or to any address
    bool udp_all{false};  // every UDP port from or to any address
    std::vector<CompiledRule> tcp;
    std::vector<CompiledRule> udp;
    std::vector<CompiledRule> icmp;
    std::vector<CompiledRule> other;
    std::vector<CompiledRule> any_protocol;

    // Rules kept after collapsing, across every bucket.
    [[nodiscard]] auto size() const noexcept -> std::size_t {
        return tcp.size() + udp.size() + icmp.size() + other.size() + any_protocol.size();
    }
};

// One NIC's rules, by direction and family.
struct CompiledRules {
    CompiledDirection inbound4;
    CompiledDirection inbound6;
    CompiledDirection outbound4;
    CompiledDirection outbound6;

    [[nodiscard]] auto direction(Direction d, packet::IpFamily f) const noexcept
        -> const CompiledDirection& {
        if (d == Direction::inbound) {
            return f == packet::IpFamily::ipv4 ? inbound4 : inbound6;
        }
        return f == packet::IpFamily::ipv4 ? outbound4 : outbound6;
    }
};

enum class CompileError : std::uint8_t {
    missing_group,   // the NIC is a member of a group whose rules the policy lacks
    too_many_rules,  // more than max_nic_rules_per_direction in one direction
};

[[nodiscard]] auto to_string(CompileError e) noexcept -> const char*;

// The fields of a packet rules look at, from the NIC's point of view.
struct PacketView {
    packet::IpFamily family{packet::IpFamily::ipv4};
    std::uint8_t protocol{0};
    bool has_l4{false};
    std::uint16_t dst_port{0};
    std::uint8_t icmp_type{0};
    std::uint8_t icmp_code{0};
    Ipv6Address remote{};  // IPv4 in the first four bytes, the rest zero
};

// The view of `p` for a NIC sending (outbound) or receiving (inbound) it.
[[nodiscard]] auto view(const packet::ParsedPacket& p, Direction d) noexcept -> PacketView;

// The groups `nic` belongs to in `policy` (ascending), or none.
[[nodiscard]] auto member_groups(const proto::SecurityPolicy& policy, std::uint64_t nic) noexcept
    -> std::span<const std::uint64_t>;

// Compiles the rules of `groups` (a NIC's memberships, ascending) from
// `policy`. No groups at all compile to rules that allow nothing.
[[nodiscard]] auto compile(const proto::SecurityPolicy& policy,
                           std::span<const std::uint64_t> groups)
    -> std::expected<CompiledRules, CompileError>;

// Whether `d` allows `v`; `remote_groups` are the memberships of the
// remote address's owner, ascending (empty if it has none).
[[nodiscard]] auto allows(const CompiledDirection& d, const PacketView& v,
                          std::span<const std::uint64_t> remote_groups) noexcept -> bool;

// The reference: Requirement 1 read literally over the policy's rules.
namespace naive {

// What compile() would refuse, or nothing.
[[nodiscard]] auto check(const proto::SecurityPolicy& policy, std::span<const std::uint64_t> groups)
    -> std::expected<void, CompileError>;

[[nodiscard]] auto allows(const proto::SecurityPolicy& policy,
                          std::span<const std::uint64_t> groups, Direction d, const PacketView& v,
                          std::span<const std::uint64_t> remote_groups) -> bool;

// The untracked tests: one rule allowing every packet (all), or every
// TCP or UDP port (tcp_all, udp_all), from or to every address of `f`.
[[nodiscard]] auto all(const proto::SecurityPolicy& policy, std::span<const std::uint64_t> groups,
                       Direction d, packet::IpFamily f) -> bool;
[[nodiscard]] auto all_ports(const proto::SecurityPolicy& policy,
                             std::span<const std::uint64_t> groups, Direction d, packet::IpFamily f,
                             std::uint8_t protocol) -> bool;

}  // namespace naive

}  // namespace ak::oar::net::security
