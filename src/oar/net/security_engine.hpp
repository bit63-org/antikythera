// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// SecurityEngine: a network role's security group enforcement
// (.kiro/specs/vpc-security-groups/ Requirements 1-4 and 6, design
// "SecurityEngine and the VSwitch", task 5).
//
// The engine owns the role's flow table, each VNI's security policy, and
// per local NIC its compiled rules and meter. The VSwitch calls check()
// with the packet it already parsed, once for the sender (outbound) and
// once for a local receiver (inbound), and only for NICs whose mapping
// entry enforces security groups (Requirement 6); group frames use
// check_stateless(), which reads the rules alone (Requirement 1.6).
//
// check() runs, in order:
//   1. no membership: a NIC the current policy lists in no group (or whose
//      VNI has no policy, or whose rules the policy cannot compile) is
//      drop_no_group, fail closed (Requirements 1.4, 6.2);
//   2. non-first fragments: allowed only when the fragment cache holds
//      their datagram's first fragment, allowed in the same direction
//      (Requirement 2.6), else drop_fragment;
//   3. untracked: TCP or UDP whose rules allow every port from and to
//      every address of the family in both directions passes with no flow
//      (Requirement 2.7);
//   4. the flow table: a live flow passes and moves on (Requirement 2.1);
//   5. related ICMP: an ICMP or ICMPv6 error passes when the packet it
//      quotes belongs to one of the NIC's flows, travelling the other way,
//      or would be untracked (Requirement 2.5);
//   6. the rules (Requirement 1): allowed packets open a flow, refused
//      when the NIC's limit or the role's budget leaves nothing to evict
//      (drop_flow_limit, drop_flow_budget; Requirement 4.1).
// An allowed first fragment is noted in the fragment cache whichever step
// allowed it.
//
// Policies and flushing (Requirement 2.8): each NIC remembers the policy
// generation and VNI its rules were compiled from. A NIC whose VNI's policy
// changed, or that moved VNI, is recompiled on its next packet, and its
// flows are flushed when its groups changed; rule and tracking changes
// keep flows. set_policy() does this at once for the local NICs it is
// given, after compiling every one of them first so that a refused policy
// changes nothing (Requirement 5.5). unenforced() flushes a NIC whose
// mapping entry no longer enforces (the VSwitch calls it per packet; it
// costs one lookup once the NIC has no flows).
//
// Time is whole seconds on the role's steady clock. Not thread-safe: the
// VSwitch's data-plane thread owns it.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

#include "oar/net/flow_table.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/security_rules.hpp"
#include "oar/net/siphash.hpp"
#include "proto/security_policy.hpp"

namespace ak::oar::net::security {

enum class Verdict : std::uint8_t {
    allow,
    drop_rule,         // no rule of the NIC's groups allows it
    drop_no_group,     // the NIC is in no group the role holds
    drop_fragment,     // a non-first fragment whose first fragment was not allowed
    drop_flow_limit,   // a new flow over the NIC's limit, nothing to evict
    drop_flow_budget,  // a new flow over the role's budget, nothing to evict
};

[[nodiscard]] auto to_string(Verdict v) noexcept -> const char*;

// Cumulative per NIC attachment (design "Meters and reporting"), except
// flows_in_use, a gauge.
struct SecurityMeter {
    std::uint64_t allowed_out{0};
    std::uint64_t allowed_in{0};
    std::uint64_t drop_out_rule{0};
    std::uint64_t drop_in_rule{0};
    std::uint64_t drop_no_group{0};
    std::uint64_t drop_fragment{0};
    std::uint64_t drop_flow_limit{0};
    std::uint64_t drop_flow_budget{0};
    std::uint64_t flows_evicted{0};  // the NIC's flows evicted to make room
    std::uint32_t flows_in_use{0};

    friend auto operator==(const SecurityMeter&, const SecurityMeter&) -> bool = default;
};

enum class SetPolicyError : std::uint8_t {
    vni_mismatch,    // the policy names another VNI
    missing_group,   // a local NIC is in a group whose rules the policy lacks
    too_many_rules,  // a local NIC's groups hold too many rules in one direction
};

[[nodiscard]] auto to_string(SetPolicyError e) noexcept -> const char*;

// Whether rules never apply to `p`: neighbor solicitations and
// advertisements, which the gateway's neighbor discovery needs between
// guests whatever their rules (Requirement 1.5).
[[nodiscard]] auto exempt(const packet::ParsedPacket& p) noexcept -> bool;

// Whether TCP or UDP (`protocol`) of family `f` is untracked under
// `rules`: allowed on every port from and to every address in both
// directions (Requirement 2.7). Always false for other protocols.
[[nodiscard]] auto untracked(const CompiledRules& rules, packet::IpFamily f,
                             std::uint8_t protocol) noexcept -> bool;

// The flow key of `p` for local NIC `index` sending (outbound) or
// receiving (inbound) it. TCP and UDP use their ports, ICMP and ICMPv6
// echo its identifier, everything else the addresses and protocol alone.
[[nodiscard]] auto flow_key(std::uint16_t index, Direction d,
                            const packet::ParsedPacket& p) noexcept -> FlowKey;

// Where a VNI's memberships come from when not from its policy's member
// list: a stream VNI's VniState (fleet-scale-networking task 6), which
// holds every NIC's groups, where a SecurityPolicy frame holds at most
// max_security_members.
class MemberSource {
public:
    MemberSource() = default;
    MemberSource(const MemberSource&) = default;
    MemberSource(MemberSource&&) = default;
    auto operator=(const MemberSource&) -> MemberSource& = default;
    auto operator=(MemberSource&&) -> MemberSource& = default;
    virtual ~MemberSource() = default;
    // `nic`'s groups, ascending; empty without a membership. Valid while
    // the source lives.
    [[nodiscard]] virtual auto member_groups(std::uint64_t nic) const
        -> std::span<const std::uint64_t> = 0;
};

class SecurityEngine {
public:
    SecurityEngine(FlowTableConfig config, const SipKey& key);

    // Replaces `vni`'s policy (null removes it), first compiling the rules
    // of each of `local_nics` (the attached NICs this VTEP hosts in the
    // VNI) and refusing the whole policy if one fails. Those NICs are
    // brought up to date at once; others on their next packet.
    auto set_policy(std::uint32_t vni, std::shared_ptr<const proto::SecurityPolicy> policy,
                    std::span<const std::uint64_t> local_nics)
        -> std::expected<void, SetPolicyError>;
    [[nodiscard]] auto policy(std::uint32_t vni) const -> const proto::SecurityPolicy*;
    // Reads `vni`'s memberships from `members` from now on (null: from the
    // policy again), and brings `local_nics` up to date. A NIC whose
    // groups changed loses its flows (Requirement 2.8). The policy's rule
    // caps are not checked again here: the caller checks them first with
    // check_members().
    auto set_members(std::uint32_t vni, std::shared_ptr<const MemberSource> members,
                     std::span<const std::uint64_t> local_nics) -> void;
    // Whether every NIC of `local_nics` that `members` puts in a group could
    // be served by `policy`: its groups listed, its rules within
    // max_nic_rules_per_direction (set_policy's checks).
    [[nodiscard]] static auto check_members(const proto::SecurityPolicy& policy,
                                            const MemberSource& members,
                                            std::span<const std::uint64_t> local_nics)
        -> std::expected<void, SetPolicyError>;

    // A NIC attached here: its meter starts at zero. Attaching an
    // attached NIC starts it again.
    auto attach(std::uint64_t nic) -> void;
    // Its flows and fragment entries go, and its meter with them.
    auto detach(std::uint64_t nic) -> void;
    [[nodiscard]] auto attached(std::uint64_t nic) const -> bool;
    // The NIC's mapping entry does not enforce security groups: its flows
    // and fragment entries go (once; later calls only look it up).
    auto unenforced(std::uint64_t nic) -> void;

    // The verdict on `p` for attached NIC `nic` in `vni`, sending
    // (outbound) or receiving (inbound) it. `remote_owner` is the NIC that
    // owns the packet's remote address in the VNI, 0 if none. A NIC that
    // is not attached is drop_no_group and counted nowhere.
    auto check(std::uint64_t nic, std::uint32_t vni, Direction d, const packet::ParsedPacket& p,
               std::uint64_t remote_owner, Seconds now) -> Verdict;
    // The rules alone, no flow and no fragment cache (group frames).
    auto check_stateless(std::uint64_t nic, std::uint32_t vni, Direction d,
                         const packet::ParsedPacket& p, std::uint64_t remote_owner) -> Verdict;

    // Egress-only gateway flows (vpc-internet-gateways Requirement 6.3) of
    // attached NIC `nic`, whether or not its groups are enforced, in the
    // same table under the same limits (FlowKind::eigw keys). They go with
    // the NIC's other flows when it detaches, its groups change or it
    // leaves the enforced set; its next packet out opens them again.
    // gateway_outbound() records or refreshes the flow of `p`, which the
    // NIC sends through an `eigw` route: false if the limits leave no
    // room, or the NIC is not attached.
    auto gateway_outbound(std::uint64_t nic, const packet::ParsedPacket& p, Seconds now) -> bool;
    // Whether `p`, arriving through an `eigw` route, answers one: an
    // ICMPv6 error through its quoted packet, a non-first fragment when
    // its first fragment did.
    auto gateway_inbound(std::uint64_t nic, const packet::ParsedPacket& p, Seconds now) -> bool;

    // Frees expired flows (bounded per call); returns how many.
    auto poll(Seconds now) -> std::size_t { return _flows.expire(now); }

    [[nodiscard]] auto meter(std::uint64_t nic) const -> std::optional<SecurityMeter>;
    // The NIC's compiled rules, if it is attached and holds a membership
    // (as of its last packet or policy change).
    [[nodiscard]] auto rules(std::uint64_t nic) const -> const CompiledRules*;
    [[nodiscard]] auto flows() const noexcept -> const FlowTable& { return _flows; }
    // The same table, for the NAT engine that shares it
    // (vpc-internet-gateways design "NatEngine").
    [[nodiscard]] auto flow_table() noexcept -> FlowTable& { return _flows; }
    [[nodiscard]] auto local_index(std::uint64_t nic) const -> std::optional<std::uint16_t>;
    // The attached NIC with local index `index`, if any.
    [[nodiscard]] auto nic_at(std::uint16_t index) const -> std::optional<std::uint64_t>;

private:
    struct VniPolicy {
        std::shared_ptr<const proto::SecurityPolicy> policy;
        std::uint64_t generation{0};
        std::shared_ptr<const MemberSource> members;  // null: the policy's list
    };
    struct NicState {
        std::uint16_t index{0};
        bool synced{false};
        std::uint32_t vni{0};
        std::uint64_t generation{0};  // of the policy the rules came from; 0: none
        std::vector<std::uint64_t> groups;
        std::optional<CompiledRules> rules;  // none: no membership, deny
        bool may_hold_flows{false};
        SecurityMeter meter;
    };

    auto sync(std::uint64_t nic, NicState& n, std::uint32_t vni) -> void;
    auto flush(NicState& n) -> void;
    [[nodiscard]] auto remote_groups(std::uint32_t vni, std::uint64_t owner) const
        -> std::span<const std::uint64_t>;
    [[nodiscard]] static auto groups_of(const VniPolicy& p, std::uint64_t nic)
        -> std::span<const std::uint64_t>;
    auto count(NicState& n, Direction d, Verdict v) -> Verdict;
    [[nodiscard]] auto related(const NicState& n, Direction d, const packet::ParsedPacket& p,
                               Seconds now) const -> bool;

    FlowTableConfig _config;
    FlowTable _flows;
    std::unordered_map<std::uint32_t, VniPolicy> _policies;
    std::unordered_map<std::uint64_t, NicState> _nics;
    std::unordered_map<std::uint16_t, std::uint64_t> _by_index;
    std::vector<std::uint16_t> _free_indexes;
    std::uint32_t _next_index{0};
    std::uint64_t _generation{0};
};

// A SipHash key from the OpenSSL RNG (Requirement 4.3). Aborts if the RNG
// fails: a predictable key would let a peer aim flows at one chain.
[[nodiscard]] auto random_sip_key() -> SipKey;

}  // namespace ak::oar::net::security
