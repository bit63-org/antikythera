// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// FlowTable: the network role's connection tracking state
// (.kiro/specs/vpc-security-groups/ Requirements 2 and 4, design "Flow
// table", task 4).
//
// One table per network role, shared by its NICs, so the flow budget is one
// number. A flow is keyed from its NIC's point of view (the NIC's address
// and port are `local`), so a connection between two NICs on different
// servers has one flow at each VTEP, and a reply finds the flow its
// request made whichever way it travels.
//
//   - Index: open addressing with linear probing over a power-of-two slot
//     array at least twice the budget, keyed by SipHash-2-4 under a 128-bit
//     key the caller draws from the OpenSSL RNG at start (Requirement 4.3).
//     Deletion shifts later entries back, so there are no tombstones and a
//     hostile stream cannot degrade lookups over time.
//   - Limits (Requirement 4.1, 4.2): each NIC has a flow limit (its
//     tracking entry's max_flows, or the role default) and the table has
//     the budget. A new flow over the NIC's limit first evicts that NIC's
//     oldest embryonic flow; over the budget, the requesting NIC's oldest
//     embryonic flow, then the oldest embryonic flow of the NIC holding the
//     most flows among those with one to give (lowest index on a tie).
//     With nothing to evict the open fails (flow_limit or
//     flow_budget) and existing flows are untouched.
//   - States only drive timeouts, there is no sequence check. TCP: syn
//     (120 s) and syn_ack (60 s), both embryonic; established (the NIC's
//     timeout); fin_one and fin_both (120 s); closed after a RST (10 s). A
//     SYN on a closed or fin_both flow starts it again from whichever side
//     sent it. A packet other than a SYN that opens a flow opens it
//     established (loose pickup, Requirement 2.2), or closed for a RST.
//     UDP and other protocols: unreplied (embryonic), replied once the far
//     side answers, stream once the initiator sends again after a reply;
//     unreplied and replied run at the NIC's UDP timeout, stream at its UDP
//     stream timeout. ICMP echo: unreplied (embryonic) and replied, at the
//     UDP timeout. Every packet on a flow restarts its timer with the
//     NIC's current timeouts.
//   - Expiry (Requirement 4.4): a timer wheel of 4,096 one-second slots;
//     a flow further out waits in its slot for later rounds. expire() moves
//     the wheel up to `now`, freeing at most max_expired_per_poll flows per
//     call and resuming where it stopped. A lookup that finds an expired
//     flow treats it as absent and frees it, so no packet waits on a sweep.
//   - Fragments (Requirement 2.6): a cache of (NIC, direction, source,
//     destination, protocol, identification) for allowed first fragments,
//     at most 256 per NIC and 65,536 per role, 30 s each. Each NIC keeps
//     its entries in least-recently-used order: a NIC at its cap replaces
//     its own oldest, and a full role replaces the requesting NIC's
//     oldest, or the oldest of the NIC holding the most, so one NIC's
//     fragments cannot push out another's while it has its own to give.
//   - flush() drops a NIC's flows and fragment entries in time
//     proportional to its own (per-NIC intrusive lists), for detach,
//     membership changes and a NIC leaving the enforced set (Requirement
//     2.8).
//   - NAT flows (vpc-internet-gateways Requirement 5, design "NatEngine",
//     task 8) have two keys: the forward key (kind nat, the NIC's view)
//     and an alias, the reverse key (kind nat_reverse) a reply from
//     outside finds them by. Both sit in the one index, so the slot array
//     is four times the budget rather than two; the flow counts once,
//     against the forward key's NIC. Established NAT TCP flows time out
//     after 350 s, as EC2's NAT gateway does, and NAT UDP and ICMP after
//     60 s, whatever the NIC's own timeouts; other TCP states keep the
//     security-group timeouts. The free hook tells the NAT engine about
//     every NAT flow that goes, however it goes (expiry, eviction, flush),
//     so its per-destination port counts stay exact.
//
// Time is whole seconds on the role's steady clock, supplied by the
// caller, so tests run on a fake clock. Not thread-safe: one data-plane
// thread owns it, like the VSwitch.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <list>
#include <optional>
#include <unordered_map>
#include <vector>

#include "oar/net/packet.hpp"
#include "oar/net/security_rules.hpp"
#include "oar/net/siphash.hpp"
#include "proto/security_policy.hpp"

namespace ak::oar::net::security {

using Seconds = std::uint32_t;

enum class FlowState : std::uint8_t {
    tcp_syn,
    tcp_syn_ack,
    tcp_established,
    tcp_fin_one,
    tcp_fin_both,
    tcp_closed,
    unreplied,  // UDP, other protocols and ICMP echo
    replied,
    stream,  // UDP and other protocols only
};

[[nodiscard]] auto embryonic(FlowState s) noexcept -> bool;
[[nodiscard]] auto to_string(FlowState s) noexcept -> const char*;

inline constexpr Seconds tcp_syn_timeout = 120;
inline constexpr Seconds tcp_syn_ack_timeout = 60;
inline constexpr Seconds tcp_fin_timeout = 120;
inline constexpr Seconds tcp_closed_timeout = 10;
inline constexpr Seconds fragment_timeout = 30;
inline constexpr std::size_t wheel_slots = 4096;
inline constexpr std::size_t max_expired_per_poll = 4096;
// Measured by tests/security_bench (vpc-security-groups task 10): 112
// resident bytes per flow, so the default budget costs a role 28 MiB.
inline constexpr std::uint32_t default_flow_budget = 262'144;
inline constexpr std::uint32_t default_nic_flows = 65'536;
inline constexpr std::uint32_t default_nic_fragments = 256;
inline constexpr std::uint32_t default_role_fragments = 65'536;

// What a flow records. A security-group flow is the connection tracking
// of Requirement 2; an egress-only gateway flow (vpc-internet-gateways
// Requirement 6.3) remembers that a NIC sent through an `eigw` route, so
// replies may come back, whether or not the NIC's groups are enforced.
// The two never answer for each other.
enum class FlowKind : std::uint8_t {
    security,
    eigw,
    nat,          // a NAT flow's forward key: the NIC's private address and port
    nat_reverse,  // its reverse key: nic is the NAT engine's gateway index,
                  // local the NAT gateway address and port
};

// NAT flow timeouts (vpc-internet-gateways Requirement 5.7).
inline constexpr Seconds nat_tcp_established_timeout = 350;
inline constexpr Seconds nat_udp_timeout = 60;

// A flow from its NIC's point of view. ICMP echo keeps its identifier in
// local_port and zero in remote_port.
struct FlowKey {
    std::uint16_t nic{0};  // the role's local index for the NIC
    packet::IpFamily family{packet::IpFamily::ipv4};
    std::uint8_t protocol{0};
    Ipv6Address local{};   // IPv4 in the first four bytes
    Ipv6Address remote{};  // likewise
    std::uint16_t local_port{0};
    std::uint16_t remote_port{0};
    FlowKind kind{FlowKind::security};

    friend auto operator==(const FlowKey&, const FlowKey&) -> bool = default;
};

// A NIC's tracking settings (proto::SecurityTracking with the flow limit
// resolved: never zero here).
struct NicTracking {
    std::uint32_t max_flows{default_nic_flows};
    std::uint32_t tcp_established{proto::default_tcp_established_timeout};
    std::uint16_t udp_stream{proto::default_udp_stream_timeout};
    std::uint16_t udp{proto::default_udp_timeout};

    friend auto operator==(const NicTracking&, const NicTracking&) -> bool = default;
};

struct FlowTableConfig {
    std::uint32_t budget{default_flow_budget};  // flows across every NIC, at least 1
    std::uint32_t default_nic_flows{security::default_nic_flows};
    std::uint32_t nic_fragments{default_nic_fragments};
    std::uint32_t role_fragments{default_role_fragments};
};

enum class OpenError : std::uint8_t {
    flow_limit,   // over the NIC's limit with no embryonic flow of its own to evict
    flow_budget,  // over the role's budget with nothing to evict
};

[[nodiscard]] auto to_string(OpenError e) noexcept -> const char*;

// A non-first fragment's identity in the fragment cache.
struct FragmentKey {
    std::uint16_t nic{0};
    Direction direction{Direction::outbound};
    packet::IpFamily family{packet::IpFamily::ipv4};
    std::uint8_t protocol{0};
    Ipv6Address src{};
    Ipv6Address dst{};
    std::uint32_t id{0};

    friend auto operator==(const FragmentKey&, const FragmentKey&) -> bool = default;
};

// A flow as flows() lists it (tests and diagnostics).
struct FlowInfo {
    FlowKey key;
    FlowState state{FlowState::unreplied};
    bool initiated_inbound{false};
    Seconds expires{0};
    std::optional<FlowKey> alias{};  // a NAT flow's reverse key
};

// Called with a freed flow's key and alias, for flows that have an alias.
using AliasFreed = std::function<void(const FlowKey& key, const FlowKey& alias)>;

class FlowTable {
public:
    FlowTable(FlowTableConfig config, const SipKey& key);

    // A NIC's settings; NICs never set use the defaults. A lower limit
    // takes effect for new flows only.
    auto set_nic(std::uint16_t nic, const NicTracking& tracking) -> void;
    [[nodiscard]] auto nic_tracking(std::uint16_t nic) const -> NicTracking;
    // Drops every flow and fragment entry of the NIC (its settings stay).
    auto flush(std::uint16_t nic) -> void;
    // flush() and forget the settings and counters.
    auto remove_nic(std::uint16_t nic) -> void;

    // A packet the NIC sends (outbound) or receives (inbound) on `key`:
    // true, with the flow's state moved on and its timer restarted, if the
    // flow is live; false if there is none or it has expired.
    auto track(const FlowKey& key, Direction d, std::uint8_t tcp_flags, Seconds now) -> bool;
    // Whether a live flow has `key`, changing nothing (related ICMP).
    [[nodiscard]] auto contains(const FlowKey& key, Seconds now) const -> bool;
    // Records a flow the rules admitted, started by a packet travelling
    // in direction `d`, evicting as the limits say. The key must not be
    // live already (track() it first). `alias`, if given, is a second key
    // that finds the same flow (track(), contains() and find_info() take
    // either); it must not be live either. A flow that holds the alias but
    // has expired is freed first.
    auto open(const FlowKey& key, Direction d, std::uint8_t tcp_flags, Seconds now,
              const FlowKey* alias = nullptr) -> std::expected<void, OpenError>;
    // Frees every flow `drop` picks, in time proportional to the budget
    // (NAT block and gateway removal); returns how many.
    auto flush_if(const std::function<bool(const FlowInfo&)>& drop) -> std::size_t;
    // The hook told of every freed flow that has an alias (one at most).
    auto set_alias_freed(AliasFreed hook) -> void { _alias_freed = std::move(hook); }

    // Frees flows that expired by `now`, at most max_expired_per_poll per
    // call; returns how many.
    auto expire(Seconds now) -> std::size_t;

    auto note_fragment(const FragmentKey& key, Seconds now) -> void;
    [[nodiscard]] auto fragment_known(const FragmentKey& key, Seconds now) -> bool;

    [[nodiscard]] auto size() const noexcept -> std::size_t { return _size; }
    [[nodiscard]] auto budget() const noexcept -> std::uint32_t { return _config.budget; }
    [[nodiscard]] auto nic_flows(std::uint16_t nic) const -> std::uint32_t;
    // Flows of the NIC evicted to make room, since it was first seen.
    [[nodiscard]] auto nic_evicted(std::uint16_t nic) const -> std::uint64_t;
    [[nodiscard]] auto fragments() const noexcept -> std::size_t { return _fragments.size(); }
    [[nodiscard]] auto nic_fragments(std::uint16_t nic) const -> std::size_t;
    // Every live-or-unswept flow (tests).
    [[nodiscard]] auto flows() const -> std::vector<FlowInfo>;
    // The flow with `key` (or with `key` as its alias), if present and
    // live.
    [[nodiscard]] auto find_info(const FlowKey& key, Seconds now) const -> std::optional<FlowInfo>;

private:
    static constexpr std::uint32_t none = 0xFFFF'FFFF;
    // A slot holding a flow's alias rather than its key.
    static constexpr std::uint32_t alias_bit = 0x8000'0000;

    struct Links {
        std::uint32_t prev{none};
        std::uint32_t next{none};
    };
    struct ListHead {
        std::uint32_t head{none};
        std::uint32_t tail{none};
    };
    struct Flow {
        FlowKey key;
        std::uint64_t hash{0};
        std::optional<FlowKey> alias;
        std::uint64_t alias_hash{0};
        Seconds expires{0};
        FlowState state{FlowState::unreplied};
        bool initiated_inbound{false};
        bool fin_from_initiator{false};  // fin_one: which side closed first
        bool in_use{false};
        Seconds swept{0};  // 1 + the wheel second that last visited it
        Links wheel;       // in slot expires % wheel_slots
        Links by_nic;
        Links by_age;  // the NIC's embryonic FIFO
    };
    struct NicState {
        NicTracking tracking;
        std::uint32_t count{0};
        std::uint64_t evicted{0};
        ListHead all;
        ListHead embryonic;
    };
    struct FragmentHash {
        SipKey key;
        auto operator()(const FragmentKey& k) const noexcept -> std::size_t;
    };
    struct FragmentEntry {
        FragmentKey key;
        Seconds expires{0};
    };
    using FragmentList = std::list<FragmentEntry>;

    [[nodiscard]] auto hash(const FlowKey& key) const noexcept -> std::uint64_t;
    [[nodiscard]] auto find_index(const FlowKey& key, std::uint64_t h) const -> std::uint32_t;
    [[nodiscard]] auto slot_hash(std::uint32_t slot) const -> std::uint64_t;
    auto insert_slot(std::uint32_t value, std::uint64_t h) -> void;
    auto erase_slot(std::uint32_t value, std::uint64_t h) -> void;
    [[nodiscard]] auto info(const Flow& f) const -> FlowInfo;
    [[nodiscard]] auto timeout(const Flow& f) const -> Seconds;
    auto nic_state(std::uint16_t nic) -> NicState&;
    auto unlink(ListHead& list, std::uint32_t i, Links Flow::* links) -> void;
    auto push_back(ListHead& list, std::uint32_t i, Links Flow::* links) -> void;
    auto schedule(std::uint32_t i, Seconds expires) -> void;
    auto set_state(std::uint32_t i, FlowState s) -> void;
    auto advance(Flow& f, std::uint32_t i, Direction d, std::uint8_t tcp_flags) -> void;
    auto free_flow(std::uint32_t i) -> void;
    auto evict_oldest_embryonic(std::uint16_t nic) -> bool;
    auto erase_fragment(std::uint16_t nic, FragmentList::iterator it) -> void;
    auto drop_oldest_fragment(std::uint16_t nic) -> void;

    FlowTableConfig _config;
    SipKey _key;
    std::vector<Flow> _flows;
    std::vector<std::uint32_t> _free;
    std::vector<std::uint32_t> _slots;  // flow index + 1; 0 is empty
    std::size_t _mask{0};
    std::size_t _size{0};
    std::vector<ListHead> _wheel;  // wheel_slots heads
    std::optional<Seconds> _tick;  // the next second the wheel will visit
    std::unordered_map<std::uint16_t, NicState> _nics;
    AliasFreed _alias_freed;

    // Per NIC, least recently used first; the map indexes every entry.
    std::unordered_map<std::uint16_t, FragmentList> _nic_fragment_lru;
    std::unordered_map<FragmentKey, FragmentList::iterator, FragmentHash> _fragments;
};

}  // namespace ak::oar::net::security
