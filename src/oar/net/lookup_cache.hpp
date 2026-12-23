// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The network role's lookup cache and held packets
// (.kiro/specs/fleet-scale-networking/ Requirement 7, design "Lookups for
// very large VPCs", task 13).
//
// In a `lookup` VNI the stream gives a role only part of the VPC; the
// rest it asks the frame stores for (LookupWorker) and keeps here, as
// signed LookupEntry answers whose signatures the role already checked.
//
// The view. A VNI with cached entries is published as its stream state
// with each entry's records applied on top (the entry records are stream
// puts, so VniState holds them like the stream's own and every reader,
// the VSwitch's neighbour and owner lookups and the security engine's
// member groups among them, sees one state). The view is kept
// incrementally: an accepted entry is applied to a copy of the published
// view, an expired or invalidated one is removed from a copy, and a
// stream delta's records are applied to a copy too, so a delta costs what
// it touches, not the size of the cache. Only when that fails its checks
// (a delta gave a stream NIC the MAC a cached one holds, say) is the view
// rebuilt from the stream state, dropping each entry that no longer fits.
//
// Freshness (Requirement 7.2). An entry is current at the stream sequence
// it names. One older than the role's state is taken only if no delta the
// role applied since touched any of its keys (its NIC's binding,
// addresses or membership), which a short log of recent deltas' keys
// answers; past that log's reach it is stale. A delta that touches a
// cached entry's key drops the entry, and a snapshot drops every entry of
// its VNI. An entry lives until its not_after or max_ttl, whichever is
// first. A negative answer is kept for negative_ttl at most, and dropped
// by any delta touching NIC bindings, addresses or memberships.
//
// Conflicts. The stream is the authority: an entry for a NIC the stream
// holds is not needed (held), and one whose addresses or MAC another NIC
// of the view holds is refused (conflict); the older entry keeps them
// until it expires or a delta invalidates it.
//
// The budget (stream_status lookup_cache) bounds positive entries across
// every VNI; past it the entry closest to expiry goes first.
//
// Held packets (Requirement 7.3). A packet to (or, received, from) an
// unknown destination of a lookup VNI waits for the answer: at most
// per_destination per destination, `held` across the role, and
// queue_time each; past any of these it is dropped and counted
// (lookup_queue_drop). Never flooded.
//
// Not thread-safe: the role's thread only.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <tuple>
#include <span>
#include <utility>
#include <vector>

#include "oar/net/geneve.hpp"
#include "oar/net/stream_applier.hpp"
#include "oar/net/vni_state.hpp"
#include "proto/lookup_entry.hpp"

namespace ak::oar::net {

struct LookupCacheConfig {
    std::size_t entries{65'536};  // positive entries across every VNI
    std::chrono::milliseconds max_ttl{std::chrono::seconds{60}};
    std::chrono::milliseconds negative_ttl{std::chrono::seconds{5}};
    std::size_t per_destination{4};  // held packets per destination
    std::size_t held{1024};          // held packets across the role
    std::chrono::milliseconds queue_time{std::chrono::milliseconds{100}};
    std::size_t change_log{256};  // recent deltas' keys kept per VNI
};

// Why an answer was not cached.
enum class LookupRefusal : std::uint8_t {
    wrong_question,  // another VNI or incarnation than the stream's
    expired,         // past its not_after already
    stale,           // older than a delta that touched it, or than the log reaches
    held,            // the stream holds the NIC: nothing to cache
    conflict,        // its addresses or MAC belong to another NIC of the view
    over_budget,     // a budget of 0: nothing is cached
};

[[nodiscard]] auto to_string(LookupRefusal r) noexcept -> const char*;

// Where a held packet waits: a VNI and the question asked about it.
struct LookupDestination {
    std::uint32_t vni{0};
    proto::LookupQuery query;
    friend auto operator==(const LookupDestination&, const LookupDestination&) -> bool = default;
    friend auto operator<=>(const LookupDestination&, const LookupDestination&) = default;
};

// A packet held for a lookup: a guest's transmit (source, frame) or an
// underlay receive (the Geneve header's fields, frame, outer source).
struct HeldPacket {
    bool receive{false};
    geneve::NicId source{};  // transmit
    std::uint32_t vni{0};    // receive
    std::uint16_t protocol{geneve::protocol_ethernet};
    std::optional<geneve::NicPair> nics;
    Ipv6Address outer_src{};
    std::vector<std::byte> frame;

    // The receive's packet, its inner frame this packet's bytes.
    [[nodiscard]] auto packet() const -> geneve::Packet {
        return {.vni = vni, .oam = false, .protocol = protocol, .nics = nics, .inner = frame};
    }
};

// What the role publishes for a VNI after a change to its view: the state
// and the NICs whose bindings may differ from the last published one (all
// of them when whole).
struct LookupPublish {
    std::uint32_t vni{0};
    std::shared_ptr<const VniState> state;
    std::vector<std::uint64_t> nics;
    bool whole{false};
};

struct LookupCacheCounters {
    std::uint64_t cached{0};       // positive entries taken
    std::uint64_t negatives{0};    // negative answers taken
    std::uint64_t invalidated{0};  // entries a delta or snapshot dropped
    std::uint64_t expired{0};      // entries past their lifetime
    std::uint64_t evicted{0};      // entries dropped for the budget
    std::uint64_t rebuilt{0};      // views rebuilt from the stream state
    std::uint64_t held{0};         // packets held
    std::uint64_t queue_drop{0};   // lookup_queue_drop: past a bound or queue_time
};

class LookupCache {
public:
    using Clock = std::chrono::steady_clock;

    explicit LookupCache(LookupCacheConfig config = {}) : _config(config) {}

    // A verified answer for `stream`'s VNI (its current stream state), at
    // `now` and the Unix time `wall_ms`. Returns what to publish: the
    // VNI's new view for a positive answer, plus any VNI an eviction
    // changed; nothing for a negative one.
    auto accept(const proto::LookupEntry& entry, const std::shared_ptr<const VniState>& stream,
                Clock::time_point now, std::uint64_t wall_ms)
        -> std::expected<std::vector<LookupPublish>, LookupRefusal>;

    // A stream change the applier is publishing: returns what to publish
    // instead of the bare stream state. Records the delta's keys for
    // freshness and drops the entries it touched.
    auto on_stream(const StreamChange& change) -> LookupPublish;

    // Drops entries and negative answers past their lifetime; returns each
    // VNI's new view.
    auto expire(Clock::time_point now) -> std::vector<LookupPublish>;

    // Forgets a VNI (wiped, or moved back to frames); its held packets
    // are dropped and counted.
    auto forget(std::uint32_t vni) -> void;

    // Whether a destination is known to have no owner.
    [[nodiscard]] auto negative(const LookupDestination& d, Clock::time_point now) const -> bool;
    // The VNI's published view, or null when it has no entries.
    [[nodiscard]] auto view(std::uint32_t vni) const -> std::shared_ptr<const VniState>;
    [[nodiscard]] auto size() const noexcept -> std::size_t { return _expiry.size(); }
    [[nodiscard]] auto contains(std::uint32_t vni, std::uint64_t nic) const -> bool;

    // Held packets. hold() answers whether the packet was held and, when it
    // was the destination's first, that a lookup should be asked.
    enum class Hold : std::uint8_t {
        first,    // held; ask
        joined,   // held behind a lookup already asked
        dropped,  // past a bound: dropped and counted
    };
    auto hold(const LookupDestination& d, HeldPacket packet, Clock::time_point now) -> Hold;
    // The packets the VNI's view can now place: every destination of
    // `vni` that `view` answers (an owner for an address or MAC, a binding
    // for a NIC) or, if `answered` is given, that destination too.
    auto release(std::uint32_t vni, const VniState& view,
                 const std::optional<proto::LookupQuery>& answered = std::nullopt)
        -> std::vector<HeldPacket>;
    // Drops one destination's packets (its lookup failed); returns how many.
    auto drop(const LookupDestination& d) -> std::size_t;
    // Drops packets held past queue_time; returns how many.
    auto expire_held(Clock::time_point now) -> std::size_t;
    [[nodiscard]] auto held_count() const noexcept -> std::size_t { return _held_count; }
    [[nodiscard]] auto waiting(const LookupDestination& d) const -> bool {
        return _waiting.contains(d);
    }
    // When the oldest held packet times out, if any is held.
    [[nodiscard]] auto next_deadline() const -> std::optional<Clock::time_point>;

    [[nodiscard]] auto counters() const noexcept -> const LookupCacheCounters& { return _counters; }
    [[nodiscard]] auto config() const noexcept -> const LookupCacheConfig& { return _config; }

private:
    struct Entry {
        proto::LookupEntry entry;
        std::vector<TouchedKey> keys;  // of its records
        Clock::time_point expires;
        std::uint64_t order{0};  // accept order: a rebuild keeps it
    };
    struct Change {
        std::uint64_t to{0};
        std::vector<TouchedKey> keys;  // types 1, 2, 3 and 12 only
    };
    struct Vni {
        std::map<std::uint64_t, Entry> entries;  // by NIC
        std::map<proto::LookupQuery, Clock::time_point> negatives;
        std::map<std::vector<std::byte>, std::uint64_t> owners;  // entry key -> NIC
        std::shared_ptr<const VniState> stream;                  // the stream state last published
        std::shared_ptr<const VniState> view;                    // null without entries
        std::deque<Change> log;
        std::uint64_t floor{0};           // the log covers changes after this
        std::uint64_t negative_floor{0};  // the last change to bindings or addresses
    };
    struct Waiting {
        Clock::time_point since;
        std::vector<HeldPacket> packets;
    };

    [[nodiscard]] auto fresh(const Vni& v, const proto::LookupEntry& e,
                             std::span<const TouchedKey> keys, std::uint64_t current) const -> bool;
    // Removes an entry's records from `state` (a private copy).
    static auto remove_records(VniState& state, const Entry& e) -> void;
    // Applies an entry to `state` (a private copy) if it fits: false
    // leaves `state` unchanged.
    [[nodiscard]] static auto apply_entry(std::shared_ptr<VniState>& state, const Entry& e) -> bool;
    // v's view rebuilt from its stream state, dropping entries that no
    // longer fit (their NICs are added to `dropped`); sets v.view.
    auto rebuild(std::uint32_t vni, Vni& v, std::vector<std::uint64_t>& dropped) -> void;
    // Removes the named entries from v's view; returns the VNI's publish.
    auto remove(std::uint32_t vni, Vni& v, std::vector<std::uint64_t> nics) -> LookupPublish;
    auto erase_entry(std::uint32_t vni, Vni& v, std::uint64_t nic) -> void;
    // The VNI's published state: its view, or its stream state.
    [[nodiscard]] static auto published(const Vni& v) -> std::shared_ptr<const VniState> {
        return v.view ? v.view : v.stream;
    }
    auto drop_vni_held(std::uint32_t vni) -> void;

    LookupCacheConfig _config;
    std::map<std::uint32_t, Vni> _vnis;
    std::set<std::tuple<Clock::time_point, std::uint32_t, std::uint64_t>> _expiry;
    std::map<LookupDestination, Waiting> _waiting;
    std::size_t _held_count{0};
    std::uint64_t _order{0};
    LookupCacheCounters _counters;
};

// An entry's keys, as a delta's records name them: (type, key bytes).
[[nodiscard]] auto lookup_entry_keys(const proto::LookupEntry& e) -> std::vector<TouchedKey>;

}  // namespace ak::oar::net
