// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// StreamApplier: turns a network role's verified VpcStream frames into
// published VniStates (.kiro/specs/fleet-scale-networking/ Requirements
// 4.2, 5.2 and 5.4, design "VPC streams", task 6).
//
// Per VNI it keeps the incarnation, the sequence applied, a snapshot being
// collected, at most max_held deltas waiting for a gap to fill, and the
// time the gap opened. The sequence rules are the edge table's
// (vpc-internet-gateways design "The edge role", EdgeTable):
//
//   - A snapshot is part_count parts of one snapshot_id, consistent at
//     to_sequence. Parts are applied into a fresh VniState as they come
//     (a repeat is ignored, a part disagreeing with its snapshot's count or
//     sequence is refused); a part of another snapshot_id starts over. The
//     complete snapshot is checked whole and replaces the VNI's state,
//     unless it is older than the sequence applied.
//   - A delta covers from_sequence ..= to_sequence. One ending at or below
//     the applied sequence is a replay and ignored; one starting right
//     after it is applied; one starting later is held for the gap (at most
//     max_held, then dropped) and the gap is flagged; one overlapping the
//     applied sequence can never apply whole and is dropped. A VNI with no
//     snapshot yet holds every delta.
//   - Applying a delta copies the published state (O(1): its tables are
//     persistent), applies every record, and checks the result against
//     VniState's rules and then the caller's (Hooks::check: NIC IDs unique
//     across VNIs, the security engine's caps). Any failure refuses the
//     whole delta and leaves the VNI at its old sequence, counted in
//     `refused`; the next delta then finds a gap. Held deltas that now
//     follow are applied in turn.
//   - A gap open for gap_timeout (5 s) raises need_snapshot, which
//     stream_status reports (task 9) and the controller answers with a
//     snapshot. Installing a snapshot clears both.
//
// Incarnations (Requirement 4.4): a VNI is a reusable handle, and each
// reuse is a new incarnation. The first frame of a newer incarnation, of
// either kind, wipes the VNI (its state through Hooks::wipe, the
// snapshot being collected and every held delta) and the VNI waits for
// that incarnation's snapshot. A frame of an older incarnation is
// refused (stale_incarnation) and changes nothing.
//
// Not thread-safe: the role's control thread calls submit() and tick().
// What it publishes (Hooks::publish) is immutable and may be read from any
// thread.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

#include "oar/net/vni_state.hpp"
#include "proto/vpc_stream.hpp"

namespace ak::oar::net {

inline constexpr std::size_t default_max_held_deltas = 64;
inline constexpr std::chrono::milliseconds default_gap_timeout{5000};

// What submit() did with a frame.
enum class StreamSubmit : std::uint8_t {
    part_stored,        // a snapshot part kept; the snapshot is not complete yet
    snapshot_applied,   // the last part arrived and the snapshot was published
    snapshot_stale,     // complete, but older than the sequence applied; ignored
    delta_applied,      // followed the applied sequence (held deltas may have followed it)
    delta_replay,       // ends at or below the applied sequence; ignored
    delta_held,         // past the next sequence; held, gap flagged
    delta_dropped,      // past the next sequence with the hold full, or overlapping
    refused,            // the delta or snapshot failed a check; the state is unchanged
    part_mismatch,      // a part disagreeing with its snapshot's count or sequence
    stale_incarnation,  // of an older incarnation than the VNI's; ignored
};

[[nodiscard]] auto to_string(StreamSubmit s) noexcept -> const char*;

inline constexpr std::size_t default_held_budget = 4096;

struct StreamApplierConfig {
    std::size_t max_held{default_max_held_deltas};  // per VNI
    std::chrono::milliseconds gap_timeout{default_gap_timeout};
    // Held deltas across every VNI (the role's held-delta budget,
    // Requirement 5.5): a delta that would hold past it is dropped.
    std::size_t held_budget{default_held_budget};
};

// What the role hears about one published change.
struct StreamChange {
    std::uint32_t vni{0};
    std::shared_ptr<const VniState> next;      // never null
    std::shared_ptr<const VniState> previous;  // null for the VNI's first state
    bool whole{false};                         // a snapshot: everything changed
    TouchedTypes types{0};                     // record types touched (all for a snapshot)
    std::vector<std::uint64_t> nics;           // NIC IDs touched (not for a snapshot)
    // A delta's records, valid only during the hooks (empty for a
    // snapshot): the lookup cache applies them to its own view (task 13).
    std::span<const proto::StreamRecord> records;
};

class StreamApplier {
public:
    using Clock = std::chrono::steady_clock;

    struct Hooks {
        // The caller's checks on a change before it is published; empty
        // accepts everything.
        std::function<std::expected<void, StreamRefusal>(const StreamChange&)> check;
        // Publishes a change that passed every check.
        std::function<void(const StreamChange&)> publish;
        // Removes a published VNI that a newer incarnation wiped.
        std::function<void(std::uint32_t vni, const std::shared_ptr<const VniState>& previous)>
            wipe;
    };

    struct Counters {
        std::uint64_t snapshots_applied{0};
        std::uint64_t snapshots_stale{0};
        std::uint64_t parts_stored{0};
        std::uint64_t parts_mismatched{0};
        std::uint64_t deltas_applied{0};
        std::uint64_t deltas_replayed{0};
        std::uint64_t deltas_held{0};
        std::uint64_t deltas_dropped{0};
        std::uint64_t records_applied{0};
        std::uint64_t refused{0};  // stream_refused: deltas and snapshots refused whole
        std::uint64_t refused_missing_reference{0};
        std::uint64_t refused_still_referenced{0};
        std::uint64_t refused_duplicate_mac{0};
        std::uint64_t refused_gateway_mac{0};
        std::uint64_t refused_no_settings{0};
        std::uint64_t refused_bad_config{0};
        std::uint64_t refused_nic_in_other_vni{0};
        std::uint64_t refused_over_budget{0};
        std::uint64_t held_over_budget{0};    // deltas dropped past the held budget
        std::uint64_t stale_incarnations{0};  // frames of an older incarnation
        std::uint64_t wipes{0};               // VNIs started over for a newer one
    };

    // One VNI's place in its stream (stream_status, task 9).
    struct VniStatus {
        std::uint32_t vni{0};
        std::uint32_t incarnation{0};
        std::uint64_t sequence{0};  // 0 before the first snapshot
        bool gap{false};
        bool need_snapshot{false};
        bool lookup{false};
        std::size_t held{0};
        std::chrono::milliseconds oldest_hold{0};  // how long the gap has been open
    };

    StreamApplier(Hooks hooks, StreamApplierConfig config = {});

    // Takes one decoded, signature-checked frame.
    auto submit(const proto::VpcStream& frame, Clock::time_point now) -> StreamSubmit;
    // Raises need_snapshot on gaps open for gap_timeout. Returns whether
    // any VNI newly needs a snapshot.
    auto tick(Clock::time_point now) -> bool;
    // Forgets a VNI (its state stays wherever it was published).
    auto forget(std::uint32_t vni) -> void;

    [[nodiscard]] auto state(std::uint32_t vni) const -> std::shared_ptr<const VniState>;
    // Every VNI's status, oldest_hold measured to `now`.
    [[nodiscard]] auto status(Clock::time_point now = Clock::now()) const -> std::vector<VniStatus>;
    [[nodiscard]] auto status(std::uint32_t vni, Clock::time_point now = Clock::now()) const
        -> std::optional<VniStatus>;
    [[nodiscard]] auto counters() const noexcept -> const Counters& { return _counters; }
    [[nodiscard]] auto vni_count() const noexcept -> std::size_t { return _vnis.size(); }
    // Deltas held across every VNI.
    [[nodiscard]] auto held_count() const noexcept -> std::size_t;
    [[nodiscard]] auto config() const noexcept -> const StreamApplierConfig& { return _config; }

private:
    struct Assembly {
        std::uint64_t snapshot_id{0};
        std::uint16_t part_count{0};
        std::uint64_t to_sequence{0};
        std::vector<bool> received;
        std::size_t count{0};
        std::shared_ptr<VniState> building;
    };
    struct Vni {
        std::shared_ptr<const VniState> state;  // null before the first snapshot
        std::uint32_t incarnation{0};
        bool seen{false};  // a frame set the incarnation
        std::optional<Assembly> assembly;
        std::map<std::uint64_t, proto::VpcStream> held;  // by from_sequence
        std::optional<Clock::time_point> gap_since;
        bool need_snapshot{false};
    };

    auto submit_part(Vni& v, const proto::VpcStream& frame, Clock::time_point now) -> StreamSubmit;
    auto submit_delta(Vni& v, const proto::VpcStream& frame, Clock::time_point now) -> StreamSubmit;
    auto apply_delta(Vni& v, const proto::VpcStream& frame) -> bool;
    auto release_held(Vni& v) -> void;
    auto wipe(std::uint32_t vni, Vni& v) -> void;
    auto commit(Vni& v, std::shared_ptr<VniState> next, bool whole,
                std::span<const proto::StreamRecord> records = {}) -> bool;
    auto count(StreamRefusal r) -> void;
    [[nodiscard]] auto sequence(const Vni& v) const noexcept -> std::uint64_t {
        return v.state ? v.state->sequence() : 0;
    }

    Hooks _hooks;
    StreamApplierConfig _config;
    std::unordered_map<std::uint32_t, Vni> _vnis;
    Counters _counters{};
};

}  // namespace ak::oar::net
