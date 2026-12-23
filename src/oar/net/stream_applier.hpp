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
// Incarnations (task 7 refines this): a frame whose incarnation differs
// from the VNI's is taken only as a snapshot part, which starts the VNI
// over; deltas of another incarnation are dropped.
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
#include <unordered_map>
#include <vector>

#include "oar/net/vni_state.hpp"
#include "proto/vpc_stream.hpp"

namespace ak::oar::net {

inline constexpr std::size_t default_max_held_deltas = 64;
inline constexpr std::chrono::milliseconds default_gap_timeout{5000};

// What submit() did with a frame.
enum class StreamSubmit : std::uint8_t {
    part_stored,       // a snapshot part kept; the snapshot is not complete yet
    snapshot_applied,  // the last part arrived and the snapshot was published
    snapshot_stale,    // complete, but older than the sequence applied; ignored
    delta_applied,     // followed the applied sequence (held deltas may have followed it)
    delta_replay,      // ends at or below the applied sequence; ignored
    delta_held,        // past the next sequence; held, gap flagged
    delta_dropped,     // past the next sequence with the hold full, overlapping, or
                       // of another incarnation; gap flagged unless the latter
    refused,           // the delta or snapshot failed a check; the state is unchanged
    part_mismatch,     // a part disagreeing with its snapshot's count or sequence
};

[[nodiscard]] auto to_string(StreamSubmit s) noexcept -> const char*;

struct StreamApplierConfig {
    std::size_t max_held{default_max_held_deltas};
    std::chrono::milliseconds gap_timeout{default_gap_timeout};
};

// What the role hears about one published change.
struct StreamChange {
    std::uint32_t vni{0};
    std::shared_ptr<const VniState> next;      // never null
    std::shared_ptr<const VniState> previous;  // null for the VNI's first state
    bool whole{false};                         // a snapshot: everything changed
    TouchedTypes types{0};                     // record types touched (all for a snapshot)
    std::vector<std::uint64_t> nics;           // NIC IDs touched (not for a snapshot)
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
        std::uint64_t other_incarnation{0};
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
    [[nodiscard]] auto status() const -> std::vector<VniStatus>;
    [[nodiscard]] auto status(std::uint32_t vni) const -> std::optional<VniStatus>;
    [[nodiscard]] auto counters() const noexcept -> const Counters& { return _counters; }
    [[nodiscard]] auto vni_count() const noexcept -> std::size_t { return _vnis.size(); }

private:
    struct Assembly {
        std::uint64_t snapshot_id{0};
        std::uint16_t part_count{0};
        std::uint64_t to_sequence{0};
        std::uint32_t incarnation{0};
        std::vector<bool> received;
        std::size_t count{0};
        std::shared_ptr<VniState> building;
    };
    struct Vni {
        std::shared_ptr<const VniState> state;  // null before the first snapshot
        std::uint32_t incarnation{0};
        std::optional<Assembly> assembly;
        std::map<std::uint64_t, proto::VpcStream> held;  // by from_sequence
        std::optional<Clock::time_point> gap_since;
        bool need_snapshot{false};
    };

    auto submit_part(Vni& v, const proto::VpcStream& frame, Clock::time_point now) -> StreamSubmit;
    auto submit_delta(Vni& v, const proto::VpcStream& frame, Clock::time_point now) -> StreamSubmit;
    auto apply_delta(Vni& v, const proto::VpcStream& frame) -> bool;
    auto release_held(Vni& v) -> void;
    auto commit(Vni& v, std::shared_ptr<VniState> next, bool whole) -> bool;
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
