// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EdgeFeed: helm on an edge server (.kiro/specs/vpc-internet-gateways/
// design "helm on an edge server", Requirements 7.2, 7.3 and 10.1,
// task 6).
//
// Mapping. The controller's signed EdgeMapping frames reach helm through
// the ControllerLink (ControllerSink::on_edge_mapping). helm forwards each
// one, unmodified, to every edge role (the role verifies it and orders it
// against its table), and keeps what a restarted role needs to catch up:
// the newest complete snapshot (all its parts) and the deltas after it.
// A role added later (add_slot: first link-up or a restart) gets the kept
// snapshot's parts and then the deltas in order before anything new.
// Deltas are kept up to `max_delta_bytes` (64 MiB); past that helm drops
// them and flags need_snapshot, reported as edge_applied's gap flag so
// the controller sends a fresh snapshot, which clears it. A delta that
// ends at or below the kept snapshot's sequence is stale and dropped.
//
// Notices (fleet-scale-networking task 19). A frame the controller
// announces with a FrameNotice reaches the edge roles over their bulk
// channel and never passes through helm, so what helm kept can no longer
// catch a restarted role up to the region. on_notice() drops the kept
// snapshot and deltas and keeps no delta until a snapshot at or past the
// noticed sequence arrives inline; a role restarted meanwhile gets no
// replay, reports its new epoch with no snapshot, and the controller
// sends it one (by notice, at its size). need_snapshot is cleared then
// too: it asks for a snapshot helm could keep, which a noticed one is not.
//
// Status. Every `status_interval` (1 s) helm reads each role's
// edge_status and reports it as an `edge_applied` report (kind 22) when
// it differs from the last one reported for that slot (any field,
// including the epoch: a restarted role reports at once).
//
// Usage. Every `usage_interval` (1 minute), and on the next poll() after
// usage_now(), helm reads each role's meters (edge_usage, paged) and
// reports the entries that moved since the last report for that slot
// and epoch as `edge_usage` reports (kind 23) of at most
// proto::max_edge_usage_entries each. Meters are cumulative since the
// role's epoch, so the controller bills differences, and a report lost
// before its ack is replayed by the ControllerSession, not re-read. A
// read before the slot's first status read waits for it (it needs the
// epoch).
//
// Not thread-safe: one thread, like the router.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "helm/command_router.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/report.hpp"

namespace ak::helm {

struct EdgeFeedConfig {
    using Clock = std::chrono::steady_clock;

    std::chrono::milliseconds status_interval{std::chrono::seconds{1}};
    std::chrono::milliseconds usage_interval{std::chrono::minutes{1}};
    std::size_t max_delta_bytes{std::size_t{64} << 20U};
    // Empty: steady_clock::now.
    std::function<Clock::time_point()> clock;
};

struct EdgeFeedStats {
    std::uint64_t parts_kept{0};
    std::uint64_t snapshots_completed{0};
    std::uint64_t deltas_kept{0};
    std::uint64_t deltas_stale{0};
    std::uint64_t deltas_overflowed{0};  // dropped past max_delta_bytes
    std::uint64_t notices{0};            // edge_mapping notices passed to the roles
    std::uint64_t deltas_not_kept{0};    // after a notice, before a snapshot to follow
    std::uint64_t frames_forwarded{0};   // frame x role deliveries that succeeded
    std::uint64_t forward_failures{0};
    std::uint64_t replays{0};  // roles caught up on add_slot
    std::uint64_t status_reads{0};
    std::uint64_t status_failures{0};
    std::uint64_t applied_reports{0};
    std::uint64_t usage_reads{0};
    std::uint64_t usage_failures{0};
    std::uint64_t usage_reports{0};
    std::uint64_t usage_entries{0};
};

class EdgeFeed {
public:
    using Clock = EdgeFeedConfig::Clock;

    // `reports` must outlive the feed.
    EdgeFeed(EdgeFeedConfig config, ReportSink& reports);

    // An edge role on `slot` is link-ready: it gets the kept snapshot and
    // deltas now and is polled from then on. `port` must outlive its slot.
    auto add_slot(std::uint8_t slot, OarPort& port) -> void;
    auto remove_slot(std::uint8_t slot) -> void;

    // A controller EdgeMapping (shape and server checked by the
    // ControllerSession) and its exact frame.
    auto on_edge_mapping(const proto::EdgeMapping& mapping, std::span<const std::byte> frame)
        -> void;

    // An edge_mapping notice for `version` went to the roles (task 19).
    auto on_notice(std::uint64_t version) -> void;

    // Read and report the meters on the next poll() (on demand).
    auto usage_now() -> void { _usage_now = true; }
    // Reads and reports when due. Call it at least once a status interval.
    auto poll() -> void;

    // Deltas were dropped past the buffer: a snapshot is needed.
    [[nodiscard]] auto need_snapshot() const noexcept -> bool { return _need_snapshot; }
    // Bytes of deltas kept after the snapshot.
    [[nodiscard]] auto delta_bytes() const noexcept -> std::size_t { return _delta_bytes; }
    [[nodiscard]] auto stats() const noexcept -> const EdgeFeedStats& { return _stats; }

private:
    struct Snapshot {
        std::uint64_t id{0};
        std::uint64_t to_sequence{0};
        std::vector<std::vector<std::byte>> parts;  // by part number; empty: missing
        std::size_t received{0};
    };
    struct Delta {
        std::uint64_t from{0};
        std::uint64_t to{0};
        std::vector<std::byte> frame;
    };
    using EdgeAddress = std::pair<std::uint8_t, proto::Ipv6Address>;
    struct Role {
        OarPort* port{nullptr};
        std::optional<proto::EdgeApplied> reported;           // the last edge_applied sent
        std::map<EdgeAddress, proto::EdgeUsageEntry> meters;  // last reported, this epoch
    };

    [[nodiscard]] auto now() const -> Clock::time_point;
    auto forward(OarPort& port, std::span<const std::byte> frame) -> void;
    auto replay(OarPort& port) -> void;
    auto read_status() -> void;
    auto read_usage() -> void;

    EdgeFeedConfig _config;
    ReportSink* _reports;
    std::map<std::uint8_t, Role> _slots;
    std::optional<Snapshot> _kept;      // the newest complete snapshot
    std::optional<Snapshot> _assembly;  // one still arriving
    std::vector<Delta> _deltas;         // after _kept, in arrival order
    std::size_t _delta_bytes{0};
    bool _need_snapshot{false};
    std::uint64_t _noticed{0};  // the newest noticed sequence; 0: none
    bool _usage_now{false};
    Clock::time_point _next_status{};
    Clock::time_point _next_usage{};
    EdgeFeedStats _stats;
};

}  // namespace ak::helm
