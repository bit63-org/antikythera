// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// StreamStatusReporter: helm's half of stream observability
// (.kiro/specs/fleet-scale-networking/ Requirement 9, design
// "Observability", task 9).
//
// Every `interval` (1 second) helm reads each network role's
// stream_status (OarLink, paged): the role's budgets and use, its stream
// counters, and every stream VNI's incarnation, applied sequence, gap
// and need_snapshot flags and the age of its oldest held delta. A reading
// that differs from the last one reported for the role is reported as
// `stream_status` reports (kind 30): one, or `pages` of them when the
// role holds more than proto::max_stream_status_entries VNIs, each with
// the same head. So a role is reported at most once an interval, and a
// quiet role not at all; the controller reads the sequences to tell when
// a change is live everywhere (Requirement 9.3) and answers need_snapshot
// with a snapshot.
//
// A role that answers unsupported (one built before task 9) is skipped,
// not counted as failing. A role that goes away is forgotten, so it is
// reported whole when it comes back. A report lost before its ack is
// replayed by the ControllerSession, not re-read.
//
// Not thread-safe: one thread, like the router.

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>

#include "helm/command_router.hpp"
#include "proto/report.hpp"

namespace ak::helm {

struct StreamStatusConfig {
    using Clock = std::chrono::steady_clock;

    std::chrono::milliseconds interval{std::chrono::seconds{1}};
    // Empty: steady_clock::now.
    std::function<Clock::time_point()> clock;
};

struct StreamStatusStats {
    std::uint64_t reads{0};  // role readings that succeeded
    std::uint64_t read_failures{0};
    std::uint64_t unsupported{0};  // reads a role answered unsupported
    std::uint64_t readings_reported{0};
    std::uint64_t reports{0};  // stream_status reports sent (pages)
};

class StreamStatusReporter {
public:
    using Clock = StreamStatusConfig::Clock;

    // `reports` must outlive the reporter.
    StreamStatusReporter(StreamStatusConfig config, ReportSink& reports);

    // A network role on `slot` is link-ready: read from the next poll on.
    // `port` must outlive its slot.
    auto add_slot(std::uint8_t slot, OarPort& port) -> void;
    // The slot went away: forgotten, with what was last reported for it.
    auto remove_slot(std::uint8_t slot) -> void;

    // Reads and reports when due. Call it at least as often as the interval.
    auto poll() -> void;

    // The last reading of the role on `slot` (its budgets for the
    // inventory), if it answered one.
    [[nodiscard]] auto reading(std::uint8_t slot) const -> const proto::StreamStatus*;
    [[nodiscard]] auto stats() const noexcept -> const StreamStatusStats& { return _stats; }

private:
    struct Role {
        OarPort* port{nullptr};
        std::optional<proto::StreamStatus> reported;  // the last reading reported
    };

    [[nodiscard]] auto now() const -> Clock::time_point;
    auto read_and_report(std::uint8_t slot, Role& role) -> void;

    StreamStatusConfig _config;
    ReportSink* _reports;
    std::map<std::uint8_t, Role> _roles;
    Clock::time_point _next_read{};
    StreamStatusStats _stats;
};

}  // namespace ak::helm
