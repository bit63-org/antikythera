// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// NatUsageReporter: helm's half of NAT gateway metering
// (.kiro/specs/vpc-internet-gateways/ Requirement 10.2, design "Port block
// lifecycle", task 8).
//
// Every `interval` (10 seconds) helm reads each host network role's NAT
// meters (OarLink nat_usage, paged) and reports what changed since the
// last report as `nat_usage` reports (report kind 24), one or more per
// role, each carrying the role's slot and epoch: every gateway whose meter
// moved, and every gateway with the pressure mark (a port allocation
// failed since the last read), even if nothing else moved. The controller
// grants a further block on pressure or when the busiest destination nears
// the blocks' ports, and takes a block back once the gateway's flows drain.
//
// The drop counters are cumulative since the role's epoch. A role whose
// epoch changes restarted: everything it reports is a new series, so the
// first reading after it is reported whole. A gateway that leaves the
// role's reading is forgotten (the controller removed it). A role that
// answers unsupported (one built before the NAT engine) is skipped, not
// counted as failing; a role with no NAT gateways answers an empty reading
// and is never reported. A report lost before its ack is replayed by the
// ControllerSession, not re-read.
//
// Not thread-safe: one thread, like the router.

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>

#include "helm/command_router.hpp"
#include "proto/report.hpp"

namespace ak::helm {

struct NatUsageConfig {
    using Clock = std::chrono::steady_clock;

    std::chrono::milliseconds interval{std::chrono::seconds{10}};
    // Empty: steady_clock::now.
    std::function<Clock::time_point()> clock;
};

struct NatUsageStats {
    std::uint64_t reads{0};  // role meter reads that succeeded
    std::uint64_t read_failures{0};
    std::uint64_t unsupported{0};  // reads a role answered unsupported
    std::uint64_t restarts{0};     // epoch changes seen on a known role
    std::uint64_t reports{0};      // nat_usage reports sent
    std::uint64_t entries_reported{0};
};

class NatUsageReporter {
public:
    using Clock = NatUsageConfig::Clock;

    // `reports` must outlive the reporter.
    NatUsageReporter(NatUsageConfig config, ReportSink& reports);

    // A network role on `slot` is link-ready: read from the next poll on.
    // `port` must outlive its slot.
    auto add_slot(std::uint8_t slot, OarPort& port) -> void;
    // The slot went away: forgotten, with what was last reported for it.
    auto remove_slot(std::uint8_t slot) -> void;

    // Reads and reports when due. Call it at least as often as the interval.
    auto poll() -> void;

    [[nodiscard]] auto stats() const noexcept -> const NatUsageStats& { return _stats; }

private:
    struct Role {
        OarPort* port{nullptr};
        std::uint64_t epoch{0};                                  // of the last reading; 0: none yet
        std::map<std::uint64_t, proto::NatUsageEntry> reported;  // by gateway_id
    };

    [[nodiscard]] auto now() const -> Clock::time_point;
    auto read_and_report(std::uint8_t slot, Role& role) -> void;

    NatUsageConfig _config;
    ReportSink* _reports;
    std::map<std::uint8_t, Role> _roles;
    Clock::time_point _next_read{};
    NatUsageStats _stats;
};

}  // namespace ak::helm
