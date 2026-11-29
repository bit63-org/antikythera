// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// SecurityUsageReporter: helm's half of security group metering
// (.kiro/specs/vpc-security-groups/ Requirement 4.5, design "Meters and
// reporting", task 9).
//
// Every `interval`, and on the next poll() after nic_detached(), helm
// reads each network role's security meters (OarLink security_usage,
// paged) and reports what changed since the last report as
// `security_usage` reports (report kind 21): every entry whose counters
// moved, and every detached NIC's final reading. It is GroupUsageReporter's
// usage half for another meter: counters are cumulative per attachment,
// keyed by (slot, nic_id, attachment), so the controller takes differences
// between readings (drop_flow_limit becomes EC2's
// conntrack_allowance_exceeded), and a report lost before its ack is
// replayed by the ControllerSession, not re-read. A role whose read fails
// keeps its final readings for the next read (oar::SecurityUsagePager). A
// role that answers unsupported (one built before security groups) is
// skipped, not counted as failing.
//
// Not thread-safe: one thread, like the router.

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <tuple>

#include "helm/command_router.hpp"
#include "proto/report.hpp"

namespace ak::helm {

struct SecurityUsageConfig {
    using Clock = std::chrono::steady_clock;

    std::chrono::milliseconds interval{std::chrono::minutes{1}};
    // Empty: steady_clock::now.
    std::function<Clock::time_point()> clock;
};

struct SecurityUsageStats {
    std::uint64_t reads{0};  // role meter reads that succeeded
    std::uint64_t read_failures{0};
    std::uint64_t unsupported{0};  // reads a role answered unsupported
    std::uint64_t reports{0};      // security_usage reports sent
    std::uint64_t entries_reported{0};
};

class SecurityUsageReporter {
public:
    using Clock = SecurityUsageConfig::Clock;

    // `reports` must outlive the reporter.
    SecurityUsageReporter(SecurityUsageConfig config, ReportSink& reports);

    // A network role on `slot` is link-ready: read from the next poll on.
    // `port` must outlive its slot.
    auto add_slot(std::uint8_t slot, OarPort& port) -> void;
    // The slot went away: forgotten, with what was last reported for it,
    // until added again (a restarted role's attachments are new series).
    auto remove_slot(std::uint8_t slot) -> void;

    // A NIC was detached: read its final meter on the next poll.
    auto nic_detached() -> void { _read_now = true; }

    // Reads and reports when due. Call it at least as often as the interval.
    auto poll() -> void;

    [[nodiscard]] auto stats() const noexcept -> const SecurityUsageStats& { return _stats; }

private:
    using Key = std::tuple<std::uint8_t, std::uint64_t, std::uint64_t>;  // slot, nic, attachment

    [[nodiscard]] auto now() const -> Clock::time_point;
    auto read_and_report() -> void;

    SecurityUsageConfig _config;
    ReportSink* _reports;
    std::map<std::uint8_t, OarPort*> _slots;
    std::map<Key, proto::SecurityUsageEntry> _reported;  // the last report of each live series
    Clock::time_point _next_read{};
    bool _read_now{false};
    SecurityUsageStats _stats;
};

}  // namespace ak::helm
