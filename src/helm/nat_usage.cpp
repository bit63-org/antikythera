// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/nat_usage.hpp"

#include <algorithm>
#include <cstddef>
#include <utility>
#include <vector>

namespace ak::helm {

NatUsageReporter::NatUsageReporter(NatUsageConfig config, ReportSink& reports)
    : _config{std::move(config)}, _reports{&reports} {}

auto NatUsageReporter::now() const -> Clock::time_point {
    return _config.clock ? _config.clock() : Clock::now();
}

auto NatUsageReporter::add_slot(std::uint8_t slot, OarPort& port) -> void {
    _roles.insert_or_assign(slot, Role{.port = &port, .epoch = 0, .reported = {}});
}

auto NatUsageReporter::remove_slot(std::uint8_t slot) -> void {
    _roles.erase(slot);
}

auto NatUsageReporter::poll() -> void {
    const auto t = now();
    if (t < _next_read) {
        return;
    }
    _next_read = t + _config.interval;
    for (auto& [slot, role] : _roles) {
        read_and_report(slot, role);
    }
}

auto NatUsageReporter::read_and_report(std::uint8_t slot, Role& role) -> void {
    auto usage = role.port->nat_usage();
    if (!usage) {
        if (usage.error().status == oar::Status::unsupported) {
            ++_stats.unsupported;
        } else {
            ++_stats.read_failures;
        }
        return;
    }
    ++_stats.reads;
    if (usage->epoch != role.epoch) {
        if (role.epoch != 0) {
            ++_stats.restarts;
        }
        role.epoch = usage->epoch;
        role.reported.clear();
    }
    // The reading is in gateway_id order (OarLink checks it), as the
    // report requires; the changed entries keep it.
    std::vector<proto::NatUsageEntry> changed;
    std::map<std::uint64_t, proto::NatUsageEntry> seen;
    for (const auto& e : usage->entries) {
        const auto it = role.reported.find(e.gateway_id);
        if (e.pressure || it == role.reported.end() || it->second != e) {
            changed.push_back(e);
        }
        seen.emplace(e.gateway_id, e);
    }
    role.reported = std::move(seen);
    for (std::size_t at = 0; at < changed.size(); at += proto::max_nat_usage_entries) {
        const auto end = std::min(changed.size(), at + proto::max_nat_usage_entries);
        proto::NatUsage body{.slot = slot, .epoch = role.epoch, .entries = {}};
        body.entries.assign(changed.begin() + static_cast<std::ptrdiff_t>(at),
                            changed.begin() + static_cast<std::ptrdiff_t>(end));
        _stats.entries_reported += body.entries.size();
        ++_stats.reports;
        _reports->report(std::move(body));
    }
}

}  // namespace ak::helm
