// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/security_usage.hpp"

#include <algorithm>
#include <cstddef>
#include <utility>
#include <vector>

namespace ak::helm {

namespace {

auto to_report_entry(std::uint8_t slot, const oar::SecurityUsageEntry& u)
    -> proto::SecurityUsageEntry {
    return {.slot = slot,
            .nic_id = u.nic_id,
            .vni = u.vni,
            .detached = u.detached,
            .attachment = u.attachment,
            .allowed_out = u.allowed_out,
            .allowed_in = u.allowed_in,
            .drop_out_rule = u.drop_out_rule,
            .drop_in_rule = u.drop_in_rule,
            .drop_no_group = u.drop_no_group,
            .drop_fragment = u.drop_fragment,
            .drop_flow_limit = u.drop_flow_limit,
            .drop_flow_budget = u.drop_flow_budget,
            .flows_evicted = u.flows_evicted,
            .flows_in_use = u.flows_in_use};
}

}  // namespace

SecurityUsageReporter::SecurityUsageReporter(SecurityUsageConfig config, ReportSink& reports)
    : _config{std::move(config)}, _reports{&reports} {}

auto SecurityUsageReporter::now() const -> Clock::time_point {
    return _config.clock ? _config.clock() : Clock::now();
}

auto SecurityUsageReporter::add_slot(std::uint8_t slot, OarPort& port) -> void {
    _slots.insert_or_assign(slot, &port);
}

auto SecurityUsageReporter::remove_slot(std::uint8_t slot) -> void {
    _slots.erase(slot);
    std::erase_if(_reported, [slot](const auto& kv) { return std::get<0>(kv.first) == slot; });
}

auto SecurityUsageReporter::poll() -> void {
    const auto t = now();
    if (!_read_now && t < _next_read) {
        return;
    }
    _read_now = false;
    _next_read = t + _config.interval;
    read_and_report();
}

auto SecurityUsageReporter::read_and_report() -> void {
    std::vector<proto::SecurityUsageEntry> changed;
    for (const auto& [slot, port] : _slots) {
        auto usage = port->security_usage();
        if (!usage) {
            if (usage.error().status == oar::Status::unsupported) {
                ++_stats.unsupported;
            } else {
                ++_stats.read_failures;
            }
            continue;
        }
        ++_stats.reads;
        for (const auto& u : *usage) {
            auto entry = to_report_entry(slot, u);
            const Key key{slot, entry.nic_id, entry.attachment};
            const auto it = _reported.find(key);
            if (entry.detached) {
                // The series ends: always reported, then forgotten.
                if (it != _reported.end()) {
                    _reported.erase(it);
                }
                changed.push_back(entry);
            } else if (it == _reported.end() || it->second != entry) {
                _reported.insert_or_assign(key, entry);
                changed.push_back(entry);
            }
        }
    }
    // (slot, nic_id, attachment) order, as the report requires.
    std::ranges::sort(changed, {}, [](const proto::SecurityUsageEntry& e) {
        return std::tuple{e.slot, e.nic_id, e.attachment};
    });
    for (std::size_t at = 0; at < changed.size(); at += proto::max_security_usage_entries) {
        const auto end = std::min(changed.size(), at + proto::max_security_usage_entries);
        proto::SecurityUsage body;
        body.entries.assign(changed.begin() + static_cast<std::ptrdiff_t>(at),
                            changed.begin() + static_cast<std::ptrdiff_t>(end));
        _stats.entries_reported += body.entries.size();
        ++_stats.reports;
        _reports->report(std::move(body));
    }
}

}  // namespace ak::helm
