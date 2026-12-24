// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/edge_feed.hpp"

#include <algorithm>
#include <utility>

namespace ak::helm {

EdgeFeed::EdgeFeed(EdgeFeedConfig config, ReportSink& reports)
    : _config{std::move(config)}, _reports{&reports} {
    // Status at once; the first usage read one interval in.
    _next_usage = now() + _config.usage_interval;
}

auto EdgeFeed::now() const -> Clock::time_point {
    return _config.clock ? _config.clock() : Clock::now();
}

auto EdgeFeed::add_slot(std::uint8_t slot, OarPort& port) -> void {
    // A restarted role starts over: no report or meters carry across.
    _slots.insert_or_assign(slot, Role{.port = &port, .reported = {}, .meters = {}});
    replay(port);
    ++_stats.replays;
}

auto EdgeFeed::remove_slot(std::uint8_t slot) -> void {
    _slots.erase(slot);
}

auto EdgeFeed::forward(OarPort& port, std::span<const std::byte> frame) -> void {
    if (port.edge_mapping(frame)) {
        ++_stats.frames_forwarded;
    } else {
        ++_stats.forward_failures;
    }
}

auto EdgeFeed::replay(OarPort& port) -> void {
    if (_kept) {
        for (const auto& part : _kept->parts) {
            forward(port, part);
        }
    }
    for (const auto& delta : _deltas) {
        forward(port, delta.frame);
    }
}

auto EdgeFeed::on_edge_mapping(const proto::EdgeMapping& mapping, std::span<const std::byte> frame)
    -> void {
    if (mapping.kind == proto::EdgeMappingKind::snapshot) {
        // A snapshot older than the kept one is still forwarded (the roles
        // order it themselves) but not kept.
        const bool older =
            (_kept && mapping.to_sequence < _kept->to_sequence) || mapping.to_sequence < _noticed;
        if (!older) {
            if (!_assembly || _assembly->id != mapping.snapshot_id ||
                _assembly->parts.size() != mapping.part_count ||
                _assembly->to_sequence != mapping.to_sequence) {
                _assembly =
                    Snapshot{.id = mapping.snapshot_id,
                             .to_sequence = mapping.to_sequence,
                             .parts = std::vector<std::vector<std::byte>>(mapping.part_count),
                             .received = 0};
            }
            auto& part = _assembly->parts[mapping.part];
            if (part.empty()) {
                part.assign(frame.begin(), frame.end());
                ++_assembly->received;
                ++_stats.parts_kept;
            }
            if (_assembly->received == _assembly->parts.size()) {
                _kept = std::move(_assembly);
                _assembly.reset();
                ++_stats.snapshots_completed;
                const auto floor = _kept->to_sequence;
                std::erase_if(_deltas, [floor](const Delta& d) { return d.to <= floor; });
                _delta_bytes = 0;
                for (const auto& d : _deltas) {
                    _delta_bytes += d.frame.size();
                }
                _need_snapshot = false;
            }
        }
    } else if (_kept && mapping.to_sequence <= _kept->to_sequence) {
        ++_stats.deltas_stale;
        return;  // the kept snapshot covers it: the roles have it already
    } else if (!_kept && _noticed != 0) {
        // It follows a noticed frame helm never held: nothing to chain to.
        ++_stats.deltas_not_kept;
    } else if (_need_snapshot || _delta_bytes + frame.size() > _config.max_delta_bytes) {
        // Past the buffer a restarted role could not be caught up from
        // deltas alone, so keep none until a snapshot arrives. The frame
        // still goes to the roles that are up.
        if (!_need_snapshot) {
            _deltas.clear();
            _delta_bytes = 0;
            _need_snapshot = true;
        }
        ++_stats.deltas_overflowed;
    } else {
        _deltas.push_back(Delta{.from = mapping.from_sequence,
                                .to = mapping.to_sequence,
                                .frame = {frame.begin(), frame.end()}});
        _delta_bytes += frame.size();
        ++_stats.deltas_kept;
    }
    for (auto& [slot, role] : _slots) {
        forward(*role.port, frame);
    }
}

auto EdgeFeed::on_notice(std::uint64_t version) -> void {
    _kept.reset();
    _assembly.reset();
    _deltas.clear();
    _delta_bytes = 0;
    _need_snapshot = false;
    _noticed = std::max(_noticed, version);
    ++_stats.notices;
}

auto EdgeFeed::poll() -> void {
    const auto t = now();
    const bool usage_due = _usage_now || t >= _next_usage;
    // A usage read needs each slot's current epoch, so status comes first.
    if (usage_due || t >= _next_status) {
        read_status();
        _next_status = t + _config.status_interval;
    }
    if (usage_due) {
        _usage_now = false;
        read_usage();
        _next_usage = t + _config.usage_interval;
    }
}

auto EdgeFeed::read_status() -> void {
    for (auto& [slot, role] : _slots) {
        auto st = role.port->edge_status();
        if (!st) {
            ++_stats.status_failures;
            continue;
        }
        ++_stats.status_reads;
        const proto::EdgeApplied applied{.slot = slot,
                                         .gap = st->gap || _need_snapshot,
                                         .overflow = st->overflow,
                                         .epoch = st->epoch,
                                         .snapshot_id = st->snapshot_id,
                                         .applied_sequence = st->applied_sequence,
                                         .entries = st->entries,
                                         .capacity = st->capacity};
        if (role.reported && role.reported->epoch != applied.epoch) {
            role.meters.clear();  // a restarted role's meters start from zero
        }
        if (role.reported != applied) {
            _reports->report(applied);
            role.reported = applied;
            ++_stats.applied_reports;
        }
    }
}

auto EdgeFeed::read_usage() -> void {
    for (auto& [slot, role] : _slots) {
        if (!role.reported) {
            continue;  // no epoch yet: the next read after the first status
        }
        auto meters = role.port->edge_usage();
        if (!meters) {
            ++_stats.usage_failures;
            continue;
        }
        ++_stats.usage_reads;
        proto::EdgeUsage report{.slot = slot, .epoch = role.reported->epoch, .entries = {}};
        auto flush = [&] {
            if (report.entries.empty()) {
                return;
            }
            _stats.usage_entries += report.entries.size();
            ++_stats.usage_reports;
            _reports->report(report);
            report.entries.clear();
        };
        for (const auto& entry : *meters) {
            const EdgeAddress key{entry.family, entry.address};
            auto it = role.meters.find(key);
            if (it != role.meters.end() && it->second == entry) {
                continue;  // nothing moved
            }
            role.meters.insert_or_assign(key, entry);
            report.entries.push_back(entry);
            if (report.entries.size() == proto::max_edge_usage_entries) {
                flush();
            }
        }
        flush();
    }
}

}  // namespace ak::helm
