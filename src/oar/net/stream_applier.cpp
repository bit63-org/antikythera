// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/stream_applier.hpp"

#include <algorithm>
#include <utility>

namespace ak::oar::net {

auto to_string(StreamSubmit s) noexcept -> const char* {
    switch (s) {
        case StreamSubmit::part_stored:
            return "part_stored";
        case StreamSubmit::snapshot_applied:
            return "snapshot_applied";
        case StreamSubmit::snapshot_stale:
            return "snapshot_stale";
        case StreamSubmit::delta_applied:
            return "delta_applied";
        case StreamSubmit::delta_replay:
            return "delta_replay";
        case StreamSubmit::delta_held:
            return "delta_held";
        case StreamSubmit::delta_dropped:
            return "delta_dropped";
        case StreamSubmit::refused:
            return "refused";
        case StreamSubmit::part_mismatch:
            return "part_mismatch";
        case StreamSubmit::stale_incarnation:
            return "stale_incarnation";
    }
    return "unknown";
}

StreamApplier::StreamApplier(Hooks hooks, StreamApplierConfig config)
    : _hooks(std::move(hooks)), _config(config) {}

auto StreamApplier::count(StreamRefusal r) -> void {
    ++_counters.refused;
    switch (r) {
        case StreamRefusal::missing_reference:
            ++_counters.refused_missing_reference;
            break;
        case StreamRefusal::still_referenced:
            ++_counters.refused_still_referenced;
            break;
        case StreamRefusal::duplicate_mac:
            ++_counters.refused_duplicate_mac;
            break;
        case StreamRefusal::gateway_mac:
            ++_counters.refused_gateway_mac;
            break;
        case StreamRefusal::no_settings:
            ++_counters.refused_no_settings;
            break;
        case StreamRefusal::bad_config:
            ++_counters.refused_bad_config;
            break;
        case StreamRefusal::nic_in_other_vni:
            ++_counters.refused_nic_in_other_vni;
            break;
        case StreamRefusal::over_budget:
            ++_counters.refused_over_budget;
            break;
    }
}

auto StreamApplier::submit(const proto::VpcStream& frame, Clock::time_point now) -> StreamSubmit {
    Vni& v = _vnis[frame.vni];
    if (v.seen && frame.incarnation < v.incarnation) {
        ++_counters.stale_incarnations;
        return StreamSubmit::stale_incarnation;
    }
    if (v.seen && frame.incarnation > v.incarnation) {
        wipe(frame.vni, v);
    }
    v.seen = true;
    v.incarnation = frame.incarnation;
    if (frame.kind == proto::StreamKind::snapshot) {
        return submit_part(v, frame, now);
    }
    return submit_delta(v, frame, now);
}

auto StreamApplier::wipe(std::uint32_t vni, Vni& v) -> void {
    // The controller reuses a VNI only once every server reported not
    // holding it, so whatever is left here is stale: drop it whole.
    std::shared_ptr<const VniState> previous = std::move(v.state);
    v.state.reset();
    v.assembly.reset();
    v.held.clear();
    v.gap_since.reset();
    v.need_snapshot = false;
    ++_counters.wipes;
    if (previous && _hooks.wipe) {
        _hooks.wipe(vni, previous);
    }
}

auto StreamApplier::submit_part(Vni& v, const proto::VpcStream& frame, Clock::time_point now)
    -> StreamSubmit {
    if (!v.assembly || v.assembly->snapshot_id != frame.snapshot_id) {
        // A new snapshot replaces one still being collected: the controller
        // only starts another when it gave up on the old one.
        v.assembly = Assembly{
            .snapshot_id = frame.snapshot_id,
            .part_count = frame.part_count,
            .to_sequence = frame.to_sequence,
            .received = std::vector<bool>(frame.part_count, false),
            .count = 0,
            .building = std::make_shared<VniState>(frame.vni, frame.incarnation, frame.lookup)};
    }
    Assembly& a = *v.assembly;
    if (a.part_count != frame.part_count || a.to_sequence != frame.to_sequence ||
        a.building->lookup() != frame.lookup) {
        ++_counters.parts_mismatched;
        return StreamSubmit::part_mismatch;
    }
    if (a.received.at(frame.part)) {
        return StreamSubmit::part_stored;  // a repeat
    }
    a.received.at(frame.part) = true;
    ++a.count;
    for (const proto::StreamRecord& r : frame.records) {
        a.building->apply(r);
    }
    _counters.records_applied += frame.records.size();
    ++_counters.parts_stored;
    if (a.count < a.part_count) {
        return StreamSubmit::part_stored;
    }

    std::shared_ptr<VniState> next = std::move(a.building);
    const std::uint64_t to = a.to_sequence;
    v.assembly.reset();
    if (v.state && to < sequence(v)) {
        ++_counters.snapshots_stale;
        return StreamSubmit::snapshot_stale;
    }
    next->set_sequence(to);
    next->clear_touched();
    if (auto ok = next->check(true); !ok) {
        count(ok.error());
        return StreamSubmit::refused;
    }
    if (!commit(v, std::move(next), true)) {
        return StreamSubmit::refused;
    }
    ++_counters.snapshots_applied;
    v.need_snapshot = false;
    release_held(v);
    // A delta still held past the snapshot is a gap of its own, timed from now.
    v.gap_since = v.held.empty() ? std::nullopt : std::optional{now};
    return StreamSubmit::snapshot_applied;
}

auto StreamApplier::submit_delta(Vni& v, const proto::VpcStream& frame, Clock::time_point now)
    -> StreamSubmit {
    const std::uint64_t applied = sequence(v);
    if (v.state && frame.to_sequence <= applied) {
        ++_counters.deltas_replayed;
        return StreamSubmit::delta_replay;
    }
    if (!v.state || frame.from_sequence != applied + 1) {
        // Past the next sequence (or before any snapshot): hold it for the
        // missing deltas. One that overlaps the applied sequence can never
        // apply whole; drop it.
        if (!v.gap_since) {
            v.gap_since = now;
        }
        if ((v.state && frame.from_sequence <= applied) || v.held.size() >= _config.max_held) {
            ++_counters.deltas_dropped;
            return StreamSubmit::delta_dropped;
        }
        if (held_count() >= _config.held_budget) {
            ++_counters.held_over_budget;
            ++_counters.deltas_dropped;
            return StreamSubmit::delta_dropped;
        }
        if (!v.held.try_emplace(frame.from_sequence, frame).second) {
            return StreamSubmit::delta_held;  // already holding one starting there
        }
        ++_counters.deltas_held;
        return StreamSubmit::delta_held;
    }
    if (!apply_delta(v, frame)) {
        return StreamSubmit::refused;
    }
    release_held(v);
    return StreamSubmit::delta_applied;
}

auto StreamApplier::apply_delta(Vni& v, const proto::VpcStream& frame) -> bool {
    auto next = std::make_shared<VniState>(*v.state);
    next->clear_touched();
    for (const proto::StreamRecord& r : frame.records) {
        next->apply(r);
    }
    next->set_sequence(frame.to_sequence);
    if (auto ok = next->check(false); !ok) {
        count(ok.error());
        return false;
    }
    if (!commit(v, std::move(next), false, frame.records)) {
        return false;
    }
    _counters.records_applied += frame.records.size();
    ++_counters.deltas_applied;
    return true;
}

auto StreamApplier::commit(Vni& v, std::shared_ptr<VniState> next, bool whole,
                           std::span<const proto::StreamRecord> records) -> bool {
    StreamChange change{.vni = next->vni(),
                        .next = nullptr,
                        .previous = v.state,
                        .whole = whole,
                        .types = whole ? ~TouchedTypes{0} : next->touched_types(),
                        .nics = {},
                        .records = records};
    if (!whole) {
        for (const TouchedKey& k : next->touched()) {
            if (k.type == proto::StreamRecordType::nic_binding) {
                change.nics.push_back(proto::detail::stream_le64(k.key, 0));
            }
        }
        std::ranges::sort(change.nics);
        const auto dup = std::ranges::unique(change.nics);
        change.nics.erase(dup.begin(), dup.end());
    }
    next->clear_touched();
    change.next = std::move(next);
    if (_hooks.check) {
        if (auto ok = _hooks.check(change); !ok) {
            count(ok.error());
            return false;
        }
    }
    v.state = change.next;
    if (_hooks.publish) {
        _hooks.publish(change);
    }
    return true;
}

auto StreamApplier::release_held(Vni& v) -> void {
    while (!v.held.empty()) {
        auto first = v.held.begin();
        const std::uint64_t applied = sequence(v);
        if (first->second.to_sequence <= applied || first->first <= applied) {
            // Covered since (a replay), or overlapping.
            v.held.erase(first);
            continue;
        }
        if (first->first != applied + 1) {
            break;  // still a gap
        }
        const proto::VpcStream frame = std::move(first->second);
        v.held.erase(first);
        if (!apply_delta(v, frame)) {
            break;  // refused: the next delta finds a gap
        }
    }
    if (v.held.empty()) {
        v.gap_since.reset();
    }
}

auto StreamApplier::tick(Clock::time_point now) -> bool {
    bool raised = false;
    for (auto& [vni, v] : _vnis) {
        if (v.gap_since && !v.need_snapshot && now - *v.gap_since >= _config.gap_timeout) {
            v.need_snapshot = true;
            raised = true;
        }
    }
    return raised;
}

auto StreamApplier::held_count() const noexcept -> std::size_t {
    // Walked only when a delta is about to be held, which is rare.
    std::size_t n = 0;
    for (const auto& [vni, v] : _vnis) {
        n += v.held.size();
    }
    return n;
}

auto StreamApplier::forget(std::uint32_t vni) -> void {
    _vnis.erase(vni);
}

auto StreamApplier::state(std::uint32_t vni) const -> std::shared_ptr<const VniState> {
    const auto it = _vnis.find(vni);
    return it == _vnis.end() ? nullptr : it->second.state;
}

auto StreamApplier::status(std::uint32_t vni, Clock::time_point now) const
    -> std::optional<VniStatus> {
    const auto it = _vnis.find(vni);
    if (it == _vnis.end()) {
        return std::nullopt;
    }
    const Vni& v = it->second;
    return VniStatus{
        .vni = vni,
        .incarnation = v.incarnation,
        .sequence = sequence(v),
        .gap = v.gap_since.has_value(),
        .need_snapshot = v.need_snapshot,
        .lookup = v.state && v.state->lookup(),
        .held = v.held.size(),
        .oldest_hold =
            v.gap_since ? std::chrono::duration_cast<std::chrono::milliseconds>(now - *v.gap_since)
                        : std::chrono::milliseconds{0}};
}

auto StreamApplier::status(Clock::time_point now) const -> std::vector<VniStatus> {
    std::vector<VniStatus> out;
    out.reserve(_vnis.size());
    for (const auto& [vni, v] : _vnis) {
        if (auto s = status(vni, now); s) {
            out.push_back(*s);
        }
    }
    std::ranges::sort(out, {}, &VniStatus::vni);
    return out;
}

}  // namespace ak::oar::net
