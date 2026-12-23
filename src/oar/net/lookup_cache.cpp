// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/lookup_cache.hpp"

#include <algorithm>
#include <iterator>
#include <ranges>

namespace ak::oar::net {

namespace {

using Type = proto::StreamRecordType;

constexpr std::size_t mac_offset = 32;  // in a NIC binding body

// The types whose keys an entry can hold, so the only ones that can make
// one stale.
auto entry_type(Type t) noexcept -> bool {
    return t == Type::nic_binding || t == Type::ipv4_address || t == Type::ipv6_address ||
           t == Type::membership;
}

auto owner_key(const TouchedKey& k) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(1 + k.key.size());
    out.push_back(static_cast<std::byte>(k.type));
    out.insert(out.end(), k.key.begin(), k.key.end());
    return out;
}

auto record_key(const proto::StreamRecord& r) -> TouchedKey {
    const std::size_t n = proto::stream_key_size(r.type);
    const auto body = std::span{r.body};
    const auto key = r.op == proto::StreamOp::remove ? body : body.first(std::min(n, body.size()));
    return {.type = r.type, .key = {key.begin(), key.end()}};
}

auto le64(std::span<const std::byte> b) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8 && i < b.size(); ++i) {
        v |= std::to_integer<std::uint64_t>(b[i]) << (8U * i);
    }
    return v;
}

auto nic_of(const proto::LookupEntry& e) -> std::uint64_t {
    return le64(e.records.front().body);
}

auto answers(const VniState& view, const proto::LookupQuery& q) -> bool {
    switch (q.kind) {
        case proto::LookupKind::ipv4: {
            Ipv4Bytes a{};
            std::copy_n(q.address.begin(), a.size(), a.begin());
            return view.owner4(a).has_value();
        }
        case proto::LookupKind::ipv6: {
            Ipv6Address a{};
            std::copy_n(q.address.begin(), a.size(), a.begin());
            return view.owner6(a).has_value();
        }
        case proto::LookupKind::mac: {
            MacAddress m{};
            std::copy_n(q.address.begin(), m.size(), m.begin());
            return view.find_by_mac(m).has_value();
        }
        case proto::LookupKind::nic:
            return view.nic(le64(q.address)) != nullptr;
    }
    return false;
}

}  // namespace

auto to_string(LookupRefusal r) noexcept -> const char* {
    switch (r) {
        case LookupRefusal::wrong_question:
            return "wrong_question";
        case LookupRefusal::expired:
            return "expired";
        case LookupRefusal::stale:
            return "stale";
        case LookupRefusal::held:
            return "held";
        case LookupRefusal::conflict:
            return "conflict";
        case LookupRefusal::over_budget:
            return "over_budget";
    }
    return "unknown";
}

auto lookup_entry_keys(const proto::LookupEntry& e) -> std::vector<TouchedKey> {
    std::vector<TouchedKey> out;
    out.reserve(e.records.size());
    for (const auto& r : e.records) {
        out.push_back(record_key(r));
    }
    return out;
}

auto LookupCache::fresh(const Vni& v, const proto::LookupEntry& e, std::span<const TouchedKey> keys,
                        std::uint64_t current) const -> bool {
    if (e.sequence >= current) {
        return true;  // the store is level or ahead: later deltas invalidate it
    }
    if (e.sequence < v.floor) {
        return false;  // the log does not reach back that far
    }
    if (e.negative()) {
        return e.sequence >= v.negative_floor;
    }
    for (const Change& c : v.log) {
        if (c.to <= e.sequence) {
            continue;
        }
        for (const TouchedKey& k : c.keys) {
            if (std::ranges::find(keys, k) != keys.end()) {
                return false;
            }
        }
    }
    return true;
}

auto LookupCache::remove_records(VniState& state, const Entry& e) -> void {
    // In reverse: the membership and addresses name the binding.
    for (const auto& k : std::views::reverse(e.keys)) {
        state.apply({.type = k.type, .op = proto::StreamOp::remove, .body = k.key});
    }
}

auto LookupCache::apply_entry(std::shared_ptr<VniState>& state, const Entry& e) -> bool {
    const std::uint64_t nic = nic_of(e.entry);
    // Another NIC's addresses or MAC: the stream (or the older entry)
    // keeps them; VniState would otherwise move them silently.
    for (const auto& r : e.entry.records) {
        std::optional<std::uint64_t> owner;
        if (r.type == Type::ipv4_address) {
            Ipv4Bytes a{};
            std::copy_n(r.body.begin(), a.size(), a.begin());
            owner = state->owner4(a);
        } else if (r.type == Type::ipv6_address) {
            Ipv6Address a{};
            std::copy_n(r.body.begin(), a.size(), a.begin());
            owner = state->owner6(a);
        } else if (r.type == Type::nic_binding) {
            MacAddress m{};
            std::copy_n(r.body.begin() + mac_offset, m.size(), m.begin());
            owner = state->find_by_mac(m);
        }
        if (owner && *owner != nic) {
            return false;
        }
    }
    auto trial = std::make_shared<VniState>(*state);
    trial->clear_touched();
    for (const auto& r : e.entry.records) {
        trial->apply(r);
    }
    if (!trial->check(false)) {
        return false;
    }
    trial->clear_touched();
    state = std::move(trial);
    return true;
}

auto LookupCache::erase_entry(std::uint32_t vni, Vni& v, std::uint64_t nic) -> void {
    const auto it = v.entries.find(nic);
    if (it == v.entries.end()) {
        return;
    }
    for (const auto& k : it->second.keys) {
        if (const auto o = v.owners.find(owner_key(k)); o != v.owners.end() && o->second == nic) {
            v.owners.erase(o);
        }
    }
    _expiry.erase({it->second.expires, vni, nic});
    v.entries.erase(it);
}

auto LookupCache::rebuild(std::uint32_t vni, Vni& v, std::vector<std::uint64_t>& dropped) -> void {
    ++_counters.rebuilt;
    std::vector<const Entry*> order;
    order.reserve(v.entries.size());
    for (const auto& [nic, e] : v.entries) {
        order.push_back(&e);
    }
    std::ranges::sort(order, {}, &Entry::order);
    auto next = std::make_shared<VniState>(*v.stream);
    next->clear_touched();
    std::vector<std::uint64_t> misfits;
    for (const Entry* e : order) {
        const std::uint64_t nic = nic_of(e->entry);
        if (v.stream->nic(nic) != nullptr || !apply_entry(next, *e)) {
            misfits.push_back(nic);
        }
    }
    for (const std::uint64_t nic : misfits) {
        erase_entry(vni, v, nic);
        ++_counters.invalidated;
        dropped.push_back(nic);
    }
    v.view = v.entries.empty() ? nullptr : std::shared_ptr<const VniState>{std::move(next)};
}

auto LookupCache::remove(std::uint32_t vni, Vni& v, std::vector<std::uint64_t> nics)
    -> LookupPublish {
    auto next = std::make_shared<VniState>(*v.view);
    next->clear_touched();
    for (const std::uint64_t nic : nics) {
        if (const auto it = v.entries.find(nic); it != v.entries.end()) {
            remove_records(*next, it->second);
            erase_entry(vni, v, nic);
        }
    }
    if (v.entries.empty()) {
        v.view = nullptr;
    } else if (!next->check(false)) {
        rebuild(vni, v, nics);
    } else {
        next->clear_touched();
        v.view = std::move(next);
    }
    std::ranges::sort(nics);
    nics.erase(std::ranges::unique(nics).begin(), nics.end());
    return {.vni = vni, .state = published(v), .nics = std::move(nics), .whole = false};
}

auto LookupCache::accept(const proto::LookupEntry& entry,
                         const std::shared_ptr<const VniState>& stream, Clock::time_point now,
                         std::uint64_t wall_ms)
    -> std::expected<std::vector<LookupPublish>, LookupRefusal> {
    if (!stream || entry.vni != stream->vni() || entry.incarnation != stream->incarnation() ||
        !stream->lookup()) {
        return std::unexpected(LookupRefusal::wrong_question);
    }
    if (entry.not_after <= wall_ms) {
        return std::unexpected(LookupRefusal::expired);
    }
    if (!entry.negative() && _config.entries == 0) {
        return std::unexpected(LookupRefusal::over_budget);
    }
    const auto left = std::chrono::milliseconds{entry.not_after - wall_ms};
    const auto ttl = std::min(entry.negative() ? _config.negative_ttl : _config.max_ttl, left);
    auto [it, created] = _vnis.try_emplace(entry.vni);
    Vni& v = it->second;
    if (created || !v.stream) {
        v.stream = stream;
        v.floor = stream->sequence();
        v.negative_floor = stream->sequence();
    }
    auto keys = lookup_entry_keys(entry);
    if (!fresh(v, entry, keys, stream->sequence())) {
        return std::unexpected(LookupRefusal::stale);
    }
    if (entry.negative()) {
        v.negatives.insert_or_assign(entry.query, now + ttl);
        ++_counters.negatives;
        return std::vector<LookupPublish>{};
    }
    const std::uint64_t nic = nic_of(entry);
    if (stream->nic(nic) != nullptr) {
        return std::unexpected(LookupRefusal::held);
    }
    // The view with this answer in place of any older one for the NIC;
    // nothing changes if it does not fit.
    auto next = std::make_shared<VniState>(*published(v));
    next->clear_touched();
    const auto old = v.entries.find(nic);
    if (old != v.entries.end()) {
        remove_records(*next, old->second);
    }
    Entry e{.entry = entry, .keys = std::move(keys), .expires = now + ttl, .order = ++_order};
    if (!apply_entry(next, e)) {
        return std::unexpected(LookupRefusal::conflict);
    }
    if (old != v.entries.end()) {
        erase_entry(entry.vni, v, nic);
    }
    std::vector<LookupPublish> out;
    std::vector<std::uint64_t> nics{nic};
    // The budget: the entries closest to expiry make room. Their keys are
    // not the new entry's (apply_entry refused any it shares).
    bool removed = false;
    while (_expiry.size() >= _config.entries) {
        const auto [when, evict_vni, evict_nic] = *_expiry.begin();
        ++_counters.evicted;
        if (evict_vni == entry.vni) {
            remove_records(*next, v.entries.at(evict_nic));
            erase_entry(evict_vni, v, evict_nic);
            nics.push_back(evict_nic);
            removed = true;
        } else {
            out.push_back(remove(evict_vni, _vnis.at(evict_vni), {evict_nic}));
        }
    }
    for (const auto& k : e.keys) {
        v.owners.insert_or_assign(owner_key(k), nic);
    }
    _expiry.emplace(e.expires, entry.vni, nic);
    v.entries.insert_or_assign(nic, std::move(e));
    ++_counters.cached;
    if (removed && !next->check(false)) {
        rebuild(entry.vni, v, nics);
    } else {
        next->clear_touched();
        v.view = std::move(next);
    }
    std::ranges::sort(nics);
    nics.erase(std::ranges::unique(nics).begin(), nics.end());
    out.push_back(
        {.vni = entry.vni, .state = published(v), .nics = std::move(nics), .whole = false});
    return out;
}

auto LookupCache::on_stream(const StreamChange& c) -> LookupPublish {
    LookupPublish pass{.vni = c.vni, .state = c.next, .nics = c.nics, .whole = c.whole};
    auto it = _vnis.find(c.vni);
    if (it == _vnis.end()) {
        if (!c.next->lookup()) {
            return pass;
        }
        it = _vnis.try_emplace(c.vni).first;
        it->second.floor = c.next->sequence();
        it->second.negative_floor = c.next->sequence();
    }
    Vni& v = it->second;
    v.stream = c.next;
    if (c.whole || !c.next->lookup()) {
        // A snapshot says nothing of which entries it changed: all go.
        _counters.invalidated += v.entries.size();
        while (!v.entries.empty()) {
            erase_entry(c.vni, v, v.entries.begin()->first);
        }
        v.negatives.clear();
        v.view = nullptr;
        v.log.clear();
        v.floor = c.next->sequence();
        v.negative_floor = c.next->sequence();
        // A whole publish replaces every NIC; a delta that turned lookups
        // off is published whole so the cached NICs go with it.
        pass.whole = true;
        return pass;
    }
    Change change{.to = c.next->sequence(), .keys = {}};
    for (const auto& r : c.records) {
        if (entry_type(r.type)) {
            change.keys.push_back(record_key(r));
        }
    }
    if (!change.keys.empty()) {
        v.negatives.clear();
        v.negative_floor = change.to;
    }
    std::vector<std::uint64_t> hit;
    for (const TouchedKey& k : change.keys) {
        if (const auto o = v.owners.find(owner_key(k)); o != v.owners.end()) {
            hit.push_back(o->second);
        }
    }
    v.log.push_back(std::move(change));
    while (v.log.size() > _config.change_log) {
        v.floor = v.log.front().to;
        v.log.pop_front();
    }
    if (!v.view) {
        return pass;
    }
    std::ranges::sort(hit);
    hit.erase(std::ranges::unique(hit).begin(), hit.end());
    auto next = std::make_shared<VniState>(*v.view);
    next->clear_touched();
    for (const std::uint64_t nic : hit) {
        remove_records(*next, v.entries.at(nic));
        erase_entry(c.vni, v, nic);
        ++_counters.invalidated;
    }
    for (const auto& r : c.records) {
        next->apply(r);
    }
    next->set_sequence(c.next->sequence());
    std::vector<std::uint64_t> nics = c.nics;
    nics.insert(nics.end(), hit.begin(), hit.end());
    if (v.entries.empty()) {
        v.view = nullptr;
    } else if (!next->check(false)) {
        rebuild(c.vni, v, nics);
    } else {
        next->clear_touched();
        v.view = std::move(next);
    }
    std::ranges::sort(nics);
    nics.erase(std::ranges::unique(nics).begin(), nics.end());
    return {.vni = c.vni, .state = published(v), .nics = std::move(nics), .whole = false};
}

auto LookupCache::expire(Clock::time_point now) -> std::vector<LookupPublish> {
    for (auto& [vni, v] : _vnis) {
        std::erase_if(v.negatives, [&](const auto& n) { return n.second <= now; });
    }
    std::map<std::uint32_t, std::vector<std::uint64_t>> due;
    for (const auto& [when, vni, nic] : _expiry) {
        if (when > now) {
            break;
        }
        due[vni].push_back(nic);
    }
    std::vector<LookupPublish> out;
    for (auto& [vni, nics] : due) {
        _counters.expired += nics.size();
        out.push_back(remove(vni, _vnis.at(vni), std::move(nics)));
    }
    return out;
}

auto LookupCache::forget(std::uint32_t vni) -> void {
    if (const auto it = _vnis.find(vni); it != _vnis.end()) {
        while (!it->second.entries.empty()) {
            erase_entry(vni, it->second, it->second.entries.begin()->first);
        }
        _vnis.erase(it);
    }
    drop_vni_held(vni);
}

auto LookupCache::negative(const LookupDestination& d, Clock::time_point now) const -> bool {
    const auto it = _vnis.find(d.vni);
    if (it == _vnis.end()) {
        return false;
    }
    const auto n = it->second.negatives.find(d.query);
    return n != it->second.negatives.end() && n->second > now;
}

auto LookupCache::view(std::uint32_t vni) const -> std::shared_ptr<const VniState> {
    const auto it = _vnis.find(vni);
    return it == _vnis.end() ? nullptr : it->second.view;
}

auto LookupCache::contains(std::uint32_t vni, std::uint64_t nic) const -> bool {
    const auto it = _vnis.find(vni);
    return it != _vnis.end() && it->second.entries.contains(nic);
}

auto LookupCache::hold(const LookupDestination& d, HeldPacket packet, Clock::time_point now)
    -> Hold {
    const auto it = _waiting.find(d);
    if (_held_count >= _config.held ||
        (it != _waiting.end() && it->second.packets.size() >= _config.per_destination) ||
        _config.per_destination == 0) {
        ++_counters.queue_drop;
        return Hold::dropped;
    }
    ++_held_count;
    ++_counters.held;
    if (it == _waiting.end()) {
        Waiting w{.since = now, .packets = {}};
        w.packets.push_back(std::move(packet));
        _waiting.emplace(d, std::move(w));
        return Hold::first;
    }
    it->second.packets.push_back(std::move(packet));
    return Hold::joined;
}

auto LookupCache::release(std::uint32_t vni, const VniState& view,
                          const std::optional<proto::LookupQuery>& answered)
    -> std::vector<HeldPacket> {
    std::vector<HeldPacket> out;
    auto it = _waiting.lower_bound({.vni = vni, .query = {}});
    while (it != _waiting.end() && it->first.vni == vni) {
        if ((answered && it->first.query == *answered) || answers(view, it->first.query)) {
            _held_count -= it->second.packets.size();
            std::ranges::move(it->second.packets, std::back_inserter(out));
            it = _waiting.erase(it);
        } else {
            ++it;
        }
    }
    return out;
}

auto LookupCache::drop(const LookupDestination& d) -> std::size_t {
    const auto it = _waiting.find(d);
    if (it == _waiting.end()) {
        return 0;
    }
    const std::size_t n = it->second.packets.size();
    _held_count -= n;
    _counters.queue_drop += n;
    _waiting.erase(it);
    return n;
}

auto LookupCache::expire_held(Clock::time_point now) -> std::size_t {
    std::size_t dropped = 0;
    for (auto it = _waiting.begin(); it != _waiting.end();) {
        if (it->second.since + _config.queue_time <= now) {
            dropped += it->second.packets.size();
            _held_count -= it->second.packets.size();
            it = _waiting.erase(it);
        } else {
            ++it;
        }
    }
    _counters.queue_drop += dropped;
    return dropped;
}

auto LookupCache::drop_vni_held(std::uint32_t vni) -> void {
    auto it = _waiting.lower_bound({.vni = vni, .query = {}});
    while (it != _waiting.end() && it->first.vni == vni) {
        _held_count -= it->second.packets.size();
        _counters.queue_drop += it->second.packets.size();
        it = _waiting.erase(it);
    }
}

auto LookupCache::next_deadline() const -> std::optional<Clock::time_point> {
    std::optional<Clock::time_point> out;
    for (const auto& [d, w] : _waiting) {
        const auto at = w.since + _config.queue_time;
        if (!out || at < *out) {
            out = at;
        }
    }
    return out;
}

}  // namespace ak::oar::net
