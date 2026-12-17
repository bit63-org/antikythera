// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/flow_table.hpp"

#include <algorithm>
#include <array>
#include <bit>

namespace ak::oar::net::security {

namespace {

namespace pk = packet;

constexpr std::size_t flow_key_bytes = 41;
constexpr std::size_t fragment_key_bytes = 41;
// Wheel entries visited per expire() call, expired or not: a slot full of
// flows waiting for later rounds costs at most this much per call too.
constexpr std::size_t max_visits_per_poll = 4 * max_expired_per_poll;

class KeyWriter {
public:
    explicit KeyWriter(std::span<std::byte> out) : _out(out) {}
    auto u8(std::uint8_t v) -> void { _out[_at++] = std::byte{v}; }
    auto u16(std::uint16_t v) -> void {
        u8(static_cast<std::uint8_t>(v & 0xFFU));
        u8(static_cast<std::uint8_t>(v >> 8U));
    }
    auto u32(std::uint32_t v) -> void {
        u16(static_cast<std::uint16_t>(v & 0xFFFFU));
        u16(static_cast<std::uint16_t>(v >> 16U));
    }
    auto bytes(std::span<const std::byte> b) -> void {
        std::ranges::copy(b, _out.begin() + static_cast<std::ptrdiff_t>(_at));
        _at += b.size();
    }

private:
    std::span<std::byte> _out;
    std::size_t _at{0};
};

auto is_icmp(std::uint8_t protocol) noexcept -> bool {
    return protocol == pk::ipproto_icmp || protocol == pk::ipproto_icmpv6;
}

auto initial_state(std::uint8_t protocol, std::uint8_t flags) noexcept -> FlowState {
    if (protocol != pk::ipproto_tcp) {
        return FlowState::unreplied;
    }
    if ((flags & pk::tcp_rst) != 0) {
        return FlowState::tcp_closed;
    }
    if ((flags & pk::tcp_syn) != 0 && (flags & pk::tcp_ack) == 0) {
        return FlowState::tcp_syn;
    }
    return FlowState::tcp_established;  // loose pickup
}

}  // namespace

auto embryonic(FlowState s) noexcept -> bool {
    return s == FlowState::tcp_syn || s == FlowState::tcp_syn_ack || s == FlowState::unreplied;
}

auto to_string(FlowState s) noexcept -> const char* {
    switch (s) {
        case FlowState::tcp_syn:
            return "syn";
        case FlowState::tcp_syn_ack:
            return "syn_ack";
        case FlowState::tcp_established:
            return "established";
        case FlowState::tcp_fin_one:
            return "fin_one";
        case FlowState::tcp_fin_both:
            return "fin_both";
        case FlowState::tcp_closed:
            return "closed";
        case FlowState::unreplied:
            return "unreplied";
        case FlowState::replied:
            return "replied";
        case FlowState::stream:
            return "stream";
    }
    return "unknown";
}

auto to_string(OpenError e) noexcept -> const char* {
    switch (e) {
        case OpenError::flow_limit:
            return "flow_limit";
        case OpenError::flow_budget:
            return "flow_budget";
    }
    return "unknown";
}

auto FlowTable::FragmentHash::operator()(const FragmentKey& k) const noexcept -> std::size_t {
    std::array<std::byte, fragment_key_bytes> b{};
    KeyWriter w{b};
    w.u16(k.nic);
    w.u8(static_cast<std::uint8_t>(k.direction));
    w.u8(static_cast<std::uint8_t>(k.family));
    w.u8(k.protocol);
    w.bytes(k.src);
    w.bytes(k.dst);
    w.u32(k.id);
    return static_cast<std::size_t>(siphash24(key, b));
}

FlowTable::FlowTable(FlowTableConfig config, const SipKey& key)
    : _config(config), _key(key), _wheel(wheel_slots), _fragments(0, FragmentHash{key}) {
    // Slot values keep the top bit for aliases.
    _config.budget = std::clamp<std::uint32_t>(_config.budget, 1, alias_bit - 1);
    _flows.resize(_config.budget);
    _free.reserve(_config.budget);
    for (std::uint32_t i = _config.budget; i > 0; --i) {
        _free.push_back(i - 1);
    }
    // Up to two keys per flow (NAT flows), kept under half full.
    const std::size_t slots = std::bit_ceil(std::size_t{_config.budget} * 4);
    _slots.assign(slots, 0);
    _mask = slots - 1;
}

auto FlowTable::hash(const FlowKey& k) const noexcept -> std::uint64_t {
    std::array<std::byte, flow_key_bytes> b{};
    KeyWriter w{b};
    w.u16(k.nic);
    w.u8(static_cast<std::uint8_t>(k.family));
    w.u8(k.protocol);
    w.bytes(k.local);
    w.bytes(k.remote);
    w.u16(k.local_port);
    w.u16(k.remote_port);
    w.u8(static_cast<std::uint8_t>(k.kind));
    return siphash24(_key, b);
}

auto FlowTable::find_index(const FlowKey& key, std::uint64_t h) const -> std::uint32_t {
    for (std::size_t pos = h & _mask;; pos = (pos + 1) & _mask) {
        const std::uint32_t v = _slots[pos];
        if (v == 0) {
            return none;
        }
        const std::uint32_t i = (v & ~alias_bit) - 1;
        const Flow& f = _flows[i];
        if ((v & alias_bit) == 0 ? (f.hash == h && f.key == key)
                                 : (f.alias_hash == h && f.alias && *f.alias == key)) {
            return i;
        }
    }
}

auto FlowTable::slot_hash(std::uint32_t slot) const -> std::uint64_t {
    const Flow& f = _flows[(slot & ~alias_bit) - 1];
    return (slot & alias_bit) == 0 ? f.hash : f.alias_hash;
}

auto FlowTable::insert_slot(std::uint32_t value, std::uint64_t h) -> void {
    std::size_t pos = h & _mask;
    while (_slots[pos] != 0) {
        pos = (pos + 1) & _mask;
    }
    _slots[pos] = value;
}

auto FlowTable::erase_slot(std::uint32_t value, std::uint64_t h) -> void {
    // Remove from the index, shifting later probes back into the hole.
    std::size_t pos = h & _mask;
    while (_slots[pos] != value) {
        pos = (pos + 1) & _mask;
    }
    _slots[pos] = 0;
    for (std::size_t j = (pos + 1) & _mask; _slots[j] != 0; j = (j + 1) & _mask) {
        const std::size_t home = slot_hash(_slots[j]) & _mask;
        // The entry at j may fill the hole unless its home lies cyclically
        // in (pos, j].
        const bool stays = pos <= j ? (pos < home && home <= j) : (pos < home || home <= j);
        if (!stays) {
            _slots[pos] = _slots[j];
            _slots[j] = 0;
            pos = j;
        }
    }
}

auto FlowTable::info(const Flow& f) const -> FlowInfo {
    return FlowInfo{.key = f.key,
                    .state = f.state,
                    .initiated_inbound = f.initiated_inbound,
                    .expires = f.expires,
                    .alias = f.alias};
}

auto FlowTable::nic_state(std::uint16_t nic) -> NicState& {
    auto [it, fresh] = _nics.try_emplace(nic);
    if (fresh) {
        it->second.tracking.max_flows = _config.default_nic_flows;
    }
    return it->second;
}

auto FlowTable::set_nic(std::uint16_t nic, const NicTracking& tracking) -> void {
    nic_state(nic).tracking = tracking;
}

auto FlowTable::nic_tracking(std::uint16_t nic) const -> NicTracking {
    const auto it = _nics.find(nic);
    if (it != _nics.end()) {
        return it->second.tracking;
    }
    return NicTracking{.max_flows = _config.default_nic_flows};
}

auto FlowTable::nic_flows(std::uint16_t nic) const -> std::uint32_t {
    const auto it = _nics.find(nic);
    return it == _nics.end() ? 0 : it->second.count;
}

auto FlowTable::nic_evicted(std::uint16_t nic) const -> std::uint64_t {
    const auto it = _nics.find(nic);
    return it == _nics.end() ? 0 : it->second.evicted;
}

auto FlowTable::nic_fragments(std::uint16_t nic) const -> std::size_t {
    const auto it = _nic_fragment_lru.find(nic);
    return it == _nic_fragment_lru.end() ? 0 : it->second.size();
}

auto FlowTable::unlink(ListHead& list, std::uint32_t i, Links Flow::* links) -> void {
    Links& l = _flows[i].*links;
    if (l.prev == none) {
        list.head = l.next;
    } else {
        (_flows[l.prev].*links).next = l.next;
    }
    if (l.next == none) {
        list.tail = l.prev;
    } else {
        (_flows[l.next].*links).prev = l.prev;
    }
    l = Links{};
}

auto FlowTable::push_back(ListHead& list, std::uint32_t i, Links Flow::* links) -> void {
    Links& l = _flows[i].*links;
    l.prev = list.tail;
    l.next = none;
    if (list.tail == none) {
        list.head = i;
    } else {
        (_flows[list.tail].*links).next = i;
    }
    list.tail = i;
}

auto FlowTable::schedule(std::uint32_t i, Seconds expires) -> void {
    Flow& f = _flows[i];
    unlink(_wheel[f.expires % wheel_slots], i, &Flow::wheel);
    f.expires = expires;
    push_back(_wheel[f.expires % wheel_slots], i, &Flow::wheel);
}

auto FlowTable::timeout(const Flow& f) const -> Seconds {
    const auto it = _nics.find(f.key.nic);
    NicTracking t = it == _nics.end() ? NicTracking{} : it->second.tracking;
    if (f.key.kind == FlowKind::nat) {
        t.tcp_established = nat_tcp_established_timeout;
        t.udp = nat_udp_timeout;
        t.udp_stream = nat_udp_timeout;
    }
    switch (f.state) {
        case FlowState::tcp_syn:
            return tcp_syn_timeout;
        case FlowState::tcp_syn_ack:
            return tcp_syn_ack_timeout;
        case FlowState::tcp_established:
            return t.tcp_established;
        case FlowState::tcp_fin_one:
        case FlowState::tcp_fin_both:
            return tcp_fin_timeout;
        case FlowState::tcp_closed:
            return tcp_closed_timeout;
        case FlowState::unreplied:
        case FlowState::replied:
            return t.udp;
        case FlowState::stream:
            return t.udp_stream;
    }
    return tcp_closed_timeout;
}

auto FlowTable::set_state(std::uint32_t i, FlowState s) -> void {
    Flow& f = _flows[i];
    const bool was = embryonic(f.state);
    const bool now_embryonic = embryonic(s);
    f.state = s;
    if (was == now_embryonic) {
        return;
    }
    NicState& n = nic_state(f.key.nic);
    if (was) {
        unlink(n.embryonic, i, &Flow::by_age);
    } else {
        push_back(n.embryonic, i, &Flow::by_age);
    }
}

auto FlowTable::advance(Flow& f, std::uint32_t i, Direction d, std::uint8_t flags) -> void {
    const bool inbound = d == Direction::inbound;
    const bool from_initiator = f.initiated_inbound == inbound;
    if (f.key.protocol != pk::ipproto_tcp) {
        if (f.state == FlowState::unreplied && !from_initiator) {
            set_state(i, FlowState::replied);
        } else if (f.state == FlowState::replied && from_initiator && !is_icmp(f.key.protocol)) {
            set_state(i, FlowState::stream);
        }
        return;
    }
    const bool syn = (flags & pk::tcp_syn) != 0;
    const bool ack = (flags & pk::tcp_ack) != 0;
    const bool fin = (flags & pk::tcp_fin) != 0;
    if ((flags & pk::tcp_rst) != 0) {
        set_state(i, FlowState::tcp_closed);
        return;
    }
    if (syn && !ack && (f.state == FlowState::tcp_closed || f.state == FlowState::tcp_fin_both)) {
        f.initiated_inbound = inbound;  // a new connection on the same ports
        f.fin_from_initiator = false;
        set_state(i, FlowState::tcp_syn);
        return;
    }
    switch (f.state) {
        case FlowState::tcp_syn:
            if (syn && ack && !from_initiator) {
                set_state(i, FlowState::tcp_syn_ack);
            }
            break;
        case FlowState::tcp_syn_ack:
            if (!syn && ack && from_initiator) {
                if (fin) {
                    f.fin_from_initiator = true;
                    set_state(i, FlowState::tcp_fin_one);
                } else {
                    set_state(i, FlowState::tcp_established);
                }
            }
            break;
        case FlowState::tcp_established:
            if (fin) {
                f.fin_from_initiator = from_initiator;
                set_state(i, FlowState::tcp_fin_one);
            }
            break;
        case FlowState::tcp_fin_one:
            if (fin && from_initiator != f.fin_from_initiator) {
                set_state(i, FlowState::tcp_fin_both);
            }
            break;
        default:
            break;
    }
}

auto FlowTable::free_flow(std::uint32_t i) -> void {
    Flow& f = _flows[i];
    erase_slot(i + 1, f.hash);
    if (f.alias) {
        erase_slot((i + 1) | alias_bit, f.alias_hash);
    }
    unlink(_wheel[f.expires % wheel_slots], i, &Flow::wheel);
    NicState& n = nic_state(f.key.nic);
    unlink(n.all, i, &Flow::by_nic);
    if (embryonic(f.state)) {
        unlink(n.embryonic, i, &Flow::by_age);
    }
    --n.count;
    --_size;
    const std::optional<FlowKey> key = f.alias ? std::optional{f.key} : std::nullopt;
    const std::optional<FlowKey> alias = f.alias;
    f = Flow{};
    _free.push_back(i);
    if (alias && _alias_freed) {
        _alias_freed(*key, *alias);
    }
}

auto FlowTable::evict_oldest_embryonic(std::uint16_t nic) -> bool {
    NicState& n = nic_state(nic);
    if (n.embryonic.head == none) {
        return false;
    }
    ++n.evicted;
    free_flow(n.embryonic.head);
    return true;
}

auto FlowTable::track(const FlowKey& key, Direction d, std::uint8_t tcp_flags, Seconds now)
    -> bool {
    if (!_tick) {
        _tick = now;
    }
    const std::uint32_t i = find_index(key, hash(key));
    if (i == none) {
        return false;
    }
    Flow& f = _flows[i];
    if (f.expires <= now) {
        free_flow(i);
        return false;
    }
    advance(f, i, d, tcp_flags);
    schedule(i, now + timeout(f));
    return true;
}

auto FlowTable::contains(const FlowKey& key, Seconds now) const -> bool {
    const std::uint32_t i = find_index(key, hash(key));
    return i != none && _flows[i].expires > now;
}

auto FlowTable::find_info(const FlowKey& key, Seconds now) const -> std::optional<FlowInfo> {
    const std::uint32_t i = find_index(key, hash(key));
    if (i == none || _flows[i].expires <= now) {
        return std::nullopt;
    }
    return info(_flows[i]);
}

auto FlowTable::flows() const -> std::vector<FlowInfo> {
    std::vector<FlowInfo> out;
    for (const Flow& f : _flows) {
        if (f.in_use) {
            out.push_back(info(f));
        }
    }
    return out;
}

auto FlowTable::flush_if(const std::function<bool(const FlowInfo&)>& drop) -> std::size_t {
    std::size_t freed = 0;
    for (std::uint32_t i = 0; i < _flows.size(); ++i) {
        if (_flows[i].in_use && drop(info(_flows[i]))) {
            free_flow(i);
            ++freed;
        }
    }
    return freed;
}

auto FlowTable::open(const FlowKey& key, Direction d, std::uint8_t tcp_flags, Seconds now,
                     const FlowKey* alias) -> std::expected<void, OpenError> {
    if (!_tick) {
        _tick = now;
    }
    const std::uint64_t h = hash(key);
    if (const std::uint32_t old = find_index(key, h); old != none) {
        free_flow(old);  // an expired flow track() did not reach, or a misuse
    }
    const std::uint64_t ah = alias == nullptr ? 0 : hash(*alias);
    if (alias != nullptr) {
        if (const std::uint32_t old = find_index(*alias, ah); old != none) {
            free_flow(old);
        }
    }
    while (nic_state(key.nic).count >= nic_state(key.nic).tracking.max_flows) {
        if (!evict_oldest_embryonic(key.nic)) {
            return std::unexpected(OpenError::flow_limit);
        }
    }
    if (_size >= _config.budget && !evict_oldest_embryonic(key.nic)) {
        // The NIC holding the most flows among those with an embryonic
        // flow to give (lowest index on a tie, so the choice does not
        // depend on hash order): a NIC whose flows are all established
        // must not make every other NIC's new flows fail.
        std::optional<std::uint16_t> largest;
        std::uint32_t most = 0;
        for (const auto& [nic, state] : _nics) {
            if (state.embryonic.head == none) {
                continue;
            }
            if (!largest || state.count > most || (state.count == most && nic < *largest)) {
                largest = nic;
                most = state.count;
            }
        }
        if (!largest || !evict_oldest_embryonic(*largest)) {
            return std::unexpected(OpenError::flow_budget);
        }
    }
    const std::uint32_t i = _free.back();
    _free.pop_back();
    Flow& f = _flows[i];
    f = Flow{};
    f.key = key;
    f.hash = h;
    f.in_use = true;
    f.initiated_inbound = d == Direction::inbound;
    f.state = initial_state(key.protocol, tcp_flags);
    insert_slot(i + 1, h);
    if (alias != nullptr) {
        f.alias = *alias;
        f.alias_hash = ah;
        insert_slot((i + 1) | alias_bit, ah);
    }
    NicState& n = nic_state(key.nic);
    push_back(n.all, i, &Flow::by_nic);
    if (embryonic(f.state)) {
        push_back(n.embryonic, i, &Flow::by_age);
    }
    ++n.count;
    ++_size;
    f.expires = now + timeout(f);
    push_back(_wheel[f.expires % wheel_slots], i, &Flow::wheel);
    return {};
}

auto FlowTable::expire(Seconds now) -> std::size_t {
    if (!_tick) {
        _tick = now;
    }
    if (now >= *_tick + wheel_slots) {
        // Every slot is visited once in the last wheel_slots seconds,
        // which frees everything that expired since.
        _tick = now + 1 - static_cast<Seconds>(wheel_slots);
    }
    std::size_t expired = 0;
    std::size_t visits = 0;
    while (*_tick <= now) {
        const Seconds mark = *_tick + 1;
        ListHead& slot = _wheel[*_tick % wheel_slots];
        while (slot.head != none) {
            const std::uint32_t i = slot.head;
            Flow& f = _flows[i];
            if (f.swept == mark) {
                break;  // everything left was already seen this second
            }
            if (expired >= max_expired_per_poll || visits >= max_visits_per_poll) {
                return expired;
            }
            ++visits;
            if (f.expires <= now) {
                free_flow(i);
                ++expired;
            } else {
                f.swept = mark;  // a later round: to the back of its slot
                unlink(slot, i, &Flow::wheel);
                push_back(slot, i, &Flow::wheel);
            }
        }
        ++*_tick;
    }
    return expired;
}

auto FlowTable::erase_fragment(std::uint16_t nic, FragmentList::iterator it) -> void {
    _fragments.erase(it->key);
    _nic_fragment_lru[nic].erase(it);
}

auto FlowTable::drop_oldest_fragment(std::uint16_t nic) -> void {
    auto& list = _nic_fragment_lru[nic];
    if (!list.empty()) {
        erase_fragment(nic, list.begin());
    }
}

auto FlowTable::note_fragment(const FragmentKey& key, Seconds now) -> void {
    if (const auto it = _fragments.find(key); it != _fragments.end()) {
        it->second->expires = now + fragment_timeout;
        auto& list = _nic_fragment_lru[key.nic];
        list.splice(list.end(), list, it->second);
        return;
    }
    auto& list = _nic_fragment_lru[key.nic];
    while (!list.empty() && list.front().expires <= now) {
        erase_fragment(key.nic, list.begin());
    }
    if (_config.nic_fragments == 0 || _config.role_fragments == 0) {
        return;
    }
    if (list.size() >= _config.nic_fragments) {
        erase_fragment(key.nic, list.begin());
    } else if (_fragments.size() >= _config.role_fragments) {
        if (!list.empty()) {
            erase_fragment(key.nic, list.begin());
        } else {
            const auto largest = std::ranges::max_element(
                _nic_fragment_lru, {}, [](const auto& entry) { return entry.second.size(); });
            drop_oldest_fragment(largest->first);
        }
    }
    list.push_back(FragmentEntry{.key = key, .expires = now + fragment_timeout});
    _fragments.emplace(key, std::prev(list.end()));
}

auto FlowTable::fragment_known(const FragmentKey& key, Seconds now) -> bool {
    const auto it = _fragments.find(key);
    if (it == _fragments.end()) {
        return false;
    }
    if (it->second->expires <= now) {
        erase_fragment(key.nic, it->second);
        return false;
    }
    return true;
}

auto FlowTable::flush(std::uint16_t nic) -> void {
    if (const auto it = _nics.find(nic); it != _nics.end()) {
        while (it->second.all.head != none) {
            free_flow(it->second.all.head);
        }
    }
    if (const auto it = _nic_fragment_lru.find(nic); it != _nic_fragment_lru.end()) {
        for (const auto& e : it->second) {
            _fragments.erase(e.key);
        }
        _nic_fragment_lru.erase(it);
    }
}

auto FlowTable::remove_nic(std::uint16_t nic) -> void {
    flush(nic);
    _nics.erase(nic);
}

}  // namespace ak::oar::net::security
