// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/edge_table.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace ak::oar::net {

namespace {

using proto::EdgeEntry;
using proto::EdgeEntryKind;
using proto::EdgeOp;

auto ipv4_of(const proto::Ipv6Address& a) -> proto::Ipv4Address {
    return {a[0], a[1], a[2], a[3]};
}

template<std::size_t N>
auto hash_bytes(const SipKey& key, const std::array<std::byte, N>& b) -> std::size_t {
    return static_cast<std::size_t>(siphash24(key, b));
}

auto put_le32(std::span<std::byte> out, std::uint32_t v) -> void {
    for (std::size_t i = 0; i < 4; ++i) {
        out[i] = static_cast<std::byte>((v >> (8U * i)) & 0xFFU);
    }
}

auto is_ipv4(std::uint8_t family) -> bool {
    return family == proto::edge_family_ipv4;
}

}  // namespace

auto EdgeState::Hash::operator()(const EdgeAddress& k) const noexcept -> std::size_t {
    std::array<std::byte, 17> b{};
    b[0] = std::byte{k.family};
    std::ranges::copy(k.address, b.begin() + 1);
    return hash_bytes(key, b);
}

auto EdgeState::Hash::operator()(const PrivateKey& k) const noexcept -> std::size_t {
    std::array<std::byte, 8> b{};
    put_le32(b, k.vni);
    std::ranges::copy(k.address, b.begin() + 4);
    return hash_bytes(key, b);
}

auto EdgeState::Hash::operator()(const BlockKey& k) const noexcept -> std::size_t {
    std::array<std::byte, 6> b{};
    std::ranges::copy(k.address, b.begin());
    b[4] = static_cast<std::byte>(k.port & 0xFFU);
    b[5] = static_cast<std::byte>(k.port >> 8U);
    return hash_bytes(key, b);
}

auto EdgeState::Hash::operator()(const GatewayKey& k) const noexcept -> std::size_t {
    std::array<std::byte, 5> b{};
    put_le32(b, k.vni);
    b[4] = static_cast<std::byte>(k.kind);
    return hash_bytes(key, b);
}

EdgeState::EdgeState(std::size_t capacity, const SipKey& key)
    : _capacity(capacity),
      _addresses(0, Hash{key}),
      _privates(0, Hash{key}),
      _blocks(0, Hash{key}),
      _gateways(0, Hash{key}),
      _forwards(0, Hash{key}),
      _forward_blocks(0, Hash{key}) {}

auto EdgeState::size() const noexcept -> std::size_t {
    return _addresses.size() + _blocks.size() + _gateways.size() + _pools.size() +
           _forwards.size() + _forward_blocks.size();
}

auto EdgeState::apply(const EdgeEntry& e) -> bool {
    const bool put = e.op == EdgeOp::put;
    if (put) {
        ++_counters.puts;
    } else {
        ++_counters.removes;
    }
    bool present = false;
    bool accepted = true;
    switch (e.kind) {
        case EdgeEntryKind::pool: {
            const PoolKey key{.prefix = {.family = e.family, .address = e.public_address},
                              .length = e.length};
            present = _pools.contains(key);
            if (!put) {
                _pools.erase(key);
            } else if (present || !full_for_new_key()) {
                _pools.insert_or_assign(key, e);
            } else {
                accepted = false;
            }
            if (accepted) {
                rebuild_pools();
            }
            break;
        }
        case EdgeEntryKind::internet_gateway:
        case EdgeEntryKind::egress_only_gateway: {
            const GatewayKey key{.vni = e.vni, .kind = e.kind};
            present = _gateways.contains(key);
            if (!put) {
                _gateways.erase(key);
            } else if (present || !full_for_new_key()) {
                _gateways.insert_or_assign(key, e.id);
            } else {
                accepted = false;
            }
            break;
        }
        case EdgeEntryKind::address: {
            const EdgeAddress key{.family = e.family, .address = e.public_address};
            if (!put) {
                present = remove_address(key);
            } else {
                present = _addresses.contains(key);
                accepted = put_address(e);
            }
            break;
        }
        case EdgeEntryKind::forward: {
            const EdgeAddress key{.family = e.family, .address = e.public_address};
            present = _forwards.contains(key);
            if (!put) {
                _forwards.erase(key);
            } else if (present || !full_for_new_key()) {
                _forwards.insert_or_assign(key, e);
            } else {
                accepted = false;
            }
            break;
        }
        case EdgeEntryKind::nat_block:
        case EdgeEntryKind::forward_block: {
            auto& blocks = e.kind == EdgeEntryKind::nat_block ? _blocks : _forward_blocks;
            const BlockKey key{.address = ipv4_of(e.public_address), .port = e.port};
            present = blocks.contains(key);
            if (!put) {
                blocks.erase(key);
            } else if (present || !full_for_new_key()) {
                blocks.insert_or_assign(key, e);
            } else {
                accepted = false;
            }
            break;
        }
    }
    if (!put && !present) {
        ++_counters.removes_absent;
    }
    if (!accepted) {
        ++_counters.full_refused;
    }
    return accepted;
}

auto EdgeState::put_address(const EdgeEntry& e) -> bool {
    const EdgeAddress key{.family = e.family, .address = e.public_address};
    const auto existing = _addresses.find(key);
    if (existing == _addresses.end() && full_for_new_key()) {
        return false;
    }
    if (existing != _addresses.end()) {
        remove_address(key);  // drops its private index too
    }
    if (is_ipv4(e.family)) {
        // The edge translates 1:1: a private address in a VPC has one
        // public address. The controller disassociates before it
        // associates elsewhere (Requirement 7.5); if a put arrives that
        // breaks that anyway, the newest wins rather than leaving two
        // public addresses that both claim one private.
        const PrivateKey pk{.vni = e.vni, .address = ipv4_of(e.private_address)};
        if (const auto other = _privates.find(pk); other != _privates.end()) {
            ++_counters.private_replaced;
            const auto other_key = other->second;
            remove_address(other_key);
        }
        _privates.insert_or_assign(pk, key);
    }
    _addresses.insert_or_assign(key, e);
    return true;
}

auto EdgeState::remove_address(const EdgeAddress& key) -> bool {
    const auto it = _addresses.find(key);
    if (it == _addresses.end()) {
        return false;
    }
    if (is_ipv4(key.family)) {
        const PrivateKey pk{.vni = it->second.vni, .address = ipv4_of(it->second.private_address)};
        if (const auto p = _privates.find(pk); p != _privates.end() && p->second == key) {
            _privates.erase(p);
        }
    }
    _addresses.erase(it);
    return true;
}

auto EdgeState::rebuild_pools() -> void {
    _pools4 = RouteTrie{RouteTrie::ipv4_bits};
    _pools6 = RouteTrie{RouteTrie::ipv6_bits};
    for (const auto& [key, entry] : _pools) {
        auto& trie = is_ipv4(key.prefix.family) ? _pools4 : _pools6;
        trie.insert(key.prefix.address, key.length,
                    RouteTrie::Target{.local = true, .nic = geneve::nic_invalid});
    }
}

auto EdgeState::address(const EdgeAddress& public_address) const -> const EdgeEntry* {
    const auto it = _addresses.find(public_address);
    return it == _addresses.end() ? nullptr : &it->second;
}

auto EdgeState::by_private(std::uint32_t vni, const proto::Ipv4Address& private_address) const
    -> const EdgeEntry* {
    const auto it = _privates.find(PrivateKey{.vni = vni, .address = private_address});
    return it == _privates.end() ? nullptr : address(it->second);
}

auto EdgeState::block(const proto::Ipv4Address& public_address, std::uint16_t port) const
    -> const EdgeEntry* {
    if (port < proto::nat_first_port) {
        return nullptr;
    }
    const auto first = static_cast<std::uint16_t>(port - (port % proto::nat_block_ports));
    const auto it = _blocks.find(BlockKey{.address = public_address, .port = first});
    return it == _blocks.end() ? nullptr : &it->second;
}

auto EdgeState::gateway(std::uint32_t vni, EdgeEntryKind kind) const
    -> std::optional<std::uint64_t> {
    const auto it = _gateways.find(GatewayKey{.vni = vni, .kind = kind});
    if (it == _gateways.end()) {
        return std::nullopt;
    }
    return it->second;
}

auto EdgeState::in_pool(const EdgeAddress& address) const -> bool {
    if (is_ipv4(address.family)) {
        return _pools4.lookup(address.address).has_value();
    }
    return address.family == proto::edge_family_ipv6 && _pools6.lookup(address.address).has_value();
}

auto EdgeState::entries() const -> std::vector<EdgeEntry> {
    std::vector<EdgeEntry> out;
    out.reserve(size());
    for (const auto& [key, e] : _pools) {
        out.push_back(e);
    }
    std::vector<std::pair<GatewayKey, std::uint64_t>> gateways{_gateways.begin(), _gateways.end()};
    std::ranges::sort(gateways, [](const auto& a, const auto& b) {
        return std::pair{a.first.vni, a.first.kind} < std::pair{b.first.vni, b.first.kind};
    });
    for (const auto& [key, id] : gateways) {
        EdgeEntry e{};
        e.kind = key.kind;
        e.family = proto::edge_family_none;
        e.vni = key.vni;
        e.id = id;
        out.push_back(e);
    }
    std::vector<EdgeEntry> addresses;
    addresses.reserve(_addresses.size());
    for (const auto& [key, e] : _addresses) {
        addresses.push_back(e);
    }
    std::ranges::sort(addresses, [](const EdgeEntry& a, const EdgeEntry& b) {
        return std::pair{a.family, a.public_address} < std::pair{b.family, b.public_address};
    });
    out.insert(out.end(), addresses.begin(), addresses.end());
    std::vector<EdgeEntry> blocks;
    blocks.reserve(_blocks.size());
    for (const auto& [key, e] : _blocks) {
        blocks.push_back(e);
    }
    std::ranges::sort(blocks, [](const EdgeEntry& a, const EdgeEntry& b) {
        return std::pair{a.public_address, a.port} < std::pair{b.public_address, b.port};
    });
    out.insert(out.end(), blocks.begin(), blocks.end());
    std::vector<EdgeEntry> forwards;
    forwards.reserve(_forwards.size());
    for (const auto& [key, e] : _forwards) {
        forwards.push_back(e);
    }
    std::ranges::sort(forwards, [](const EdgeEntry& a, const EdgeEntry& b) {
        return std::pair{a.family, a.public_address} < std::pair{b.family, b.public_address};
    });
    out.insert(out.end(), forwards.begin(), forwards.end());
    std::vector<EdgeEntry> forward_blocks;
    forward_blocks.reserve(_forward_blocks.size());
    for (const auto& [key, e] : _forward_blocks) {
        forward_blocks.push_back(e);
    }
    std::ranges::sort(forward_blocks, [](const EdgeEntry& a, const EdgeEntry& b) {
        return std::pair{a.public_address, a.port} < std::pair{b.public_address, b.port};
    });
    out.insert(out.end(), forward_blocks.begin(), forward_blocks.end());
    return out;
}

auto EdgeState::forward(const EdgeAddress& public_address) const -> std::optional<std::uint32_t> {
    const auto it = _forwards.find(public_address);
    if (it == _forwards.end()) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(it->second.id);
}

auto EdgeState::forward_block(const proto::Ipv4Address& public_address, std::uint16_t port) const
    -> std::optional<std::uint32_t> {
    if (port < proto::nat_first_port) {
        return std::nullopt;
    }
    const auto first = static_cast<std::uint16_t>(port - (port % proto::nat_block_ports));
    const auto it = _forward_blocks.find(BlockKey{.address = public_address, .port = first});
    if (it == _forward_blocks.end()) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(it->second.id);
}

auto to_string(EdgeSubmit s) noexcept -> const char* {
    switch (s) {
        case EdgeSubmit::part_stored:
            return "part_stored";
        case EdgeSubmit::snapshot_ready:
            return "snapshot_ready";
        case EdgeSubmit::snapshot_stale:
            return "snapshot_stale";
        case EdgeSubmit::delta_queued:
            return "delta_queued";
        case EdgeSubmit::delta_replay:
            return "delta_replay";
        case EdgeSubmit::delta_held:
            return "delta_held";
        case EdgeSubmit::delta_dropped:
            return "delta_dropped";
    }
    return "unknown";
}

auto to_string(EdgeSubmitError e) noexcept -> const char* {
    switch (e) {
        case EdgeSubmitError::part_mismatch:
            return "part_mismatch";
        case EdgeSubmitError::over_capacity:
            return "over_capacity";
    }
    return "unknown";
}

EdgeTable::EdgeTable(std::size_t capacity, const SipKey& key)
    : _capacity(capacity), _key(key), _live(std::make_unique<EdgeState>(capacity, key)) {}

auto EdgeTable::submit(const proto::EdgeMapping& frame)
    -> std::expected<EdgeSubmit, EdgeSubmitError> {
    if (frame.kind == proto::EdgeMappingKind::snapshot) {
        return submit_part(frame);
    }
    return submit_delta(frame);
}

auto EdgeTable::submit_part(const proto::EdgeMapping& frame)
    -> std::expected<EdgeSubmit, EdgeSubmitError> {
    if (!_assembly || _assembly->snapshot_id != frame.snapshot_id) {
        // A new snapshot replaces one still being collected: the
        // controller only starts another when it gave up on the old one.
        _assembly = Assembly{.snapshot_id = frame.snapshot_id,
                             .part_count = frame.part_count,
                             .to_sequence = frame.to_sequence,
                             .entries = 0,
                             .parts = {},
                             .received = 0};
        _assembly->parts.resize(frame.part_count);
    }
    auto& a = *_assembly;
    if (a.part_count != frame.part_count || a.to_sequence != frame.to_sequence) {
        return std::unexpected(EdgeSubmitError::part_mismatch);
    }
    auto& slot = a.parts.at(frame.part);
    if (slot) {
        return EdgeSubmit::part_stored;  // a repeat
    }
    a.entries += frame.entries.size();
    if (a.entries > _capacity) {
        _assembly.reset();
        _overflow.store(true, std::memory_order_release);
        return std::unexpected(EdgeSubmitError::over_capacity);
    }
    slot = frame.entries;
    ++a.received;
    if (a.received < a.part_count) {
        return EdgeSubmit::part_stored;
    }

    const auto sequence = a.to_sequence;
    const auto snapshot_id = a.snapshot_id;
    if (sequence < _accepted) {
        _assembly.reset();
        return EdgeSubmit::snapshot_stale;
    }
    auto state = std::make_unique<EdgeState>(_capacity, _key);
    for (const auto& part : a.parts) {
        for (const auto& e : *part) {
            if (!state->apply(e)) {
                _assembly.reset();
                _overflow.store(true, std::memory_order_release);
                return std::unexpected(EdgeSubmitError::over_capacity);
            }
        }
    }
    _assembly.reset();
    std::scoped_lock lock{_mutex};
    _inbox.snapshot = std::move(state);
    _inbox.snapshot_sequence = sequence;
    _inbox.snapshot_id = snapshot_id;
    _inbox.deltas.clear();  // every queued delta ends at or below the snapshot
    _accepted = sequence;
    _gap.store(false, std::memory_order_release);
    release_held();
    return EdgeSubmit::snapshot_ready;
}

auto EdgeTable::submit_delta(const proto::EdgeMapping& frame) -> EdgeSubmit {
    if (frame.to_sequence <= _accepted) {
        return EdgeSubmit::delta_replay;
    }
    if (frame.from_sequence != _accepted + 1) {
        // Past the next sequence: hold it for the missing deltas. One that
        // overlaps the accepted sequence can never apply whole; drop it.
        _gap.store(true, std::memory_order_release);
        if (frame.from_sequence <= _accepted || _held.size() >= max_held_deltas) {
            return EdgeSubmit::delta_dropped;
        }
        _held.try_emplace(
            frame.from_sequence,
            Delta{.from = frame.from_sequence, .to = frame.to_sequence, .entries = frame.entries});
        return EdgeSubmit::delta_held;
    }
    std::scoped_lock lock{_mutex};
    _inbox.deltas.push_back(
        Delta{.from = frame.from_sequence, .to = frame.to_sequence, .entries = frame.entries});
    _accepted = frame.to_sequence;
    release_held();
    return EdgeSubmit::delta_queued;
}

auto EdgeTable::release_held() -> void {
    while (!_held.empty()) {
        auto first = _held.begin();
        if (first->second.to <= _accepted || first->first <= _accepted) {
            // Covered by what was accepted since (a replay), or overlapping it.
            _held.erase(first);
            continue;
        }
        if (first->first != _accepted + 1) {
            break;  // still a gap
        }
        _accepted = first->second.to;
        _inbox.deltas.push_back(std::move(first->second));
        _held.erase(first);
    }
    if (!_held.empty()) {
        _gap.store(true, std::memory_order_release);
    }
}

auto EdgeTable::poll() -> std::size_t {
    std::size_t applied = 0;
    {
        std::scoped_lock lock{_mutex};
        if (_inbox.snapshot) {
            _live = std::move(_inbox.snapshot);
            _pending.clear();
            applied += _live->size();
            ++_counters.snapshots_installed;
            _applied.store(_inbox.snapshot_sequence, std::memory_order_release);
            _snapshot_id.store(_inbox.snapshot_id, std::memory_order_release);
            _overflow.store(false, std::memory_order_release);
        }
        for (auto& d : _inbox.deltas) {
            _pending.push_back(std::move(d));
        }
        _inbox.deltas.clear();
    }
    std::size_t budget = max_apply_per_poll;
    bool first = true;
    while (!_pending.empty() && (first || _pending.front().entries.size() <= budget)) {
        first = false;
        auto& d = _pending.front();
        for (const auto& e : d.entries) {
            if (!_live->apply(e)) {
                ++_counters.full_refused;
                _overflow.store(true, std::memory_order_release);
            }
        }
        const auto n = d.entries.size();
        budget = n >= budget ? 0 : budget - n;
        applied += n;
        _counters.entries_applied += n;
        ++_counters.deltas_applied;
        _applied.store(d.to, std::memory_order_release);
        _pending.pop_front();
    }
    _entries.store(_live->size(), std::memory_order_release);
    return applied;
}

}  // namespace ak::oar::net
