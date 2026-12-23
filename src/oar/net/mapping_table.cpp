// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/mapping_table.hpp"

#include "oar/net/vni_state.hpp"

#include <algorithm>
#include <climits>
#include <functional>
#include <unordered_set>
#include <utility>

namespace ak::oar::net {

namespace {

constexpr std::byte group_bit{0x01};

struct MacHash {
    auto operator()(const MacAddress& mac) const noexcept -> std::size_t {
        std::uint64_t v = 0;
        for (const std::byte b : mac) {
            v = (v << CHAR_BIT) | std::to_integer<std::uint64_t>(b);
        }
        return std::hash<std::uint64_t>{}(v);
    }
};

template<typename A> auto all_zero(const A& a) noexcept -> bool {
    return std::ranges::all_of(a, [](std::byte b) { return b == std::byte{0}; });
}

auto validate(const MapUpdate& update, const MappingSnapshot& current)
    -> std::expected<void, MapUpdateError> {
    if (update.vni == 0 || update.vni > geneve::vni_max) {
        return std::unexpected(MapUpdateError::vni_out_of_range);
    }
    if (update.version <= current.version(update.vni)) {
        return std::unexpected(MapUpdateError::stale_version);
    }

    struct IdHash {
        auto operator()(geneve::NicId id) const noexcept -> std::size_t {
            return std::hash<std::uint64_t>{}(id.value);
        }
    };
    std::unordered_set<geneve::NicId, IdHash> ids;
    std::unordered_set<MacAddress, MacHash> macs;
    ids.reserve(update.entries.size());
    macs.reserve(update.entries.size());

    for (const MapEntry& e : update.entries) {
        if (e.nic_id == geneve::nic_invalid || e.nic_id == geneve::nic_broadcast) {
            return std::unexpected(MapUpdateError::invalid_nic_id);
        }
        if (!ids.insert(e.nic_id).second) {
            return std::unexpected(MapUpdateError::duplicate_nic_id);
        }
        if (const auto existing = current.lookup(e.nic_id);
            existing && existing->vni != update.vni) {
            return std::unexpected(MapUpdateError::nic_in_other_vni);
        }
        if (all_zero(e.mac) || (e.mac[0] & group_bit) == group_bit) {
            return std::unexpected(MapUpdateError::invalid_mac);
        }
        if (!macs.insert(e.mac).second) {
            return std::unexpected(MapUpdateError::duplicate_mac);
        }
        if (all_zero(e.owner_vtep)) {
            return std::unexpected(MapUpdateError::invalid_vtep);
        }
    }
    return {};
}

}  // namespace

auto to_string(MapUpdateError e) noexcept -> const char* {
    switch (e) {
        case MapUpdateError::vni_out_of_range:
            return "vni_out_of_range";
        case MapUpdateError::stale_version:
            return "stale_version";
        case MapUpdateError::invalid_nic_id:
            return "invalid_nic_id";
        case MapUpdateError::duplicate_nic_id:
            return "duplicate_nic_id";
        case MapUpdateError::nic_in_other_vni:
            return "nic_in_other_vni";
        case MapUpdateError::invalid_mac:
            return "invalid_mac";
        case MapUpdateError::duplicate_mac:
            return "duplicate_mac";
        case MapUpdateError::invalid_vtep:
            return "invalid_vtep";
    }
    return "unknown";
}

auto MappingSnapshot::lookup(geneve::NicId id) const -> std::optional<NicBinding> {
    if (const auto it = _frames->nics.find(id); it != _frames->nics.end()) {
        return it->second;
    }
    if (const NicBinding* const b = _stream_nics.find(id.value); b != nullptr) {
        return *b;
    }
    return std::nullopt;
}

auto MappingSnapshot::is_local(geneve::NicId id) const -> bool {
    const auto b = lookup(id);
    return b && b->owner_vtep == _local_vtep;
}

auto MappingSnapshot::find_by_mac(std::uint32_t vni, const MacAddress& mac) const
    -> std::optional<geneve::NicId> {
    if (const VniState* const s = stream(vni); s != nullptr) {
        const auto nic = s->find_by_mac(mac);
        return nic ? std::optional{geneve::NicId{*nic}} : std::nullopt;
    }
    for (const MapEntry& e : entries(vni)) {
        if (e.mac == mac) {
            return e.nic_id;
        }
    }
    return std::nullopt;
}

auto MappingSnapshot::version(std::uint32_t vni) const -> std::uint64_t {
    const auto it = _frames->vpcs.find(vni);
    return it == _frames->vpcs.end() ? 0 : it->second.version;
}

auto MappingSnapshot::entries(std::uint32_t vni) const -> std::span<const MapEntry> {
    const auto it = _frames->vpcs.find(vni);
    if (it == _frames->vpcs.end()) {
        return {};
    }
    return it->second.entries;
}

auto MappingSnapshot::stream(std::uint32_t vni) const -> const VniState* {
    const auto* const s = _streams.find(vni);
    return s == nullptr ? nullptr : s->get();
}

auto MappingSnapshot::stream_ptr(std::uint32_t vni) const -> std::shared_ptr<const VniState> {
    const auto* const s = _streams.find(vni);
    return s == nullptr ? nullptr : *s;
}

auto MappingSnapshot::for_each_stream_entry(std::uint32_t vni,
                                            const std::function<void(const MapEntry&)>& fn) const
    -> void {
    const VniState* const s = stream(vni);
    if (s == nullptr) {
        return;
    }
    s->for_each_nic([&fn](const StreamNic& n) {
        const NicBinding b = n.binding(0);
        fn(MapEntry{.nic_id = geneve::NicId{n.nic_id},
                    .mac = n.mac,
                    .owner_vtep = n.owner_vtep,
                    .source_dest_check = b.source_dest_check,
                    .subnet_id = n.subnet_id,
                    .security_groups_enforced = b.security_groups_enforced});
    });
}

auto MappingSnapshot::peer_vteps() const -> std::vector<Ipv6Address> {
    std::vector<Ipv6Address> peers;
    for (const auto& [vni, vpc] : _frames->vpcs) {
        const bool here = std::ranges::any_of(
            vpc.entries, [this](const MapEntry& e) { return e.owner_vtep == _local_vtep; });
        if (!here) {
            continue;
        }
        for (const MapEntry& e : vpc.entries) {
            if (e.owner_vtep != _local_vtep) {
                peers.push_back(e.owner_vtep);
            }
        }
    }
    // A stream VNI counts NICs per VTEP, so this walks VTEPs, not NICs.
    _streams.for_each([&](std::uint32_t /*vni*/, const std::shared_ptr<const VniState>& s) {
        if (s->vtep_nics(_local_vtep) == 0) {
            return;
        }
        s->for_each_vtep([&](const Ipv6Address& vtep, std::uint32_t /*count*/) {
            if (vtep != _local_vtep) {
                peers.push_back(vtep);
            }
        });
    });
    std::ranges::sort(peers);
    const auto dup = std::ranges::unique(peers);
    peers.erase(dup.begin(), dup.end());
    return peers;
}

auto MappingSnapshot::vni_count() const noexcept -> std::size_t {
    return static_cast<std::size_t>(std::ranges::count_if(
               _frames->vpcs, [](const auto& kv) { return !kv.second.entries.empty(); })) +
           _streams.size();
}

MappingTable::MappingTable(const Ipv6Address& local_vtep)
    : _current(std::make_shared<const MappingSnapshot>(local_vtep)) {}

auto MappingTable::snapshot() const -> std::shared_ptr<const MappingSnapshot> {
    return _current.load(std::memory_order_acquire);
}

auto MappingTable::apply(const MapUpdate& update) -> std::expected<std::uint64_t, MapUpdateError> {
    const std::scoped_lock lock(_writer);
    const auto current = _current.load(std::memory_order_acquire);
    if (auto ok = validate(update, *current); !ok) {
        return std::unexpected(ok.error());
    }

    auto next = std::make_shared<MappingSnapshot>(*current);
    auto frames = std::make_shared<MappingSnapshot::Frames>(*current->_frames);
    auto& vpc = frames->vpcs[update.vni];
    for (const MapEntry& old : vpc.entries) {
        frames->nics.erase(old.nic_id);
    }
    vpc.version = update.version;
    vpc.entries = update.entries;
    for (const MapEntry& e : update.entries) {
        frames->nics.emplace(
            e.nic_id, NicBinding{update.vni, e.mac, e.owner_vtep, e.source_dest_check, e.subnet_id,
                                 e.security_groups_enforced});
    }
    next->_frames = std::move(frames);

    _current.store(std::move(next), std::memory_order_release);
    return update.version;
}

auto MappingTable::check_stream(const VniState& next, std::span<const std::uint64_t> nics,
                                bool whole) const -> bool {
    const auto current = snapshot();
    const auto ok = [&](std::uint64_t id) {
        const auto b = current->lookup(geneve::NicId{id});
        return !b || b->vni == next.vni() || next.nic(id) == nullptr;
    };
    if (whole) {
        bool good = true;
        next.for_each_nic([&](const StreamNic& n) {
            good = good && ok(n.nic_id);
            return good;
        });
        return good;
    }
    return std::ranges::all_of(nics, ok);
}

auto MappingTable::publish_stream(std::uint32_t vni, std::shared_ptr<const VniState> next,
                                  std::span<const std::uint64_t> nics, bool whole) -> void {
    const std::scoped_lock lock(_writer);
    const auto current = _current.load(std::memory_order_acquire);
    auto snap = std::make_shared<MappingSnapshot>(*current);
    const auto previous = current->stream_ptr(vni);
    const auto put = [&](const StreamNic& n) { snap->_stream_nics.set(n.nic_id, n.binding(vni)); };
    if (whole || next == nullptr) {
        if (previous) {
            previous->for_each_nic(
                [&](const StreamNic& n) { static_cast<void>(snap->_stream_nics.erase(n.nic_id)); });
        }
        if (next) {
            next->for_each_nic(put);
        }
    } else {
        for (const std::uint64_t id : nics) {
            if (const StreamNic* const n = next->nic(id); n != nullptr) {
                put(*n);
            } else if (const NicBinding* const b = snap->_stream_nics.find(id);
                       b != nullptr && b->vni == vni) {
                snap->_stream_nics.erase(id);
            }
        }
    }
    if (next && whole) {
        // A frame VNI moving to its stream (task 8) loses its frame entries
        // in the same snapshot, so no reader sees both or neither. The
        // version stays, so only a newer MapUpdate can move it back.
        if (const auto it = current->_frames->vpcs.find(vni);
            it != current->_frames->vpcs.end() && !it->second.entries.empty()) {
            auto frames = std::make_shared<MappingSnapshot::Frames>(*current->_frames);
            auto& vpc = frames->vpcs.at(vni);
            for (const MapEntry& old : vpc.entries) {
                frames->nics.erase(old.nic_id);
            }
            vpc.entries.clear();
            snap->_frames = std::move(frames);
        }
    }
    if (next) {
        snap->_streams.set(vni, std::move(next));
    } else {
        snap->_streams.erase(vni);
    }
    _current.store(std::move(snap), std::memory_order_release);
}

auto MappingTable::lookup(geneve::NicId id) const -> std::optional<NicBinding> {
    return snapshot()->lookup(id);
}

auto MappingTable::is_local(geneve::NicId id) const -> bool {
    return snapshot()->is_local(id);
}

}  // namespace ak::oar::net
