// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The controller-pushed mapping table for one VTEP (.kiro/specs/
// oar-net-data-plane/ Requirements 2.5 and 8, design "MappingTable").
//
// Every binding comes from a helm `map_update`; nothing is learned from
// traffic. A map_update carries the complete NIC list of one VNI at a
// version: applying it replaces that VNI's entries, and an empty list
// removes the VNI. Updates are validated as a whole; a bad one is rejected
// and leaves the current snapshot untouched.
//
// Readers never lock. The table publishes an immutable Snapshot through an
// atomic shared_ptr, and an update builds a new Snapshot and swaps it in.
// The data path should take one snapshot() per packet and run every check
// against it, so a packet never sees half of one update and half of the
// next. MappingTable's own MappingView overrides load the current snapshot
// on each call; they are consistent per call, not across calls.
//
// is_local() means "owned by this VTEP": a NIC whose owner_vtep is the
// address this table was built with. In split placement every oar-net board
// is its own VTEP (Requirement 7.2), so ownership is exactly locality.
//
// Stream VNIs (.kiro/specs/fleet-scale-networking/ task 6). A VNI the
// controller describes as a VpcStream has no MapUpdate: StreamApplier
// builds its VniState, and publish_stream() puts that state in the next
// snapshot. The snapshot keeps every stream NIC in one PersistentMap and
// the frame VNIs behind a shared pointer, so publishing a delta of k NICs
// copies O(k log n) nodes rather than any table; a frame update copies the
// frame VNIs as before and shares the stream ones. NIC IDs stay
// region-unique across both kinds: check_stream() refuses a stream NIC
// that a frame VNI or another stream VNI holds, and apply() refuses the
// converse.
//
// A VNI moves between the kinds (task 8): a whole publish_stream()
// empties the VNI's frame entries in the same snapshot, keeping its
// version, and a MapUpdate after publish_stream(vni, nullptr) restores
// them.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <vector>

#include "oar/net/geneve.hpp"
#include "oar/net/persistent_map.hpp"
#include "oar/net/vtep_policy.hpp"

namespace ak::oar::net {

class VniState;

// One entry of a map_update: a NIC in the update's VNI.
struct MapEntry {
    geneve::NicId nic_id{};
    MacAddress mac{};
    Ipv6Address owner_vtep{};
    bool source_dest_check{true};  // false: may send and receive for others (Requirement 11.10)
    std::uint64_t subnet_id{0};    // MapUpdate v4; 0 = none (vpc-subnets-routing Requirement 2.6)
    bool security_groups_enforced{false};  // MapUpdate v4 bit 1 (vpc-security-groups Req. 6)
    friend auto operator==(const MapEntry&, const MapEntry&) -> bool = default;
};

// A decoded, signature-checked map_update for one VNI. The wire codec and
// signature check live with the controller protocol (src/proto/); this is
// what helm hands oar-net after them.
struct MapUpdate {
    std::uint32_t vni{0};
    std::uint64_t version{0};
    std::vector<MapEntry> entries;
};

enum class MapUpdateError : std::uint8_t {
    vni_out_of_range,  // 0, or wider than 24 bits
    stale_version,     // version <= the version already applied for this VNI
    invalid_nic_id,    // 0 or the broadcast ID
    duplicate_nic_id,  // the same NIC twice in one update
    nic_in_other_vni,  // NIC IDs are region-unique; it is mapped in another VNI
    invalid_mac,       // all-zero, or a group (multicast/broadcast) address
    duplicate_mac,     // two NICs with one MAC in the same VNI
    invalid_vtep,      // all-zero owner VTEP address
};

[[nodiscard]] auto to_string(MapUpdateError e) noexcept -> const char*;

// An immutable view of every VNI's mappings at one moment.
class MappingSnapshot final : public MappingView {
public:
    explicit MappingSnapshot(const Ipv6Address& local_vtep) : _local_vtep(local_vtep) {}

    [[nodiscard]] auto lookup(geneve::NicId id) const -> std::optional<NicBinding> override;
    [[nodiscard]] auto is_local(geneve::NicId id) const -> bool override;

    // The NIC holding `mac` in `vni`, if any (for the VSwitch and ARP/ND proxy).
    [[nodiscard]] auto find_by_mac(std::uint32_t vni, const MacAddress& mac) const
        -> std::optional<geneve::NicId>;
    // Version applied for `vni`; 0 if no update for it was ever applied.
    [[nodiscard]] auto version(std::uint32_t vni) const -> std::uint64_t;
    // Entries of `vni` in update order; empty if it has none (and for a
    // stream VNI, whose entries for_each_entry() walks).
    [[nodiscard]] auto entries(std::uint32_t vni) const -> std::span<const MapEntry>;
    // Calls fn(const MapEntry&) for every NIC of `vni`, frame or stream.
    template<class Fn> auto for_each_entry(std::uint32_t vni, Fn&& fn) const -> void {
        for (const MapEntry& e : entries(vni)) {
            fn(e);
        }
        for_each_stream_entry(vni, [&fn](const MapEntry& e) { fn(e); });
    }
    // The stream state of `vni`, or null for a frame VNI or none.
    [[nodiscard]] auto stream(std::uint32_t vni) const -> const VniState*;
    [[nodiscard]] auto stream_ptr(std::uint32_t vni) const -> std::shared_ptr<const VniState>;
    [[nodiscard]] auto stream_count() const noexcept -> std::size_t { return _streams.size(); }
    // The other VTEPs this VTEP exchanges traffic with: every owner VTEP,
    // other than this one, of a VNI that has at least one NIC of this VTEP.
    // Sorted, without duplicates. The Vtep keeps OAM keepalives running to
    // exactly these.
    [[nodiscard]] auto peer_vteps() const -> std::vector<Ipv6Address>;
    // Number of VNIs with at least one NIC.
    [[nodiscard]] auto vni_count() const noexcept -> std::size_t;
    [[nodiscard]] auto nic_count() const noexcept -> std::size_t {
        return _frames->nics.size() + _stream_nics.size();
    }
    [[nodiscard]] auto local_vtep() const noexcept -> const Ipv6Address& { return _local_vtep; }

private:
    friend class MappingTable;

    struct NicIdHash {
        auto operator()(geneve::NicId id) const noexcept -> std::size_t {
            return std::hash<std::uint64_t>{}(id.value);
        }
    };

    struct Vpc {
        std::uint64_t version{0};
        std::vector<MapEntry> entries;
    };
    struct Frames {
        // Every VNI that has ever had an update applied, including emptied
        // ones, so a replayed older update for a removed VNI is still refused.
        std::unordered_map<std::uint32_t, Vpc> vpcs;
        std::unordered_map<geneve::NicId, NicBinding, NicIdHash> nics;
    };

    auto for_each_stream_entry(std::uint32_t vni,
                               const std::function<void(const MapEntry&)>& fn) const -> void;

    Ipv6Address _local_vtep;
    std::shared_ptr<const Frames> _frames{std::make_shared<const Frames>()};
    PersistentMap<std::uint64_t, NicBinding> _stream_nics;  // every stream VNI's NICs
    PersistentMap<std::uint32_t, std::shared_ptr<const VniState>> _streams;
};

class MappingTable final : public MappingView {
public:
    explicit MappingTable(const Ipv6Address& local_vtep);

    // The current snapshot; never null. Hold it for the duration of one
    // packet's checks.
    [[nodiscard]] auto snapshot() const -> std::shared_ptr<const MappingSnapshot>;

    // Validates `update` against the current snapshot and, if it is good,
    // publishes a new snapshot with that VNI replaced. Returns the applied
    // version, which helm reports to the controller. Updates are serialized;
    // readers are never blocked.
    auto apply(const MapUpdate& update) -> std::expected<std::uint64_t, MapUpdateError>;

    // Whether `next` may replace stream VNI next.vni()'s state: none of the
    // NICs it holds (all of them when `whole`, else the NIC keys it
    // touched) is mapped in another VNI. Pure.
    [[nodiscard]] auto check_stream(const VniState& next, std::span<const std::uint64_t> nics,
                                    bool whole) const -> bool;
    // Publishes `next` as its VNI's stream state. `nics` are the NIC IDs
    // the change touched, or all of them are replaced when `whole` (a
    // snapshot), which also empties the VNI's MapUpdate entries (keeping
    // its version). Null `next` removes the VNI's stream state.
    auto publish_stream(std::uint32_t vni, std::shared_ptr<const VniState> next,
                        std::span<const std::uint64_t> nics, bool whole) -> void;

    [[nodiscard]] auto lookup(geneve::NicId id) const -> std::optional<NicBinding> override;
    [[nodiscard]] auto is_local(geneve::NicId id) const -> bool override;

private:
    std::mutex _writer;
    std::atomic<std::shared_ptr<const MappingSnapshot>> _current;
};

}  // namespace ak::oar::net
