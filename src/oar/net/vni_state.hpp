// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// VniState: one VNI's network state as a VpcStream describes it
// (.kiro/specs/fleet-scale-networking/ Requirements 4.2 and 5.2, design
// "VPC streams" and "Persistent tables", task 6).
//
// Every table is a PersistentMap, so a VniState is a value that copies in
// O(1): StreamApplier copies the published state, applies a delta's
// records to the copy, checks the result whole, and publishes the copy
// only if it passes. Readers holding the old state keep reading it.
//
// What is kept, and how:
//
//   - NIC bindings (type 1) by NIC ID, with a MAC index (a MAC held by
//     two NICs is refused at the end of a delta, not at the put, so a
//     delta may move a MAC between NICs in either order) and a count of
//     NICs per owner VTEP (peer_vteps without walking a million NICs).
//   - Guest addresses (types 2 and 3) by address, and each NIC's own
//     addresses, ascending, for the metadata service and for refusing the
//     removal of a NIC that still has addresses.
//   - Memberships (type 12) by NIC: the security engine reads a remote
//     packet's groups straight from here (security::MemberSource).
//   - Everything else (settings, subnets, tables, routes, gateways, NAT
//     blocks, groups, rules, tracking, group policies, member lists and
//     lookup interests) as the record bodies, by key. These are small
//     next to the NIC tables, and the VSwitch's compiled views of them
//     (VpcConfig, SecurityPolicy, group policies and lists) are rebuilt
//     from here when a delta touches their types.
//
// References. A record that names another (an address its NIC, a route
// its table, a NAT block its gateway, ...) counts a reference on it. At
// the end of a delta every touched record still present must name things
// that exist, of the right kind, and every touched record now absent must
// have no references left. A delta that breaks either is refused whole
// (Requirement 5.4): that is a controller bug, and half applying it would
// be worse. The kinds of reference:
//
//   record             names
//   NIC binding        its subnet (when non-zero)
//   IPv4/IPv6 address  its NIC
//   subnet             its route table
//   route              its table; a nic route its NIC; igw/eigw/nat
//                      routes a gateway of that kind
//   gateway (NAT)      its subnet
//   NAT port block     a NAT gateway, at an address index it has
//   SG rule            its group (not a peer group: those need not exist)
//   membership         its NIC and each group
//   tracking           its NIC
//   group policy       its subnet
//
// Lookup interests (type 16) name a NIC the role must hold in a lookup VNI
// (task 13); they reference nothing, since that NIC's binding may come
// from a lookup rather than the stream.
//
// The whole VpcConfig is checked by check_vpc_config whenever a delta
// touches types 4 to 9 (blocks, subnets inside them, exactly one main
// table, route counts and kinds), as a VpcConfig frame is.
//
// Not thread-safe to mutate; immutable once published.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "oar/net/persistent_map.hpp"
#include "oar/net/security_engine.hpp"
#include "oar/net/vswitch.hpp"
#include "oar/net/vtep_policy.hpp"
#include "proto/security_policy.hpp"
#include "proto/vpc_stream.hpp"

namespace ak::oar::net {

using Ipv4Bytes = std::array<std::byte, 4>;

// Why a whole delta (or snapshot) was refused.
enum class StreamRefusal : std::uint8_t {
    missing_reference,  // a record names something absent, or of the wrong kind
    still_referenced,   // a removed record is still named by another
    duplicate_mac,      // two NICs of the VNI share a MAC
    gateway_mac,        // a NIC holds the VPC's gateway MAC
    no_settings,        // a snapshot without its VPC settings record
    bad_config,         // the VpcConfig the records make fails check_vpc_config
    nic_in_other_vni,   // a NIC ID already mapped in another VNI (IDs are region-unique)
    over_budget,        // past a role-wide budget (task 9)
};

[[nodiscard]] auto to_string(StreamRefusal r) noexcept -> const char*;

// A NIC binding (type 1) as held.
struct StreamNic {
    std::uint64_t nic_id{0};
    std::uint64_t subnet_id{0};
    Ipv6Address owner_vtep{};
    MacAddress mac{};
    std::uint8_t flags{0};  // proto::map_entry_* bits

    [[nodiscard]] auto binding(std::uint32_t vni) const noexcept -> NicBinding {
        return {
            .vni = vni,
            .mac = mac,
            .owner_vtep = owner_vtep,
            .source_dest_check = (flags & proto::map_entry_no_source_dest_check) == 0,
            .subnet_id = subnet_id,
            .security_groups_enforced = (flags & proto::map_entry_security_groups_enforced) != 0};
    }
    friend auto operator==(const StreamNic&, const StreamNic&) -> bool = default;
};

// A NIC's own guest addresses, each family ascending.
struct NicAddresses {
    std::vector<Ipv4Bytes> ipv4;
    std::vector<Ipv6Address> ipv6;

    [[nodiscard]] auto empty() const noexcept -> bool { return ipv4.empty() && ipv6.empty(); }
    friend auto operator==(const NicAddresses&, const NicAddresses&) -> bool = default;
};

// One key a delta touched: the record type and its key bytes.
struct TouchedKey {
    proto::StreamRecordType type{proto::StreamRecordType::nic_binding};
    std::vector<std::byte> key;
    friend auto operator==(const TouchedKey&, const TouchedKey&) -> bool = default;
};

// The types a delta touched, as a bit per type (bit t for type t).
using TouchedTypes = std::uint32_t;
[[nodiscard]] constexpr auto touched_bit(proto::StreamRecordType t) noexcept -> TouchedTypes {
    return TouchedTypes{1} << static_cast<unsigned>(t);
}
inline constexpr TouchedTypes touched_config_types =
    touched_bit(proto::StreamRecordType::vpc_settings) |
    touched_bit(proto::StreamRecordType::subnet) |
    touched_bit(proto::StreamRecordType::route_table) |
    touched_bit(proto::StreamRecordType::route) | touched_bit(proto::StreamRecordType::gateway) |
    touched_bit(proto::StreamRecordType::nat_port_block);
inline constexpr TouchedTypes touched_security_types =
    touched_bit(proto::StreamRecordType::security_group) |
    touched_bit(proto::StreamRecordType::sg_rule) | touched_bit(proto::StreamRecordType::tracking);

class VniState final : public security::MemberSource {
public:
    VniState(std::uint32_t vni, std::uint32_t incarnation, bool lookup) noexcept
        : _vni(vni), _incarnation(incarnation), _lookup(lookup) {}

    [[nodiscard]] auto vni() const noexcept -> std::uint32_t { return _vni; }
    [[nodiscard]] auto incarnation() const noexcept -> std::uint32_t { return _incarnation; }
    [[nodiscard]] auto lookup() const noexcept -> bool { return _lookup; }
    // The stream sequence this state is consistent at.
    [[nodiscard]] auto sequence() const noexcept -> std::uint64_t { return _sequence; }
    auto set_sequence(std::uint64_t s) noexcept -> void { _sequence = s; }

    // Applies one record (already checked by the codec) without checking
    // its references; records what it touched. check() decides.
    auto apply(const proto::StreamRecord& r) -> void;
    // The checks above, for the keys apply() touched since the last
    // clear_touched(); `all` checks every record (a snapshot). Pure.
    [[nodiscard]] auto check(bool all) const -> std::expected<void, StreamRefusal>;
    [[nodiscard]] auto touched() const noexcept -> std::span<const TouchedKey> { return _touched; }
    [[nodiscard]] auto touched_types() const noexcept -> TouchedTypes { return _touched_types; }
    auto clear_touched() -> void {
        _touched.clear();
        _touched_types = 0;
    }

    // Lookups for the data path.
    [[nodiscard]] auto nic(std::uint64_t id) const -> const StreamNic* { return _nics.find(id); }
    [[nodiscard]] auto nic_count() const noexcept -> std::size_t { return _nics.size(); }
    // The NIC holding `mac`, if exactly one does.
    [[nodiscard]] auto find_by_mac(const MacAddress& mac) const -> std::optional<std::uint64_t>;
    [[nodiscard]] auto owner4(const Ipv4Bytes& a) const -> std::optional<std::uint64_t>;
    [[nodiscard]] auto owner6(const Ipv6Address& a) const -> std::optional<std::uint64_t>;
    [[nodiscard]] auto addresses(std::uint64_t nic) const -> const NicAddresses*;
    [[nodiscard]] auto address_count() const noexcept -> std::size_t {
        return _ipv4.size() + _ipv6.size();
    }
    // The groups of `nic`'s membership, ascending; empty without one.
    [[nodiscard]] auto groups(std::uint64_t nic) const -> std::span<const std::uint64_t>;
    [[nodiscard]] auto member_groups(std::uint64_t nic) const
        -> std::span<const std::uint64_t> override {
        return groups(nic);
    }
    // NICs per owner VTEP.
    [[nodiscard]] auto vtep_nics(const Ipv6Address& vtep) const -> std::uint32_t;
    template<class Fn> auto for_each_vtep(Fn&& fn) const -> void { _vteps.for_each(fn); }
    template<class Fn> auto for_each_nic(Fn&& fn) const -> void {
        _nics.for_each([&fn](std::uint64_t /*id*/, const StreamNic& n) { return fn(n); });
    }
    // A record's body by type and key bytes (types other than 1-3 and
    // 12), or null.
    [[nodiscard]] auto record(proto::StreamRecordType type, std::span<const std::byte> key) const
        -> const std::vector<std::byte>*;
    [[nodiscard]] auto record_count(proto::StreamRecordType type) const -> std::size_t;
    [[nodiscard]] auto has_settings() const -> bool;
    // The VPC's gateway MAC, from its settings.
    [[nodiscard]] auto gateway_mac() const -> std::optional<MacAddress>;

    // Every record as a put, in snapshot order (ascending type, then key):
    // for tests and the naive reference applier.
    [[nodiscard]] auto records() const -> std::vector<proto::StreamRecord>;

    // The VSwitch's compiled views. The VpcConfig carries only the NAT
    // blocks `server_id` owns; null without settings.
    [[nodiscard]] auto vpc_config(std::uint64_t server_id) const -> std::optional<VpcConfig>;
    // The security groups, their rules and the tracking settings; members
    // are left empty, since the engine reads them from groups().
    [[nodiscard]] auto security_policy() const -> std::shared_ptr<const proto::SecurityPolicy>;
    [[nodiscard]] auto group_policies() const -> std::vector<SubnetGroupPolicy>;
    [[nodiscard]] auto group_members() const -> GroupMembers;

private:
    // Kinds of reference (the table above).
    enum class Ref : std::uint8_t {
        nic,
        subnet,
        table,
        gateway,
        group
    };
    struct RefKey {
        Ref kind{Ref::nic};
        std::uint64_t id{0};
        friend auto operator==(const RefKey&, const RefKey&) -> bool = default;
    };
    struct RefHash {
        auto operator()(const RefKey& k) const noexcept -> std::uint64_t {
            return detail::splitmix64(k.id ^
                                      (std::uint64_t{static_cast<std::uint8_t>(k.kind)} << 59U));
        }
    };
    using Body = std::vector<std::byte>;
    using RecordMap = PersistentMap<Body, Body>;
    static constexpr std::size_t type_slots = 17;

    auto touch(proto::StreamRecordType t, std::span<const std::byte> key) -> void;
    auto ref(RefKey k, int delta) -> void;
    auto refs_of(proto::StreamRecordType t, std::span<const std::byte> body, int delta) -> void;
    auto apply_nic(const proto::StreamRecord& r) -> void;
    auto apply_address(const proto::StreamRecord& r) -> void;
    auto apply_membership(const proto::StreamRecord& r) -> void;
    auto apply_other(const proto::StreamRecord& r) -> void;
    [[nodiscard]] auto exists(RefKey k) const -> bool;
    [[nodiscard]] auto references(RefKey k) const -> std::uint32_t;
    [[nodiscard]] auto check_key(proto::StreamRecordType t, std::span<const std::byte> key) const
        -> std::expected<void, StreamRefusal>;
    [[nodiscard]] auto check_present(proto::StreamRecordType t,
                                     std::span<const std::byte> body) const
        -> std::expected<void, StreamRefusal>;
    [[nodiscard]] auto referent_of(proto::StreamRecordType t, std::span<const std::byte> key) const
        -> std::optional<RefKey>;
    [[nodiscard]] auto check_config() const -> std::expected<void, StreamRefusal>;

    std::uint32_t _vni;
    std::uint32_t _incarnation;
    bool _lookup;
    std::uint64_t _sequence{0};

    PersistentMap<std::uint64_t, StreamNic> _nics;
    PersistentMap<MacAddress, std::vector<std::uint64_t>> _macs;
    PersistentMap<Ipv6Address, std::uint32_t> _vteps;
    PersistentMap<Ipv4Bytes, std::uint64_t> _ipv4;
    PersistentMap<Ipv6Address, std::uint64_t> _ipv6;
    PersistentMap<std::uint64_t, NicAddresses> _nic_addresses;
    PersistentMap<std::uint64_t, std::vector<std::uint64_t>> _members;
    std::array<RecordMap, type_slots> _records{};
    PersistentMap<RefKey, std::uint32_t, RefHash> _refs;

    // Since the last clear_touched(); never published (a publish clears it).
    std::vector<TouchedKey> _touched;
    TouchedTypes _touched_types{0};
};

}  // namespace ak::oar::net
