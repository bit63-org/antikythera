// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/vni_state.hpp"

#include <algorithm>
#include <map>
#include <string>
#include <utility>

namespace ak::oar::net {

namespace {

using proto::StreamOp;
using proto::StreamRecordType;
using Type = StreamRecordType;

auto le64(std::span<const std::byte> b, std::size_t at) noexcept -> std::uint64_t {
    return proto::detail::stream_le64(b, at);
}
auto le32(std::span<const std::byte> b, std::size_t at) noexcept -> std::uint32_t {
    return proto::detail::stream_le32(b, at);
}
auto le16(std::span<const std::byte> b, std::size_t at) noexcept -> std::uint16_t {
    return proto::detail::stream_le16(b, at);
}
auto u8(std::span<const std::byte> b, std::size_t at) noexcept -> std::uint8_t {
    return proto::detail::stream_u8(b, at);
}
template<std::size_t N>
auto bytes_at(std::span<const std::byte> b, std::size_t at) noexcept -> std::array<std::byte, N> {
    std::array<std::byte, N> out{};
    std::copy_n(b.begin() + static_cast<std::ptrdiff_t>(at), N, out.begin());
    return out;
}
auto put_le64(std::vector<std::byte>& out, std::uint64_t v) -> void {
    for (unsigned i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::byte>((v >> (8U * i)) & 0xFFU));
    }
}

auto key_of(Type t, std::span<const std::byte> body) -> std::vector<std::byte> {
    const std::size_t n = proto::stream_key_size(t);
    return {body.begin(), body.begin() + static_cast<std::ptrdiff_t>(std::min(n, body.size()))};
}

auto parse_nic(std::span<const std::byte> b) -> StreamNic {
    return {.nic_id = le64(b, 0),
            .subnet_id = le64(b, 8),
            .owner_vtep = bytes_at<16>(b, 16),
            .mac = bytes_at<6>(b, 32),
            .flags = u8(b, 38)};
}

auto encode_nic(const StreamNic& n) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(proto::stream_nic_binding_size);
    put_le64(out, n.nic_id);
    put_le64(out, n.subnet_id);
    out.insert(out.end(), n.owner_vtep.begin(), n.owner_vtep.end());
    out.insert(out.end(), n.mac.begin(), n.mac.end());
    out.push_back(static_cast<std::byte>(n.flags));
    out.push_back(std::byte{0});
    return out;
}

template<class A> auto insert_sorted(std::vector<A>& v, const A& a) -> void {
    const auto it = std::ranges::lower_bound(v, a);
    if (it == v.end() || *it != a) {
        v.insert(it, a);
    }
}
template<class A> auto erase_sorted(std::vector<A>& v, const A& a) -> void {
    const auto it = std::ranges::lower_bound(v, a);
    if (it != v.end() && *it == a) {
        v.erase(it);
    }
}

auto gateway_kind_of_route(std::uint8_t route_kind) -> std::optional<proto::StreamGatewayKind> {
    switch (static_cast<proto::StreamRouteKind>(route_kind)) {
        case proto::StreamRouteKind::igw:
            return proto::StreamGatewayKind::igw;
        case proto::StreamRouteKind::eigw:
            return proto::StreamGatewayKind::eigw;
        case proto::StreamRouteKind::nat:
            return proto::StreamGatewayKind::nat;
        default:
            return std::nullopt;
    }
}

auto security_rule(std::span<const std::byte> r) -> proto::SecurityRule {
    return {.protocol = u8(r, 0),
            .flags = u8(r, 1),
            .family = u8(r, 2),
            .length = u8(r, 3),
            .from = le16(r, 4),
            .to = le16(r, 6),
            .peer = bytes_at<16>(r, 16)};
}

}  // namespace

auto to_string(StreamRefusal r) noexcept -> const char* {
    switch (r) {
        case StreamRefusal::missing_reference:
            return "missing_reference";
        case StreamRefusal::still_referenced:
            return "still_referenced";
        case StreamRefusal::duplicate_mac:
            return "duplicate_mac";
        case StreamRefusal::gateway_mac:
            return "gateway_mac";
        case StreamRefusal::no_settings:
            return "no_settings";
        case StreamRefusal::bad_config:
            return "bad_config";
        case StreamRefusal::nic_in_other_vni:
            return "nic_in_other_vni";
        case StreamRefusal::over_budget:
            return "over_budget";
    }
    return "unknown";
}

auto VniState::touch(Type t, std::span<const std::byte> key) -> void {
    _touched.push_back({.type = t, .key = {key.begin(), key.end()}});
    _touched_types |= touched_bit(t);
}

auto VniState::ref(RefKey k, int delta) -> void {
    const std::uint32_t* const held = _refs.find(k);
    const std::uint32_t now = held == nullptr ? 0 : *held;
    if (delta > 0) {
        _refs.set(k, now + 1);
    } else if (now <= 1) {
        _refs.erase(k);
    } else {
        _refs.set(k, now - 1);
    }
}

// The references a record body makes (the table in the header), each
// counted `delta` (+1 put, -1 removed or replaced).
auto VniState::refs_of(Type t, std::span<const std::byte> b, int delta) -> void {
    switch (t) {
        case Type::nic_binding:
            if (const auto subnet = le64(b, 8); subnet != 0) {
                ref({Ref::subnet, subnet}, delta);
            }
            return;
        case Type::ipv4_address:
            ref({Ref::nic, le64(b, 4)}, delta);
            return;
        case Type::ipv6_address:
            ref({Ref::nic, le64(b, 16)}, delta);
            return;
        case Type::subnet:
            ref({Ref::table, le16(b, 12)}, delta);
            return;
        case Type::route: {
            ref({Ref::table, le16(b, 0)}, delta);
            const auto kind = static_cast<proto::StreamRouteKind>(u8(b, 20));
            if (kind == proto::StreamRouteKind::nic) {
                ref({Ref::nic, le64(b, 24)}, delta);
            } else if (kind != proto::StreamRouteKind::local) {
                ref({Ref::gateway, le64(b, 24)}, delta);
            }
            return;
        }
        case Type::gateway:
            if (const auto subnet = le64(b, 8); subnet != 0) {
                ref({Ref::subnet, subnet}, delta);
            }
            return;
        case Type::nat_port_block:
            ref({Ref::gateway, le64(b, 0)}, delta);
            return;
        case Type::sg_rule:
            ref({Ref::group, le64(b, 0)}, delta);
            return;
        case Type::membership: {
            ref({Ref::nic, le64(b, 0)}, delta);
            const std::size_t count = u8(b, 8);
            for (std::size_t i = 0; i < count; ++i) {
                ref({Ref::group, le64(b, proto::stream_membership_fixed_size + (8 * i))}, delta);
            }
            return;
        }
        case Type::tracking:
            ref({Ref::nic, le64(b, 0)}, delta);
            return;
        case Type::group_policy:
            ref({Ref::subnet, le64(b, 0)}, delta);
            return;
        case Type::vpc_settings:
        case Type::route_table:
        case Type::security_group:
        case Type::group_member_list:
        case Type::lookup_interest:
            return;
    }
}

auto VniState::apply(const proto::StreamRecord& r) -> void {
    switch (r.type) {
        case Type::nic_binding:
            apply_nic(r);
            return;
        case Type::ipv4_address:
        case Type::ipv6_address:
            apply_address(r);
            return;
        case Type::membership:
            apply_membership(r);
            return;
        default:
            apply_other(r);
            return;
    }
}

auto VniState::apply_nic(const proto::StreamRecord& r) -> void {
    const std::uint64_t id = le64(r.body, 0);
    touch(r.type, std::span{r.body}.first(8));
    if (const StreamNic* const old = _nics.find(id); old != nullptr) {
        const StreamNic was = *old;
        refs_of(Type::nic_binding, encode_nic(was), -1);
        if (const auto* list = _macs.find(was.mac); list != nullptr) {
            auto next = *list;
            erase_sorted(next, id);
            if (next.empty()) {
                _macs.erase(was.mac);
            } else {
                _macs.set(was.mac, std::move(next));
            }
        }
        if (const auto* n = _vteps.find(was.owner_vtep); n != nullptr && *n > 1) {
            _vteps.set(was.owner_vtep, *n - 1);
        } else {
            _vteps.erase(was.owner_vtep);
        }
        _nics.erase(id);
    }
    if (r.op == StreamOp::remove) {
        return;
    }
    const StreamNic n = parse_nic(r.body);
    refs_of(Type::nic_binding, r.body, +1);
    auto list = _macs.find(n.mac) == nullptr ? std::vector<std::uint64_t>{} : *_macs.find(n.mac);
    insert_sorted(list, id);
    _macs.set(n.mac, std::move(list));
    const auto* count = _vteps.find(n.owner_vtep);
    _vteps.set(n.owner_vtep, count == nullptr ? 1 : *count + 1);
    _nics.set(id, n);
}

auto VniState::apply_address(const proto::StreamRecord& r) -> void {
    const bool v6 = r.type == Type::ipv6_address;
    touch(r.type, std::span{r.body}.first(v6 ? 16 : 4));
    const auto drop_from = [this, v6](std::uint64_t nic, std::span<const std::byte> addr) {
        const NicAddresses* const held = _nic_addresses.find(nic);
        if (held == nullptr) {
            return;
        }
        NicAddresses next = *held;
        if (v6) {
            erase_sorted(next.ipv6, bytes_at<16>(addr, 0));
        } else {
            erase_sorted(next.ipv4, bytes_at<4>(addr, 0));
        }
        if (next.empty()) {
            _nic_addresses.erase(nic);
        } else {
            _nic_addresses.set(nic, std::move(next));
        }
    };
    // The previous owner, if any, loses the address (a put may move it).
    std::optional<std::uint64_t> old;
    if (v6) {
        if (const auto* o = _ipv6.find(bytes_at<16>(r.body, 0)); o != nullptr) {
            old = *o;
        }
    } else if (const auto* o = _ipv4.find(bytes_at<4>(r.body, 0)); o != nullptr) {
        old = *o;
    }
    if (old) {
        drop_from(*old, r.body);
        ref({Ref::nic, *old}, -1);
        if (v6) {
            _ipv6.erase(bytes_at<16>(r.body, 0));
        } else {
            _ipv4.erase(bytes_at<4>(r.body, 0));
        }
    }
    if (r.op == StreamOp::remove) {
        return;
    }
    const std::uint64_t nic = le64(r.body, v6 ? 16 : 4);
    ref({Ref::nic, nic}, +1);
    NicAddresses next =
        _nic_addresses.find(nic) == nullptr ? NicAddresses{} : *_nic_addresses.find(nic);
    if (v6) {
        const auto a = bytes_at<16>(r.body, 0);
        _ipv6.set(a, nic);
        insert_sorted(next.ipv6, a);
    } else {
        const auto a = bytes_at<4>(r.body, 0);
        _ipv4.set(a, nic);
        insert_sorted(next.ipv4, a);
    }
    _nic_addresses.set(nic, std::move(next));
}

auto VniState::apply_membership(const proto::StreamRecord& r) -> void {
    const std::uint64_t nic = le64(r.body, 0);
    touch(r.type, std::span{r.body}.first(8));
    if (const auto* old = _members.find(nic); old != nullptr) {
        ref({Ref::nic, nic}, -1);
        for (const std::uint64_t g : *old) {
            ref({Ref::group, g}, -1);
        }
        _members.erase(nic);
    }
    if (r.op == StreamOp::remove) {
        return;
    }
    refs_of(Type::membership, r.body, +1);
    std::vector<std::uint64_t> groups;
    const std::size_t count = u8(r.body, 8);
    groups.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        groups.push_back(le64(r.body, proto::stream_membership_fixed_size + (8 * i)));
    }
    _members.set(nic, std::move(groups));
}

auto VniState::apply_other(const proto::StreamRecord& r) -> void {
    auto key = key_of(r.type, r.body);
    touch(r.type, key);
    RecordMap& map = _records.at(static_cast<std::size_t>(r.type));
    if (const Body* const old = map.find(key); old != nullptr) {
        refs_of(r.type, *old, -1);
        if (r.op == StreamOp::remove) {
            map.erase(key);
            return;
        }
    } else if (r.op == StreamOp::remove) {
        return;
    }
    refs_of(r.type, r.body, +1);
    map.set(key, r.body);
}

auto VniState::exists(RefKey k) const -> bool {
    std::vector<std::byte> key;
    switch (k.kind) {
        case Ref::nic:
            return _nics.contains(k.id);
        case Ref::subnet:
            put_le64(key, k.id);
            return _records.at(static_cast<std::size_t>(Type::subnet)).contains(key);
        case Ref::table:
            key = {static_cast<std::byte>(k.id & 0xFFU),
                   static_cast<std::byte>((k.id >> 8U) & 0xFFU)};
            return _records.at(static_cast<std::size_t>(Type::route_table)).contains(key);
        case Ref::gateway:
            put_le64(key, k.id);
            return _records.at(static_cast<std::size_t>(Type::gateway)).contains(key);
        case Ref::group:
            put_le64(key, k.id);
            return _records.at(static_cast<std::size_t>(Type::security_group)).contains(key);
    }
    return false;
}

auto VniState::references(RefKey k) const -> std::uint32_t {
    const std::uint32_t* const n = _refs.find(k);
    return n == nullptr ? 0 : *n;
}

auto VniState::referent_of(Type t, std::span<const std::byte> key) const -> std::optional<RefKey> {
    switch (t) {
        case Type::nic_binding:
            return RefKey{Ref::nic, le64(key, 0)};
        case Type::subnet:
            return RefKey{Ref::subnet, le64(key, 0)};
        case Type::route_table:
            return RefKey{Ref::table, le16(key, 0)};
        case Type::gateway:
            return RefKey{Ref::gateway, le64(key, 0)};
        case Type::security_group:
            return RefKey{Ref::group, le64(key, 0)};
        default:
            return std::nullopt;
    }
}

auto VniState::record(Type type, std::span<const std::byte> key) const
    -> const std::vector<std::byte>* {
    const auto slot = static_cast<std::size_t>(type);
    if (slot >= type_slots) {
        return nullptr;
    }
    return _records.at(slot).find(Body{key.begin(), key.end()});
}

auto VniState::record_count(Type type) const -> std::size_t {
    switch (type) {
        case Type::nic_binding:
            return _nics.size();
        case Type::ipv4_address:
            return _ipv4.size();
        case Type::ipv6_address:
            return _ipv6.size();
        case Type::membership:
            return _members.size();
        default: {
            const auto slot = static_cast<std::size_t>(type);
            return slot < type_slots ? _records.at(slot).size() : 0;
        }
    }
}

auto VniState::has_settings() const -> bool {
    return !_records.at(static_cast<std::size_t>(Type::vpc_settings)).empty();
}

// A present record's own references, and kinds where it names a gateway.
auto VniState::check_present(Type t, std::span<const std::byte> b) const
    -> std::expected<void, StreamRefusal> {
    const auto need = [this](RefKey k) -> bool { return exists(k); };
    const auto missing = std::unexpected(StreamRefusal::missing_reference);
    switch (t) {
        case Type::nic_binding: {
            const auto subnet = le64(b, 8);
            if (subnet != 0 && !need({Ref::subnet, subnet})) {
                return missing;
            }
            const auto mac = bytes_at<6>(b, 32);
            const auto* list = _macs.find(mac);
            if (list != nullptr && list->size() > 1) {
                return std::unexpected(StreamRefusal::duplicate_mac);
            }
            if (const auto gw = gateway_mac(); gw && *gw == mac) {
                return std::unexpected(StreamRefusal::gateway_mac);
            }
            return {};
        }
        case Type::ipv4_address:
            return need({Ref::nic, le64(b, 4)}) ? std::expected<void, StreamRefusal>{} : missing;
        case Type::ipv6_address:
            return need({Ref::nic, le64(b, 16)}) ? std::expected<void, StreamRefusal>{} : missing;
        case Type::subnet:
            return need({Ref::table, le16(b, 12)}) ? std::expected<void, StreamRefusal>{} : missing;
        case Type::route: {
            if (!need({Ref::table, le16(b, 0)})) {
                return missing;
            }
            const auto kind = u8(b, 20);
            const auto target = le64(b, 24);
            if (static_cast<proto::StreamRouteKind>(kind) == proto::StreamRouteKind::nic) {
                return need({Ref::nic, target}) ? std::expected<void, StreamRefusal>{} : missing;
            }
            if (const auto gk = gateway_kind_of_route(kind); gk) {
                std::vector<std::byte> key;
                put_le64(key, target);
                const Body* const g =
                    _records.at(static_cast<std::size_t>(Type::gateway)).find(key);
                if (g == nullptr || u8(*g, 16) != static_cast<std::uint8_t>(*gk)) {
                    return missing;
                }
            }
            return {};
        }
        case Type::gateway: {
            const auto subnet = le64(b, 8);
            if (subnet != 0 && !need({Ref::subnet, subnet})) {
                return missing;
            }
            // Routes and NAT blocks naming it must still fit its kind and
            // address count.
            const auto id = le64(b, 0);
            const auto kind = u8(b, 16);
            const auto count = u8(b, 17);
            bool ok = true;
            _records.at(static_cast<std::size_t>(Type::route))
                .for_each([&](const Body& /*k*/, const Body& route) {
                    const auto gk = gateway_kind_of_route(u8(route, 20));
                    if (gk && le64(route, 24) == id && static_cast<std::uint8_t>(*gk) != kind) {
                        ok = false;
                    }
                    return ok;
                });
            _records.at(static_cast<std::size_t>(Type::nat_port_block))
                .for_each([&](const Body& /*k*/, const Body& block) {
                    if (le64(block, 0) == id &&
                        (kind != static_cast<std::uint8_t>(proto::StreamGatewayKind::nat) ||
                         u8(block, 8) >= count)) {
                        ok = false;
                    }
                    return ok;
                });
            return ok ? std::expected<void, StreamRefusal>{} : missing;
        }
        case Type::nat_port_block: {
            std::vector<std::byte> key;
            put_le64(key, le64(b, 0));
            const Body* const g = _records.at(static_cast<std::size_t>(Type::gateway)).find(key);
            if (g == nullptr ||
                u8(*g, 16) != static_cast<std::uint8_t>(proto::StreamGatewayKind::nat) ||
                u8(b, 8) >= u8(*g, 17)) {
                return missing;
            }
            return {};
        }
        case Type::sg_rule:
            return need({Ref::group, le64(b, 0)}) ? std::expected<void, StreamRefusal>{} : missing;
        case Type::tracking:
            return need({Ref::nic, le64(b, 0)}) ? std::expected<void, StreamRefusal>{} : missing;
        case Type::group_policy:
            return need({Ref::subnet, le64(b, 0)}) ? std::expected<void, StreamRefusal>{} : missing;
        case Type::vpc_settings:
            // A new gateway MAC must not be any NIC's (Requirement 4.5).
            return _macs.find(bytes_at<6>(b, 0)) == nullptr
                       ? std::expected<void, StreamRefusal>{}
                       : std::unexpected(StreamRefusal::gateway_mac);
        case Type::membership:
        case Type::route_table:
        case Type::security_group:
        case Type::group_member_list:
        case Type::lookup_interest:
            return {};
    }
    return {};
}

auto VniState::check_key(Type t, std::span<const std::byte> key) const
    -> std::expected<void, StreamRefusal> {
    switch (t) {
        case Type::nic_binding: {
            const StreamNic* const n = _nics.find(le64(key, 0));
            if (n == nullptr) {
                break;
            }
            return check_present(t, encode_nic(*n));
        }
        case Type::ipv4_address:
            if (const auto* nic = _ipv4.find(bytes_at<4>(key, 0)); nic != nullptr) {
                return exists({Ref::nic, *nic}) ? std::expected<void, StreamRefusal>{}
                                                : std::unexpected(StreamRefusal::missing_reference);
            }
            return {};
        case Type::ipv6_address:
            if (const auto* nic = _ipv6.find(bytes_at<16>(key, 0)); nic != nullptr) {
                return exists({Ref::nic, *nic}) ? std::expected<void, StreamRefusal>{}
                                                : std::unexpected(StreamRefusal::missing_reference);
            }
            return {};
        case Type::membership: {
            const auto nic = le64(key, 0);
            const auto* groups = _members.find(nic);
            if (groups == nullptr) {
                return {};
            }
            if (!exists({Ref::nic, nic}) || !std::ranges::all_of(*groups, [this](std::uint64_t g) {
                    return exists({Ref::group, g});
                })) {
                return std::unexpected(StreamRefusal::missing_reference);
            }
            return {};
        }
        default:
            if (const Body* const body = record(t, key); body != nullptr) {
                return check_present(t, *body);
            }
            break;
    }
    // Absent now: nothing may still name it.
    if (const auto referent = referent_of(t, key); referent && references(*referent) != 0) {
        return std::unexpected(StreamRefusal::still_referenced);
    }
    return {};
}

auto VniState::check_config() const -> std::expected<void, StreamRefusal> {
    if (!has_settings()) {
        return std::unexpected(StreamRefusal::no_settings);
    }
    const auto config = vpc_config(0);
    if (!config || !check_vpc_config(*config)) {
        return std::unexpected(StreamRefusal::bad_config);
    }
    return {};
}

auto VniState::check(bool all) const -> std::expected<void, StreamRefusal> {
    if (all) {
        for (const proto::StreamRecord& r : records()) {
            if (auto ok = check_key(r.type, key_of(r.type, r.body)); !ok) {
                return ok;
            }
        }
        return check_config();
    }
    for (const TouchedKey& k : _touched) {
        if (auto ok = check_key(k.type, k.key); !ok) {
            return ok;
        }
    }
    if ((_touched_types & touched_config_types) != 0) {
        return check_config();
    }
    return {};
}

auto VniState::find_by_mac(const MacAddress& mac) const -> std::optional<std::uint64_t> {
    const auto* list = _macs.find(mac);
    if (list == nullptr || list->size() != 1) {
        return std::nullopt;
    }
    return list->front();
}

auto VniState::owner4(const Ipv4Bytes& a) const -> std::optional<std::uint64_t> {
    const auto* n = _ipv4.find(a);
    return n == nullptr ? std::nullopt : std::optional{*n};
}

auto VniState::owner6(const Ipv6Address& a) const -> std::optional<std::uint64_t> {
    const auto* n = _ipv6.find(a);
    return n == nullptr ? std::nullopt : std::optional{*n};
}

auto VniState::addresses(std::uint64_t nic) const -> const NicAddresses* {
    return _nic_addresses.find(nic);
}

auto VniState::groups(std::uint64_t nic) const -> std::span<const std::uint64_t> {
    const auto* g = _members.find(nic);
    return g == nullptr ? std::span<const std::uint64_t>{} : std::span<const std::uint64_t>{*g};
}

auto VniState::vtep_nics(const Ipv6Address& vtep) const -> std::uint32_t {
    const auto* n = _vteps.find(vtep);
    return n == nullptr ? 0 : *n;
}

auto VniState::records() const -> std::vector<proto::StreamRecord> {
    std::vector<proto::StreamRecord> out;
    const auto add = [&out](Type t, std::vector<std::byte> body) {
        out.push_back({.type = t, .op = StreamOp::put, .body = std::move(body)});
    };
    _nics.for_each(
        [&](std::uint64_t /*id*/, const StreamNic& n) { add(Type::nic_binding, encode_nic(n)); });
    _ipv4.for_each([&](const Ipv4Bytes& a, std::uint64_t nic) {
        std::vector<std::byte> b{a.begin(), a.end()};
        put_le64(b, nic);
        add(Type::ipv4_address, std::move(b));
    });
    _ipv6.for_each([&](const Ipv6Address& a, std::uint64_t nic) {
        std::vector<std::byte> b{a.begin(), a.end()};
        put_le64(b, nic);
        add(Type::ipv6_address, std::move(b));
    });
    _members.for_each([&](std::uint64_t nic, const std::vector<std::uint64_t>& groups) {
        std::vector<std::byte> b;
        put_le64(b, nic);
        b.push_back(static_cast<std::byte>(groups.size()));
        b.resize(proto::stream_membership_fixed_size, std::byte{0});
        for (const auto g : groups) {
            put_le64(b, g);
        }
        add(Type::membership, std::move(b));
    });
    for (std::size_t slot = 0; slot < type_slots; ++slot) {
        _records.at(slot).for_each(
            [&](const Body& /*key*/, const Body& body) { add(static_cast<Type>(slot), body); });
    }
    std::ranges::sort(out, [](const proto::StreamRecord& a, const proto::StreamRecord& b) {
        if (a.type != b.type) {
            return a.type < b.type;
        }
        return proto::detail::stream_sort_key(a.type, a.body) <
               proto::detail::stream_sort_key(b.type, b.body);
    });
    return out;
}

auto VniState::gateway_mac() const -> std::optional<MacAddress> {
    const Body* const s = _records.at(static_cast<std::size_t>(Type::vpc_settings)).find(Body{});
    return s == nullptr ? std::nullopt : std::optional{bytes_at<6>(*s, 0)};
}

auto VniState::vpc_config(std::uint64_t server_id) const -> std::optional<VpcConfig> {
    const RecordMap& settings_map = _records.at(static_cast<std::size_t>(Type::vpc_settings));
    const Body* const s = settings_map.find(Body{});
    if (s == nullptr) {
        return std::nullopt;
    }
    VpcConfig c;
    c.gateway_mac = bytes_at<6>(*s, 0);
    const std::size_t blocks = u8(*s, 6);
    const std::size_t dns4 = u8(*s, 8);
    const std::size_t dns6 = u8(*s, 9);
    const std::size_t domain = u8(*s, 10);
    c.lease_seconds = le32(*s, 12);
    if ((u8(*s, 7) & 0x01U) != 0) {
        c.ipv6_block = bytes_at<16>(*s, 20);
    }
    std::size_t at = proto::stream_settings_fixed_size;
    for (std::size_t i = 0; i < blocks; ++i, at += 8) {
        c.ipv4_blocks.push_back({.address = bytes_at<4>(*s, at), .length = u8(*s, at + 4)});
    }
    for (std::size_t i = 0; i < dns4; ++i, at += 4) {
        c.dns4.push_back(bytes_at<4>(*s, at));
    }
    for (std::size_t i = 0; i < dns6; ++i, at += 16) {
        c.dns6.push_back(bytes_at<16>(*s, at));
    }
    c.domain.assign(reinterpret_cast<const char*>(s->data() + at), domain);

    _records.at(static_cast<std::size_t>(Type::subnet))
        .for_each([&c](const Body& /*k*/, const Body& b) {
            VpcSubnet sub{.id = le64(b, 0),
                          .ipv4 = {.address = bytes_at<4>(b, 8), .length = u8(b, 15)},
                          .gateway = bytes_at<4>(b, 8),
                          .ipv6_prefix = std::nullopt,
                          .table = le16(b, 12)};
            sub.gateway[3] |= std::byte{1};  // the prefix's base + 1, as VpcConfig v3
            if ((u8(b, 14) & proto::vpc_subnet_flag_ipv6) != 0) {
                sub.ipv6_prefix = bytes_at<16>(b, 16);
            }
            c.subnets.push_back(sub);
        });
    std::ranges::sort(c.subnets, {}, &VpcSubnet::id);

    std::map<std::uint16_t, VpcRouteTable> tables;
    _records.at(static_cast<std::size_t>(Type::route_table))
        .for_each([&tables](const Body& /*k*/, const Body& b) {
            const auto id = le16(b, 0);
            tables[id] = {.table = id, .main = (u8(b, 2) & proto::vpc_table_flag_main) != 0};
        });
    _records.at(static_cast<std::size_t>(Type::route))
        .for_each([&tables](const Body& /*k*/, const Body& b) {
            const auto it = tables.find(le16(b, 0));
            if (it == tables.end()) {
                return;  // check_present refuses it first
            }
            const auto kind = static_cast<proto::StreamRouteKind>(u8(b, 20));
            const bool local = kind == proto::StreamRouteKind::local;
            it->second.routes.push_back(
                {.ipv6 = u8(b, 2) == static_cast<std::uint8_t>(proto::RouteFamily::ipv6),
                 .prefix = bytes_at<16>(b, 4),
                 .length = u8(b, 3),
                 .target = local ? geneve::nic_invalid : geneve::NicId{le64(b, 24)},
                 .local = local,
                 .gateway = kind == proto::StreamRouteKind::igw    ? GatewayKind::igw
                            : kind == proto::StreamRouteKind::eigw ? GatewayKind::eigw
                            : kind == proto::StreamRouteKind::nat  ? GatewayKind::nat
                                                                   : GatewayKind::none});
        });
    for (auto& [id, t] : tables) {
        std::ranges::sort(t.routes, [](const VpcRoute& a, const VpcRoute& b) {
            return std::tie(a.ipv6, a.prefix, a.length) < std::tie(b.ipv6, b.prefix, b.length);
        });
        c.tables.push_back(std::move(t));
    }

    _records.at(static_cast<std::size_t>(Type::gateway))
        .for_each([&c](const Body& /*k*/, const Body& b) {
            VpcGateway g{.id = le64(b, 0)};
            switch (static_cast<proto::StreamGatewayKind>(u8(b, 16))) {
                case proto::StreamGatewayKind::igw:
                    g.kind = GatewayKind::igw;
                    break;
                case proto::StreamGatewayKind::eigw:
                    g.kind = GatewayKind::eigw;
                    break;
                case proto::StreamGatewayKind::nat:
                    g.kind = GatewayKind::nat;
                    g.subnet_id = le64(b, 8);
                    for (std::size_t i = 0; i < u8(b, 17); ++i) {
                        g.addresses.push_back(
                            bytes_at<4>(b, proto::stream_gateway_fixed_size + (4 * i)));
                    }
                    break;
            }
            c.gateways.push_back(std::move(g));
        });
    std::ranges::sort(c.gateways, {}, &VpcGateway::id);
    _records.at(static_cast<std::size_t>(Type::nat_port_block))
        .for_each([&c, server_id](const Body& /*k*/, const Body& b) {
            if (le64(b, 16) != server_id) {
                return;
            }
            const auto it = std::ranges::find(c.gateways, le64(b, 0), &VpcGateway::id);
            if (it != c.gateways.end()) {
                it->blocks.push_back({.address_index = u8(b, 8), .block = u8(b, 9)});
            }
        });
    for (VpcGateway& g : c.gateways) {
        std::ranges::sort(g.blocks);
    }
    return c;
}

auto VniState::security_policy() const -> std::shared_ptr<const proto::SecurityPolicy> {
    auto p = std::make_shared<proto::SecurityPolicy>();
    p->vni = _vni;
    p->policy_version = _sequence;
    std::map<std::uint64_t, proto::SecurityGroup> groups;
    _records.at(static_cast<std::size_t>(Type::security_group))
        .for_each([&groups](const Body& /*k*/, const Body& b) {
            groups[le64(b, 0)].group_id = le64(b, 0);
        });
    // Rules sort by their 32 encoded bytes, as the frame requires.
    std::map<std::uint64_t, std::pair<std::vector<Body>, std::vector<Body>>> rules;
    _records.at(static_cast<std::size_t>(Type::sg_rule))
        .for_each([&rules](const Body& /*k*/, const Body& b) {
            auto& lists = rules[le64(b, 0)];
            (u8(b, 8) == 1 ? lists.first : lists.second).emplace_back(b.begin() + 16, b.end());
        });
    for (auto& [id, lists] : rules) {
        const auto g = groups.find(id);
        if (g == groups.end()) {
            continue;  // check_present refuses it first
        }
        std::ranges::sort(lists.first);
        std::ranges::sort(lists.second);
        for (const Body& r : lists.first) {
            g->second.inbound.push_back(security_rule(r));
        }
        for (const Body& r : lists.second) {
            g->second.outbound.push_back(security_rule(r));
        }
    }
    for (auto& [id, g] : groups) {
        p->groups.push_back(std::move(g));
    }
    _records.at(static_cast<std::size_t>(Type::tracking))
        .for_each([&p](const Body& /*k*/, const Body& b) {
            p->tracking.push_back({.nic_id = le64(b, 0),
                                   .tcp_established = le32(b, 8),
                                   .udp_stream = le16(b, 12),
                                   .udp = le16(b, 14),
                                   .max_flows = le32(b, 16)});
        });
    std::ranges::sort(p->tracking, {}, &proto::SecurityTracking::nic_id);
    return p;
}

auto VniState::group_policies() const -> std::vector<SubnetGroupPolicy> {
    std::vector<SubnetGroupPolicy> out;
    _records.at(static_cast<std::size_t>(Type::group_policy))
        .for_each([&out](const Body& /*k*/, const Body& b) {
            out.push_back({.subnet = le64(b, 0),
                           .policy = {.mode = GroupMode::multicast,
                                      .rate_frames = le32(b, 8),
                                      .burst_frames = le32(b, 12),
                                      .rate_bytes = le64(b, 16),
                                      .burst_bytes = le64(b, 24),
                                      .max_remote_vteps = le32(b, 32),
                                      .max_groups_per_nic = le16(b, 36)}});
        });
    std::ranges::sort(out, {}, &SubnetGroupPolicy::subnet);
    return out;
}

auto VniState::group_members() const -> GroupMembers {
    GroupMembers out;
    _records.at(static_cast<std::size_t>(Type::group_member_list))
        .for_each([&out](const Body& /*k*/, const Body& b) {
            std::vector<Ipv6Address> vteps;
            const std::size_t count = le16(b, 24);
            for (std::size_t i = 0; i < count; ++i) {
                vteps.push_back(bytes_at<16>(b, proto::stream_member_list_fixed_size + (16 * i)));
            }
            out.emplace(
                igmp::Group{.ipv6 = u8(b, 0) == static_cast<std::uint8_t>(proto::RouteFamily::ipv6),
                            .address = bytes_at<16>(b, 8)},
                std::move(vteps));
        });
    return out;
}

}  // namespace ak::oar::net
