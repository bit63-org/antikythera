// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EdgeMapping: the controller's regional edge table, sent to every edge
// server (.kiro/specs/vpc-internet-gateways/ Requirement 7, design
// "EdgeMapping frame"). helm on the edge server forwards it unmodified to
// its edge roles, which check the signature and apply it to their
// EdgeTable.
//
// The table is regional (an Elastic IP can move to any instance in any
// zone), so every edge role holds all of it. It travels as snapshots in
// parts, consistent at one regional sequence number, and as deltas, each
// covering the next contiguous range of sequence numbers. An edge role at
// sequence S applies a delta only with from_sequence == S + 1, ignores one
// ending at or below S (a replay) and holds one starting past S + 1. The
// frame is signed for one edge server (server_id), so it cannot be replayed
// to another.
//
// Layout (little-endian):
//   0x00  magic          u32  'AKEM'
//   0x04  version        u16  frame format version (1)
//   0x06  key_id         u16  controller key that signed it; non-zero
//   0x08  server_id      u64  target edge server; non-zero
//   0x10  kind           u8   1 snapshot part, 2 delta
//   0x11  reserved       u8   zero
//   0x12  part           u16  snapshot: 0 .. part_count - 1; delta: 0
//   0x14  part_count     u16  snapshot: 1 .. max_edge_parts; delta: 1
//   0x16  reserved       u16  zero
//   0x18  snapshot_id    u64  snapshot: non-zero, the same in every part; delta: 0
//   0x20  from_sequence  u64  delta: first sequence covered (non-zero); snapshot: 0
//   0x28  to_sequence    u64  snapshot: consistent at; delta: last covered (>= from)
//   0x30  entry_count    u32  at most max_edge_entries; a delta has at least one
//   0x34  edge_group_id  u32  the edge group whose slice this is
//                             (fleet-scale-networking task 14); 0 for the
//                             whole regional table. An edge role in a
//                             group takes only its group's frames and 0's.
//                             Edge roles built before task 14 read this as
//                             reserved and refuse anything but 0.
//   0x38  entries        entry_count x 72 bytes, in the order they apply:
//           +0x00 op u8 (1 put, 2 remove; snapshots put only)
//           +0x01 kind u8 (1 pool, 2 internet gateway, 3 egress-only
//                 gateway, 4 address, 5 nat_block, 6 forward, 7
//                 forward_block)
//           +0x02 family u8 (4, 6; gateways 0)
//           +0x03 length u8 (pool: prefix length; address and block: 32 or
//                 128; gateways 0)
//           +0x04 vni u32 | +0x08 public [16] | +0x18 private [16]
//           +0x28 id u64 (gateway, NIC or NAT gateway ID; pool 0)
//           +0x30 owner_vtep [16] (an address of a NIC, and a block: the
//                 owning VTEP; else zero)
//           +0x40 port u16 (nat_block: the block's first port; else 0)
//           +0x42 reserved [6]
//   then  signature      64 bytes, Ed25519 over every byte before it
//
// IPv4 addresses sit in the first four bytes of a 16-byte field with the
// rest zero. Entry kinds and their keys:
//
//   pool         (family, public, length): an operator-defined public
//                prefix with no host bits. vni, private, id, owner_vtep
//                and port zero.
//   igw / eigw   (kind, vni): the VPC's internet or egress-only gateway;
//                id the gateway ID. family, length, addresses, owner_vtep
//                and port zero.
//   address      public: IPv4 public -> private for a NIC (owner_vtep its
//                VTEP) or a NAT gateway address (owner_vtep zero, id the
//                NAT gateway); IPv6 with public == private and owner_vtep
//                set (VPC IPv6 is routed, not translated). vni and id
//                non-zero, both addresses unicast, port zero.
//   nat_block    (public, port): IPv4 only; id the NAT gateway, owner_vtep
//                the server that owns the block, port 1,024 + 1,024 n for
//                n in 0..62. private zero.
//   forward      (family, public) like an address (fleet-scale-networking
//                task 15): a public address in this group's prefixes
//                whose instance another edge group serves; id that group
//                (non-zero, at most 2^32 - 1). vni, private, owner_vtep
//                and port zero. Inbound traffic for it is wrapped to an
//                edge role of that group (forward mode). An address entry
//                for the same key wins.
//   forward_block (public, port) like a nat_block: one block of a NAT
//                gateway address this group serves whose owning host
//                another edge group serves (fleet-scale-networking task
//                20); id that group (non-zero, at most 2^32 - 1). vni,
//                private and owner_vtep zero. A reply to a port in the
//                block is wrapped to an edge role of that group, which
//                holds the block's nat_block entry. A nat_block entry for
//                the same key wins. Edge roles built before task 20 refuse
//                a frame holding one (unknown kind), so the controller
//                sends them only to upgraded edge roles.
//
// A put replaces the entry with the same key. A remove names the key and
// zeroes every other field (op, kind and the key fields are all it
// carries). A snapshot holds puts only. Entries within a delta apply in
// order, so a key may appear more than once.
//
// A part is at most max_edge_mapping_size, 295,032 bytes: under
// proto::max_record_payload, and helm forwards it over OarLink in chunks.
// A snapshot of max_edge_parts parts holds 16.7 M entries.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"
#include "proto/map_update.hpp"
#include "proto/vpc_config.hpp"

namespace ak::proto {

inline constexpr std::uint32_t edge_mapping_magic = 0x4D45'4B41;  // "AKEM" as little-endian bytes
inline constexpr std::uint16_t edge_mapping_version = 1;
inline constexpr std::size_t edge_mapping_header_size = 0x38;
inline constexpr std::size_t edge_entry_size = 72;
inline constexpr std::size_t max_edge_entries = 4096;  // per part or delta
inline constexpr std::size_t max_edge_parts = 4096;    // per snapshot
inline constexpr std::uint8_t edge_family_none = 0;    // gateway entries
inline constexpr std::uint8_t edge_family_ipv4 = 4;
inline constexpr std::uint8_t edge_family_ipv6 = 6;

// Values are part of the wire protocol: never renumber.
enum class EdgeMappingKind : std::uint8_t {
    snapshot = 1,  // one part of a snapshot
    delta = 2,     // the changes from_sequence ..= to_sequence
};

// Values are part of the wire protocol: never renumber.
enum class EdgeOp : std::uint8_t {
    put = 1,
    remove = 2,
};

// Values are part of the wire protocol: never renumber.
enum class EdgeEntryKind : std::uint8_t {
    pool = 1,
    internet_gateway = 2,
    egress_only_gateway = 3,
    address = 4,
    nat_block = 5,
    forward = 6,        // fleet-scale-networking task 15
    forward_block = 7,  // fleet-scale-networking task 20
};

struct EdgeEntry {
    EdgeOp op{EdgeOp::put};
    EdgeEntryKind kind{EdgeEntryKind::address};
    std::uint8_t family{edge_family_ipv4};  // 4, 6; gateways 0
    std::uint8_t length{0};                 // pool: prefix length; addresses and blocks 32 or 128
    std::uint32_t vni{0};
    Ipv6Address public_address{};   // IPv4 in the first four bytes
    Ipv6Address private_address{};  // IPv4 in the first four bytes
    std::uint64_t id{0};            // gateway, NIC or NAT gateway ID
    VtepAddress owner_vtep{};       // a NIC's address and a block: the owner
    std::uint16_t port{0};          // nat_block, forward_block: its first port

    friend auto operator==(const EdgeEntry&, const EdgeEntry&) -> bool = default;
};

struct EdgeMapping {
    std::uint64_t server_id{0};
    KeyId key_id{no_key_id};
    EdgeMappingKind kind{EdgeMappingKind::delta};
    std::uint16_t part{0};
    std::uint16_t part_count{1};
    std::uint64_t snapshot_id{0};
    std::uint64_t from_sequence{0};
    std::uint64_t to_sequence{0};
    std::uint32_t edge_group_id{0};  // 0: the whole regional table
    std::vector<EdgeEntry> entries{};
    Ed25519Signature signature{};

    friend auto operator==(const EdgeMapping&, const EdgeMapping&) -> bool = default;
};

[[nodiscard]] inline constexpr auto edge_mapping_size(std::size_t entries) noexcept -> std::size_t {
    return edge_mapping_header_size + (entries * edge_entry_size) + ed25519_signature_size;
}

inline constexpr std::size_t min_edge_mapping_size = edge_mapping_size(0);
inline constexpr std::size_t max_edge_mapping_size = edge_mapping_size(max_edge_entries);
static_assert(max_edge_mapping_size == 295'032);

// The bytes an EdgeMapping signature covers: all but the trailing 64.
[[nodiscard]] inline auto edge_mapping_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return frame.first(
        frame.size() >= ed25519_signature_size ? frame.size() - ed25519_signature_size : 0);
}

inline auto set_edge_mapping_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (frame.size() >= min_edge_mapping_size) {
        std::ranges::copy(signature, frame.end() - ed25519_signature_size);
    }
}

namespace detail {

// A unicast address of `family` in a 16-byte field: IPv4 in the first four
// bytes with the rest zero.
[[nodiscard]] inline auto edge_unicast(std::uint8_t family, const Ipv6Address& a) noexcept -> bool {
    if (family == edge_family_ipv4) {
        Ipv4Address v4{};
        std::ranges::copy(std::span{a}.first(ipv4_address_size), v4.begin());
        return all_zero(std::span{a}.subspan(ipv4_address_size)) && unicast(v4);
    }
    return family == edge_family_ipv6 && unicast(a);
}

// A unicast IPv6 underlay address, as MapUpdate requires of owner VTEPs.
[[nodiscard]] inline auto edge_vtep_ok(const VtepAddress& a) noexcept -> bool {
    return !all_zero(a) && std::to_integer<std::uint8_t>(a[0]) != ipv6_multicast_prefix;
}

[[nodiscard]] inline auto edge_full_length(std::uint8_t family) noexcept -> std::uint8_t {
    return family == edge_family_ipv4 ? 32 : 128;
}

// What a remove carries: op, kind and the key fields; everything else zero.
[[nodiscard]] inline auto edge_remove_key(const EdgeEntry& e) noexcept -> EdgeEntry {
    EdgeEntry k{};
    k.op = EdgeOp::remove;
    k.kind = e.kind;
    k.family = edge_family_none;
    k.length = 0;
    switch (e.kind) {
        case EdgeEntryKind::pool:
            k.family = e.family;
            k.length = e.length;
            k.public_address = e.public_address;
            break;
        case EdgeEntryKind::internet_gateway:
        case EdgeEntryKind::egress_only_gateway:
            k.vni = e.vni;
            break;
        case EdgeEntryKind::address:
        case EdgeEntryKind::forward:
            k.family = e.family;
            k.length = e.length;
            k.public_address = e.public_address;
            break;
        case EdgeEntryKind::nat_block:
        case EdgeEntryKind::forward_block:
            k.family = e.family;
            k.length = e.length;
            k.public_address = e.public_address;
            k.port = e.port;
            break;
    }
    return k;
}

[[nodiscard]] inline auto check_edge_entry_key(const EdgeEntry& e) noexcept
    -> std::expected<void, DecodeError> {
    switch (e.kind) {
        case EdgeEntryKind::pool:
            if ((e.family != edge_family_ipv4 && e.family != edge_family_ipv6) ||
                e.length > edge_full_length(e.family) ||
                (e.family == edge_family_ipv4 &&
                 !all_zero(std::span{e.public_address}.subspan(ipv4_address_size))) ||
                !vpc_host_bits_clear(e.public_address, e.length)) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            return {};
        case EdgeEntryKind::internet_gateway:
        case EdgeEntryKind::egress_only_gateway:
            if (e.vni == 0 || e.vni > max_vni) {
                return std::unexpected(DecodeError::bad_vni);
            }
            return {};
        case EdgeEntryKind::address:
        case EdgeEntryKind::forward:
            if (e.length != edge_full_length(e.family) ||
                !edge_unicast(e.family, e.public_address)) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            return {};
        case EdgeEntryKind::nat_block:
        case EdgeEntryKind::forward_block:
            if (e.family != edge_family_ipv4 || e.length != 32 ||
                !edge_unicast(e.family, e.public_address) || e.port < nat_first_port ||
                (e.port - nat_first_port) % nat_block_ports != 0) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            return {};
    }
    return std::unexpected(DecodeError::unknown_value);
}

[[nodiscard]] inline auto check_edge_put(const EdgeEntry& e) noexcept
    -> std::expected<void, DecodeError> {
    const bool vni_ok = e.vni != 0 && e.vni <= max_vni;
    switch (e.kind) {
        case EdgeEntryKind::pool:
            if (e.vni != 0 || !all_zero(e.private_address) || e.id != 0 ||
                !all_zero(e.owner_vtep) || e.port != 0) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            return {};
        case EdgeEntryKind::internet_gateway:
        case EdgeEntryKind::egress_only_gateway:
            if (e.family != edge_family_none || e.length != 0 || !all_zero(e.public_address) ||
                !all_zero(e.private_address) || !all_zero(e.owner_vtep) || e.port != 0) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            if (e.id == 0 || e.id == vpc_route_nic_broadcast) {
                return std::unexpected(DecodeError::bad_id);
            }
            return {};
        case EdgeEntryKind::address:
            if (!vni_ok) {
                return std::unexpected(DecodeError::bad_vni);
            }
            if (e.id == 0 || e.id == vpc_route_nic_broadcast) {
                return std::unexpected(DecodeError::bad_id);
            }
            if (e.port != 0 || !edge_unicast(e.family, e.private_address)) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            if (!all_zero(e.owner_vtep) && !edge_vtep_ok(e.owner_vtep)) {
                return std::unexpected(DecodeError::bad_vtep);
            }
            // IPv6 is routed: no translation, and always a NIC's address.
            if (e.family == edge_family_ipv6 &&
                (e.public_address != e.private_address || all_zero(e.owner_vtep))) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            return {};
        case EdgeEntryKind::nat_block:
            if (!vni_ok) {
                return std::unexpected(DecodeError::bad_vni);
            }
            if (e.id == 0 || e.id == vpc_route_nic_broadcast) {
                return std::unexpected(DecodeError::bad_id);
            }
            if (!all_zero(e.private_address)) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            if (!edge_vtep_ok(e.owner_vtep)) {
                return std::unexpected(DecodeError::bad_vtep);
            }
            return {};
        case EdgeEntryKind::forward:
            if (e.vni != 0 || !all_zero(e.private_address) || !all_zero(e.owner_vtep) ||
                e.port != 0) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            if (e.id == 0 || e.id > 0xFFFF'FFFFU) {
                return std::unexpected(DecodeError::bad_id);
            }
            return {};
        case EdgeEntryKind::forward_block:
            if (e.vni != 0 || !all_zero(e.private_address) || !all_zero(e.owner_vtep)) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            if (e.id == 0 || e.id > 0xFFFF'FFFFU) {
                return std::unexpected(DecodeError::bad_id);
            }
            return {};
    }
    return std::unexpected(DecodeError::unknown_value);
}

[[nodiscard]] inline auto check_edge_entry(const EdgeEntry& e, EdgeMappingKind frame) noexcept
    -> std::expected<void, DecodeError> {
    if (e.op != EdgeOp::put && e.op != EdgeOp::remove) {
        return std::unexpected(DecodeError::unknown_value);
    }
    if (e.kind < EdgeEntryKind::pool || e.kind > EdgeEntryKind::forward_block) {
        return std::unexpected(DecodeError::unknown_value);
    }
    if (auto ok = check_edge_entry_key(e); !ok) {
        return ok;
    }
    if (e.op == EdgeOp::remove) {
        // Snapshots are whole: nothing to remove from.
        if (frame == EdgeMappingKind::snapshot || !(e == edge_remove_key(e))) {
            return std::unexpected(DecodeError::bad_edge_mapping);
        }
        return {};
    }
    return check_edge_put(e);
}

[[nodiscard]] inline auto check_edge_mapping(const EdgeMapping& m) noexcept
    -> std::expected<void, DecodeError> {
    if (m.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (m.server_id == 0) {
        return std::unexpected(DecodeError::bad_server_id);
    }
    if (m.entries.size() > max_edge_entries) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    switch (m.kind) {
        case EdgeMappingKind::snapshot:
            if (m.part_count == 0 || m.part_count > max_edge_parts || m.part >= m.part_count ||
                m.snapshot_id == 0 || m.from_sequence != 0) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            break;
        case EdgeMappingKind::delta:
            if (m.part != 0 || m.part_count != 1 || m.snapshot_id != 0 || m.from_sequence == 0 ||
                m.to_sequence < m.from_sequence || m.entries.empty()) {
                return std::unexpected(DecodeError::bad_edge_mapping);
            }
            break;
        default:
            return std::unexpected(DecodeError::unknown_value);
    }
    for (const auto& e : m.entries) {
        if (auto ok = check_edge_entry(e, m.kind); !ok) {
            return ok;
        }
    }
    return {};
}

}  // namespace detail

// Strict decode. Does not verify the signature: the receiver verifies
// edge_mapping_signed_bytes(frame) against `signature` under `key_id`
// before acting on anything else in the result.
[[nodiscard]] inline auto decode_edge_mapping(std::span<const std::byte> bytes)
    -> std::expected<EdgeMapping, DecodeError> {
    if (bytes.size() > max_edge_mapping_size) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    wire::Reader r{bytes};
    auto magic = r.le32();
    auto version = r.le16();
    auto key_id = r.le16();
    auto server_id = r.le64();
    auto kind = r.u8();
    auto reserved1 = r.u8();
    auto part = r.le16();
    auto part_count = r.le16();
    auto reserved2 = r.le16();
    auto snapshot_id = r.le64();
    auto from_sequence = r.le64();
    auto to_sequence = r.le64();
    auto entry_count = r.le32();
    auto edge_group_id = r.le32();
    if (!magic || !version || !key_id || !server_id || !kind || !reserved1 || !part ||
        !part_count || !reserved2 || !snapshot_id || !from_sequence || !to_sequence ||
        !entry_count || !edge_group_id) {
        return std::unexpected(DecodeError::truncated);
    }
    if (*magic != edge_mapping_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (*version != edge_mapping_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (*reserved1 != 0 || *reserved2 != 0) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (*kind != static_cast<std::uint8_t>(EdgeMappingKind::snapshot) &&
        *kind != static_cast<std::uint8_t>(EdgeMappingKind::delta)) {
        return std::unexpected(DecodeError::unknown_value);
    }
    // Bound the count before allocating, so a hostile one costs nothing.
    if (*entry_count > max_edge_entries) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    const std::size_t want = edge_mapping_size(*entry_count) - edge_mapping_header_size;
    if (r.remaining() < want) {
        return std::unexpected(DecodeError::truncated);
    }
    if (r.remaining() > want) {
        return std::unexpected(DecodeError::trailing_bytes);
    }

    // The length is exact from here on: these reads cannot fail.
    const auto take = [&r](std::span<std::byte> out) {
        std::ranges::copy(r.bytes(out.size()).value_or(std::span<const std::byte>{}), out.begin());
    };
    EdgeMapping out{};
    out.server_id = *server_id;
    out.key_id = *key_id;
    out.kind = static_cast<EdgeMappingKind>(*kind);
    out.part = *part;
    out.part_count = *part_count;
    out.snapshot_id = *snapshot_id;
    out.from_sequence = *from_sequence;
    out.to_sequence = *to_sequence;
    out.edge_group_id = *edge_group_id;
    out.entries.resize(*entry_count);
    for (auto& e : out.entries) {
        e.op = static_cast<EdgeOp>(r.u8().value_or(0));
        e.kind = static_cast<EdgeEntryKind>(r.u8().value_or(0));
        e.family = r.u8().value_or(0);
        e.length = r.u8().value_or(0);
        e.vni = r.le32().value_or(0);
        take(e.public_address);
        take(e.private_address);
        e.id = r.le64().value_or(0);
        take(e.owner_vtep);
        e.port = r.le16().value_or(0);
        if (!detail::all_zero(r.bytes(6).value_or(std::span<const std::byte>{}))) {
            return std::unexpected(DecodeError::reserved_not_zero);
        }
    }
    take(out.signature);
    if (auto ok = detail::check_edge_mapping(out); !ok) {
        return std::unexpected(ok.error());
    }
    return out;
}

// Encodes an EdgeMapping (with whatever is in `signature`), enforcing every
// rule decode_edge_mapping checks.
[[nodiscard]] inline auto encode_edge_mapping(const EdgeMapping& m)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_edge_mapping(m); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(edge_mapping_size(m.entries.size()));
    wire::Writer w{out};
    w.le32(edge_mapping_magic);
    w.le16(edge_mapping_version);
    w.le16(m.key_id);
    w.le64(m.server_id);
    w.u8(static_cast<std::uint8_t>(m.kind));
    w.u8(0);
    w.le16(m.part);
    w.le16(m.part_count);
    w.le16(0);
    w.le64(m.snapshot_id);
    w.le64(m.from_sequence);
    w.le64(m.to_sequence);
    w.le32(static_cast<std::uint32_t>(m.entries.size()));
    w.le32(m.edge_group_id);
    for (const auto& e : m.entries) {
        w.u8(static_cast<std::uint8_t>(e.op));
        w.u8(static_cast<std::uint8_t>(e.kind));
        w.u8(e.family);
        w.u8(e.length);
        w.le32(e.vni);
        w.bytes(e.public_address);
        w.bytes(e.private_address);
        w.le64(e.id);
        w.bytes(e.owner_vtep);
        w.le16(e.port);
        w.bytes(std::array<std::byte, 6>{});
    }
    w.bytes(m.signature);
    return out;
}

}  // namespace ak::proto
