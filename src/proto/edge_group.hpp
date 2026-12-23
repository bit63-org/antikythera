// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EdgeGroup: one edge group's members and public prefixes
// (.kiro/specs/fleet-scale-networking/ Requirement 8, design "Edge
// groups", task 14). The internet edge is split into groups so it grows
// with the fleet: each edge role belongs to one group and holds only that
// group's slice of the edge table, and each host sends outbound traffic
// only to its own group's edge roles. The controller sends every server
// the EdgeGroup it belongs to (link record 34); helm forwards it to the
// server's network roles (OarLink vendor type 0x35), which check the
// signature. A host's role takes the listed VTEPs as its edge peers in
// place of TunnelPeers' edge flag; an edge role finds itself in the list
// and from then on takes only EdgeMappings for its group.
//
// Layout (little-endian):
//   0x00  magic          u32  'AKEG'
//   0x04  version        u16  frame format version (1)
//   0x06  key_id         u16  controller key that signed it; non-zero
//   0x08  cell_id        u32  the cell the group serves (0: region-wide)
//   0x0C  group_id       u32  non-zero
//   0x10  group_version  u64  non-zero; a role ignores a version of the
//                             same group no newer than the one it holds
//   0x18  role_count     u16  at most max_edge_group_roles
//   0x1A  prefix_count   u16  at most max_edge_group_prefixes
//   0x1C  flags          u32  bit 0 peer: a group sent to an edge server
//                             so its edge roles can forward to it (task
//                             15), not the receiver's own group; other
//                             bits zero
//   0x20  roles          role_count x 24 bytes, strictly ascending by vtep:
//           +0x00 vtep [16] (a unicast IPv6 underlay address)
//           +0x10 flags u8 (zero: none defined yet)
//           +0x11 reserved [7]
//   then  prefixes       prefix_count x 24 bytes, strictly ascending by
//                        (family, prefix, length):
//           +0x00 family u8 (4, 6) | +0x01 length u8 (0..32, 0..128)
//           +0x02 reserved [6]
//           +0x08 prefix [16] (IPv4 in the first four bytes, the rest
//                 zero; no host bits)
//   then  signature      64 bytes, Ed25519 over every byte before it
//
// A group with no roles is valid (being set up, or emptied before it is
// removed): its hosts have no edge peers. One group for the whole region
// remains a valid configuration (Requirement 8.6).

#include <algorithm>
#include <array>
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

inline constexpr std::uint32_t edge_group_magic = 0x4745'4B41;  // "AKEG" as little-endian bytes
inline constexpr std::uint16_t edge_group_version = 1;
inline constexpr std::size_t edge_group_header_size = 0x20;
inline constexpr std::size_t edge_group_role_size = 24;
inline constexpr std::size_t edge_group_prefix_size = 24;
inline constexpr std::size_t max_edge_group_roles = 1024;
inline constexpr std::size_t max_edge_group_prefixes = 4096;
inline constexpr std::uint32_t edge_group_flag_peer = 0x1;

struct EdgeGroupRole {
    VtepAddress vtep{};
    std::uint8_t flags{0};
    friend auto operator==(const EdgeGroupRole&, const EdgeGroupRole&) -> bool = default;
};

struct EdgeGroupPrefix {
    std::uint8_t family{4};  // 4 or 6
    std::uint8_t length{0};
    Ipv6Address prefix{};  // IPv4 in the first four bytes
    friend auto operator==(const EdgeGroupPrefix&, const EdgeGroupPrefix&) -> bool = default;
};

struct EdgeGroup {
    KeyId key_id{no_key_id};
    std::uint32_t cell_id{0};
    std::uint32_t group_id{0};
    std::uint64_t group_version{0};
    std::uint32_t flags{0};                 // edge_group_flag_peer
    std::vector<EdgeGroupRole> roles;       // strictly ascending by vtep
    std::vector<EdgeGroupPrefix> prefixes;  // strictly ascending
    Ed25519Signature signature{};

    // Whether `vtep` is one of the group's edge roles.
    [[nodiscard]] auto has_role(const VtepAddress& vtep) const noexcept -> bool {
        return std::ranges::binary_search(roles, vtep, {}, &EdgeGroupRole::vtep);
    }
    friend auto operator==(const EdgeGroup&, const EdgeGroup&) -> bool = default;
};

[[nodiscard]] inline constexpr auto edge_group_size(std::size_t roles,
                                                    std::size_t prefixes) noexcept -> std::size_t {
    return edge_group_header_size + (roles * edge_group_role_size) +
           (prefixes * edge_group_prefix_size) + ed25519_signature_size;
}

inline constexpr std::size_t min_edge_group_size = edge_group_size(0, 0);
inline constexpr std::size_t max_edge_group_size =
    edge_group_size(max_edge_group_roles, max_edge_group_prefixes);
static_assert(max_edge_group_size == 122'976);

// The bytes an EdgeGroup signature covers: all but the trailing 64.
[[nodiscard]] inline auto edge_group_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return frame.first(
        frame.size() >= ed25519_signature_size ? frame.size() - ed25519_signature_size : 0);
}

inline auto set_edge_group_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (frame.size() >= min_edge_group_size) {
        std::ranges::copy(signature, frame.end() - ed25519_signature_size);
    }
}

namespace detail {

[[nodiscard]] inline auto prefix_order(const EdgeGroupPrefix& a, const EdgeGroupPrefix& b) noexcept
    -> bool {
    if (a.family != b.family) {
        return a.family < b.family;
    }
    if (a.prefix != b.prefix) {
        return a.prefix < b.prefix;
    }
    return a.length < b.length;
}

[[nodiscard]] inline auto check_edge_group(const EdgeGroup& g) -> std::expected<void, DecodeError> {
    if (g.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if ((g.flags & ~edge_group_flag_peer) != 0) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (g.group_id == 0 || g.group_version == 0) {
        return std::unexpected(DecodeError::bad_edge_group);
    }
    if (g.roles.size() > max_edge_group_roles || g.prefixes.size() > max_edge_group_prefixes) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    for (std::size_t i = 0; i < g.roles.size(); ++i) {
        const auto& r = g.roles[i];
        if (all_zero(r.vtep) || std::to_integer<std::uint8_t>(r.vtep[0]) == ipv6_multicast_prefix) {
            return std::unexpected(DecodeError::bad_vtep);
        }
        if (r.flags != 0) {
            return std::unexpected(DecodeError::reserved_not_zero);
        }
        if (i > 0 && !(g.roles[i - 1].vtep < r.vtep)) {
            return std::unexpected(DecodeError::not_ascending);
        }
    }
    for (std::size_t i = 0; i < g.prefixes.size(); ++i) {
        const auto& p = g.prefixes[i];
        const bool v4 = p.family == 4;
        if ((!v4 && p.family != 6) || p.length > (v4 ? 32 : 128) ||
            (v4 && !all_zero(std::span{p.prefix}.subspan(ipv4_address_size))) ||
            !vpc_host_bits_clear(p.prefix, p.length)) {
            return std::unexpected(DecodeError::bad_edge_group);
        }
        if (i > 0 && !prefix_order(g.prefixes[i - 1], p)) {
            return std::unexpected(DecodeError::not_ascending);
        }
    }
    return {};
}

}  // namespace detail

// Decodes and checks an EdgeGroup. The caller must verify
// edge_group_signed_bytes(frame) against `signature` under `key_id`
// before using anything in the result.
[[nodiscard]] inline auto decode_edge_group(std::span<const std::byte> frame)
    -> std::expected<EdgeGroup, DecodeError> {
    if (frame.size() > max_edge_group_size) {
        return std::unexpected(DecodeError::record_too_large);
    }
    wire::Reader r{frame};
    auto magic = r.le32();
    auto version = r.le16();
    auto key_id = r.le16();
    auto cell_id = r.le32();
    auto group_id = r.le32();
    auto group_version = r.le64();
    auto role_count = r.le16();
    auto prefix_count = r.le16();
    auto flags = r.le32();
    if (!magic || !version || !key_id || !cell_id || !group_id || !group_version || !role_count ||
        !prefix_count || !flags) {
        return std::unexpected(DecodeError::truncated);
    }
    if (*magic != edge_group_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (*version != edge_group_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if ((*flags & ~edge_group_flag_peer) != 0) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    // Bound the counts before allocating, so a hostile one costs nothing.
    if (*role_count > max_edge_group_roles || *prefix_count > max_edge_group_prefixes) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    if (frame.size() < edge_group_size(*role_count, *prefix_count)) {
        return std::unexpected(DecodeError::truncated);
    }
    if (frame.size() > edge_group_size(*role_count, *prefix_count)) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    EdgeGroup out{.key_id = *key_id,
                  .cell_id = *cell_id,
                  .group_id = *group_id,
                  .group_version = *group_version,
                  .flags = *flags,
                  .roles = {},
                  .prefixes = {},
                  .signature = {}};
    out.roles.reserve(*role_count);
    for (std::uint16_t i = 0; i < *role_count; ++i) {
        auto vtep = r.bytes(vtep_address_size);
        auto role_flags = r.u8();
        auto rsvd = r.bytes(7);
        if (!vtep || !role_flags || !rsvd) {
            return std::unexpected(DecodeError::truncated);
        }
        if (!detail::all_zero(*rsvd)) {
            return std::unexpected(DecodeError::reserved_not_zero);
        }
        EdgeGroupRole role{.vtep = {}, .flags = *role_flags};
        std::ranges::copy(*vtep, role.vtep.begin());
        out.roles.push_back(role);
    }
    out.prefixes.reserve(*prefix_count);
    for (std::uint16_t i = 0; i < *prefix_count; ++i) {
        auto family = r.u8();
        auto length = r.u8();
        auto rsvd = r.bytes(6);
        auto prefix = r.bytes(16);
        if (!family || !length || !rsvd || !prefix) {
            return std::unexpected(DecodeError::truncated);
        }
        if (!detail::all_zero(*rsvd)) {
            return std::unexpected(DecodeError::reserved_not_zero);
        }
        EdgeGroupPrefix p{.family = *family, .length = *length, .prefix = {}};
        std::ranges::copy(*prefix, p.prefix.begin());
        out.prefixes.push_back(p);
    }
    auto signature = r.bytes(ed25519_signature_size);
    if (!signature) {
        return std::unexpected(DecodeError::truncated);
    }
    std::ranges::copy(*signature, out.signature.begin());
    if (auto ok = detail::check_edge_group(out); !ok) {
        return std::unexpected(ok.error());
    }
    return out;
}

// Encodes an EdgeGroup (with whatever is in `signature`), enforcing every
// rule decode_edge_group checks.
[[nodiscard]] inline auto encode_edge_group(const EdgeGroup& g)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_edge_group(g); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(edge_group_size(g.roles.size(), g.prefixes.size()));
    wire::Writer w{out};
    w.le32(edge_group_magic);
    w.le16(edge_group_version);
    w.le16(g.key_id);
    w.le32(g.cell_id);
    w.le32(g.group_id);
    w.le64(g.group_version);
    w.le16(static_cast<std::uint16_t>(g.roles.size()));
    w.le16(static_cast<std::uint16_t>(g.prefixes.size()));
    w.le32(g.flags);
    for (const auto& r : g.roles) {
        w.bytes(r.vtep);
        w.u8(r.flags);
        w.bytes(std::array<std::byte, 7>{});
    }
    for (const auto& p : g.prefixes) {
        w.u8(p.family);
        w.u8(p.length);
        w.bytes(std::array<std::byte, 6>{});
        w.bytes(p.prefix);
    }
    w.bytes(g.signature);
    return out;
}

}  // namespace ak::proto
