// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// CellKeyCertificate and CellKeyRevocations: a regional root key's
// certificate delegating signing to one cell's key (or to the regional
// network key), and the root's list of certificates revoked before they
// expire (kythira .kiro/specs/fleet-cells/ Requirement 5, design "Keys and
// certificates").
//
// A server learns its cell at provisioning and trusts only root keys. A
// cell key is accepted because a root-signed certificate says it belongs
// to that cell, so adding, rotating or revoking cell keys never touches a
// server's trust configuration, and a stolen cell key commands one cell at
// most. The regional network key (purpose regional_network) has no cell;
// every server accepts it, but only for regional frames (VPC streams and
// edge prefix plans), so no cell key can forge another cell's network view.
//
// CellKeyCertificate layout (little-endian, 140 bytes):
//   0x00  magic        u32  'AKCK'
//   0x04  version      u16  1
//   0x06  key_id       u16  the root key that signed it; non-zero
//   0x08  cell_id      u32  the cell; 0 for the regional network key, and
//                           for a one-cell deployment moving to delegation
//   0x0C  cell_key_id  u16  the key ID the certified key signs under;
//                           non-zero and different from key_id
//   0x0E  purpose      u8   CellKeyPurpose
//   0x0F  reserved     [5]  zero
//   0x14  public_key   [32] Ed25519; never all zero
//   0x34  not_before   u64  Unix seconds
//   0x3C  not_after    u64  Unix seconds, after not_before
//   0x44  serial       u64  per root, increasing, non-zero; revocations name it
//   0x4C  signature    [64] Ed25519 over bytes 0x00-0x4B
//
// CellKeyRevocations layout (little-endian):
//   0x00  magic         u32  'AKKR'
//   0x04  version       u16  1
//   0x06  key_id        u16  the root key that signed it; non-zero
//   0x08  reserved      u32  zero
//   0x0C  reserved      u32  zero
//   0x10  list_version  u64  starts at 1, increases
//   0x18  count         u32  at most max_cell_key_revocations
//   0x1C  reserved      u32  zero
//   0x20  entries       count x { serial u64 | not_after u64 }, serials
//                       strictly ascending, serials non-zero
//   then  signature     [64] Ed25519 over every byte before it
//
// The list is regional (cell keys are few and every server must refuse a
// revoked one at once) and a full snapshot, not a delta: a receiver keeps
// the highest list_version it has verified. An entry is useful only until
// its not_after, after which the certificate it revokes has expired, so
// the root drops expired entries. The header matches
// CredentialRevocations' with the cell field reserved, so the two lists
// read alike.
//
// Neither decoder verifies the signature, and neither decides acceptance:
// the receiver verifies the signed bytes under a root key it was
// provisioned with, then applies its own rule (its cell, the purpose, the
// window, the revocation list).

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

namespace ak::proto {

inline constexpr std::uint32_t cell_key_certificate_magic = 0x4B43'4B41;  // "AKCK"
inline constexpr std::uint16_t cell_key_certificate_version = 1;
inline constexpr std::size_t cell_key_certificate_signed_size = 0x4C;
inline constexpr std::size_t cell_key_certificate_size =
    cell_key_certificate_signed_size + ed25519_signature_size;  // 140
static_assert(cell_key_certificate_size == 140);
inline constexpr std::size_t cell_key_reserved_size = 5;
inline constexpr std::size_t ed25519_public_key_size = 32;

inline constexpr std::uint32_t cell_key_revocations_magic = 0x524B'4B41;  // "AKKR"
inline constexpr std::uint16_t cell_key_revocations_version = 1;
inline constexpr std::size_t cell_key_revocations_header_size = 0x20;
inline constexpr std::size_t cell_key_revocation_entry_size = 16;
// Cell keys rotate rarely (one live certificate per cell and purpose, plus
// one in rotation), so a short list covers every revocation that has not
// yet expired.
inline constexpr std::size_t max_cell_key_revocations = 1024;
inline constexpr std::size_t max_cell_key_revocations_size =
    cell_key_revocations_header_size + (max_cell_key_revocations * cell_key_revocation_entry_size) +
    ed25519_signature_size;

enum class CellKeyPurpose : std::uint8_t {
    cell = 1,              // the cell's commands and per-server frames
    regional_network = 2,  // VPC streams and edge prefix plans, zone-wide; no cell
};

using Ed25519PublicKey = std::array<std::byte, ed25519_public_key_size>;

struct CellKeyCertificate {
    KeyId key_id{no_key_id};  // the root key that signed it
    std::uint32_t cell_id{0};
    KeyId cell_key_id{no_key_id};
    CellKeyPurpose purpose{CellKeyPurpose::cell};
    Ed25519PublicKey public_key{};
    std::uint64_t not_before{0};
    std::uint64_t not_after{0};
    std::uint64_t serial{0};
    std::array<std::byte, ed25519_signature_size> signature{};

    friend auto operator==(const CellKeyCertificate&, const CellKeyCertificate&) -> bool = default;
};

struct CellKeyRevocation {
    std::uint64_t serial{0};
    std::uint64_t not_after{0};
    friend auto operator==(const CellKeyRevocation&, const CellKeyRevocation&) -> bool = default;
};

struct CellKeyRevocations {
    KeyId key_id{no_key_id};
    std::uint64_t list_version{0};
    std::vector<CellKeyRevocation> entries;
    std::array<std::byte, ed25519_signature_size> signature{};

    friend auto operator==(const CellKeyRevocations&, const CellKeyRevocations&) -> bool = default;
};

[[nodiscard]] inline constexpr auto cell_key_revocations_size(std::size_t count) noexcept
    -> std::size_t {
    return cell_key_revocations_header_size + (count * cell_key_revocation_entry_size) +
           ed25519_signature_size;
}

// The bytes either signature covers: all but the trailing 64.
[[nodiscard]] inline auto cell_key_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return map_update_signed_bytes(frame);
}

// Writes `signature` over the trailing 64 bytes of an encoded frame.
inline auto set_cell_key_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    set_map_update_signature(frame, signature);
}

namespace detail {

[[nodiscard]] inline auto check_cell_key_certificate(const CellKeyCertificate& c) noexcept
    -> std::expected<void, DecodeError> {
    if (c.key_id == no_key_id || c.cell_key_id == no_key_id || c.cell_key_id == c.key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    switch (c.purpose) {
        case CellKeyPurpose::cell:
            break;
        case CellKeyPurpose::regional_network:
            if (c.cell_id != 0) {
                return std::unexpected(DecodeError::bad_cell_key);
            }
            break;
        default:
            return std::unexpected(DecodeError::unknown_value);
    }
    if (c.serial == 0) {
        return std::unexpected(DecodeError::bad_id);
    }
    if (all_zero(c.public_key)) {
        return std::unexpected(DecodeError::bad_public_key);
    }
    if (c.not_before >= c.not_after) {
        return std::unexpected(DecodeError::bad_validity);
    }
    return {};
}

[[nodiscard]] inline auto check_cell_key_revocations(const CellKeyRevocations& l) noexcept
    -> std::expected<void, DecodeError> {
    if (l.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (l.list_version == 0) {
        return std::unexpected(DecodeError::bad_list_version);
    }
    if (l.entries.size() > max_cell_key_revocations) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    for (std::size_t i = 0; i < l.entries.size(); ++i) {
        if (l.entries[i].serial == 0) {
            return std::unexpected(DecodeError::bad_id);
        }
        if (i > 0 && l.entries[i - 1].serial >= l.entries[i].serial) {
            return std::unexpected(DecodeError::not_ascending);
        }
    }
    return {};
}

}  // namespace detail

[[nodiscard]] inline auto decode_cell_key_certificate(std::span<const std::byte> bytes)
    -> std::expected<CellKeyCertificate, DecodeError> {
    wire::Reader r{bytes};
    auto magic = r.le32();
    auto version = r.le16();
    auto key_id = r.le16();
    auto cell_id = r.le32();
    auto cell_key_id = r.le16();
    auto purpose = r.u8();
    auto reserved = r.bytes(cell_key_reserved_size);
    auto public_key = r.bytes(ed25519_public_key_size);
    auto not_before = r.le64();
    auto not_after = r.le64();
    auto serial = r.le64();
    auto signature = r.bytes(ed25519_signature_size);
    if (!magic || !version || !key_id || !cell_id || !cell_key_id || !purpose || !reserved ||
        !public_key || !not_before || !not_after || !serial || !signature) {
        return std::unexpected(DecodeError::truncated);
    }
    if (r.remaining() != 0) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    if (*magic != cell_key_certificate_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (*version != cell_key_certificate_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (!detail::all_zero(*reserved)) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    CellKeyCertificate out{.key_id = *key_id,
                           .cell_id = *cell_id,
                           .cell_key_id = *cell_key_id,
                           .purpose = static_cast<CellKeyPurpose>(*purpose),
                           .public_key = {},
                           .not_before = *not_before,
                           .not_after = *not_after,
                           .serial = *serial,
                           .signature = {}};
    std::ranges::copy(*public_key, out.public_key.begin());
    std::ranges::copy(*signature, out.signature.begin());
    if (auto ok = detail::check_cell_key_certificate(out); !ok) {
        return std::unexpected(ok.error());
    }
    return out;
}

// Encodes a certificate (with whatever is in `signature`), enforcing every
// rule decode_cell_key_certificate checks.
[[nodiscard]] inline auto encode_cell_key_certificate(const CellKeyCertificate& c)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_cell_key_certificate(c); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(cell_key_certificate_size);
    wire::Writer w{out};
    w.le32(cell_key_certificate_magic);
    w.le16(cell_key_certificate_version);
    w.le16(c.key_id);
    w.le32(c.cell_id);
    w.le16(c.cell_key_id);
    w.u8(static_cast<std::uint8_t>(c.purpose));
    const std::array<std::byte, cell_key_reserved_size> reserved{};
    w.bytes(reserved);
    w.bytes(c.public_key);
    w.le64(c.not_before);
    w.le64(c.not_after);
    w.le64(c.serial);
    w.bytes(c.signature);
    return out;
}

[[nodiscard]] inline auto decode_cell_key_revocations(std::span<const std::byte> bytes)
    -> std::expected<CellKeyRevocations, DecodeError> {
    wire::Reader r{bytes};
    auto magic = r.le32();
    auto version = r.le16();
    auto key_id = r.le16();
    auto reserved1 = r.le32();
    auto reserved2 = r.le32();
    auto list_version = r.le64();
    auto count = r.le32();
    auto reserved3 = r.le32();
    if (!magic || !version || !key_id || !reserved1 || !reserved2 || !list_version || !count ||
        !reserved3) {
        return std::unexpected(DecodeError::truncated);
    }
    if (*magic != cell_key_revocations_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (*version != cell_key_revocations_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (*reserved1 != 0 || *reserved2 != 0 || *reserved3 != 0) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (*count > max_cell_key_revocations) {
        return std::unexpected(DecodeError::too_many_entries);
    }
    // Check the length before allocating, so a hostile count costs nothing.
    const std::size_t want = cell_key_revocations_size(*count) - cell_key_revocations_header_size;
    if (r.remaining() < want) {
        return std::unexpected(DecodeError::truncated);
    }
    if (r.remaining() > want) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    CellKeyRevocations out{
        .key_id = *key_id, .list_version = *list_version, .entries = {}, .signature = {}};
    out.entries.resize(*count);
    for (auto& e : out.entries) {
        // Length was checked above; these reads cannot fail.
        e.serial = r.le64().value_or(0);
        e.not_after = r.le64().value_or(0);
    }
    std::ranges::copy(r.bytes(ed25519_signature_size).value_or(std::span<const std::byte>{}),
                      out.signature.begin());
    if (auto ok = detail::check_cell_key_revocations(out); !ok) {
        return std::unexpected(ok.error());
    }
    return out;
}

// Encodes a revocation list (with whatever is in `signature`), enforcing
// every rule decode_cell_key_revocations checks.
[[nodiscard]] inline auto encode_cell_key_revocations(const CellKeyRevocations& l)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_cell_key_revocations(l); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(cell_key_revocations_size(l.entries.size()));
    wire::Writer w{out};
    w.le32(cell_key_revocations_magic);
    w.le16(cell_key_revocations_version);
    w.le16(l.key_id);
    w.le32(0);
    w.le32(0);
    w.le64(l.list_version);
    w.le32(static_cast<std::uint32_t>(l.entries.size()));
    w.le32(0);
    for (const auto& e : l.entries) {
        w.le64(e.serial);
        w.le64(e.not_after);
    }
    w.bytes(l.signature);
    return out;
}

}  // namespace ak::proto
