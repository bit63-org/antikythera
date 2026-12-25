// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HelmGroup: how many helm guests a `kvm` server runs and which helm
// guest image its standbys boot (.kiro/specs/helm-kvm-guests/
// Requirements 10.6 and 11.1, design "Planned handover" and "Migration").
// Link record type 27, controller -> helm. helm verifies it, keeps the
// newest version in its sealed store, and relays the exact frame to hull
// as the body of the HELM_GROUP mailbox command (0x0061). hull verifies
// the signature again itself, so a compromised helm guest cannot grow,
// shrink or hand over the group on its own, and applies it live: it
// starts or stops standbys and, for a handover, moves the grants to a
// standby on the new image (design "Active, standby and fencing").
//
// Layout (little-endian, fixed 0x80 bytes):
//   0x00  magic          u32  'AKHG'
//   0x04  version        u16  frame format version (1)
//   0x06  key_id         u16  controller key that signed it; non-zero
//   0x08  server_id      u64  target server; non-zero
//   0x10  group_version  u64  non-zero, increases on every change
//   0x18  guests         u8   helm guests in all, the active one included:
//                             1..max_helm_guests
//   0x19  flags          u8   bit 0 handover: once a standby runs on
//                             standby_image, hand the active role to it
//   0x1A  reserved       [6]  zero
//   0x20  standby_image  [32] digest of the helm_guest host image the
//                             standbys boot; all zero: the active guest's
//                             image. Non-zero with handover.
//   0x40  signature      [64] Ed25519 over bytes [0x00, 0x40)
//
// A handover needs a standby to hand to, so it needs guests >= 2. After a
// handover the group keeps `guests` guests, all on standby_image, which
// is how an image update in place ends (Requirement 10.6). hull streams
// nothing itself: the active guest sends hull the image (design step 1)
// and hull checks its digest against standby_image and its signature
// against the helm image keys before it boots a guest from it.
//
// The design reserved link type 41, but fleet-cells holds 40-49 for its
// cell key records (link.hpp); 27 is the next free number after
// card_placement's 26.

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
#include "proto/standing_set.hpp"

namespace ak::proto {

inline constexpr std::uint32_t helm_group_magic = 0x4748'4B41;  // "AKHG" as little-endian bytes
inline constexpr std::uint16_t helm_group_version = 1;
inline constexpr std::size_t helm_group_signed_size = 0x40;
inline constexpr std::size_t helm_group_size = helm_group_signed_size + ed25519_signature_size;
// The compiled maximum (Requirement 10): one active guest and two standbys.
inline constexpr std::uint8_t max_helm_guests = 3;
inline constexpr std::uint8_t helm_group_handover = 0x01;
inline constexpr std::uint8_t known_helm_group_flags = helm_group_handover;

struct HelmGroup {
    KeyId key_id{no_key_id};
    std::uint64_t server_id{0};
    std::uint64_t group_version{0};
    std::uint8_t guests{1};
    std::uint8_t flags{0};        // helm_group_* bits
    ImageDigest standby_image{};  // zero: the active guest's image
    Ed25519Signature signature{};
    friend auto operator==(const HelmGroup&, const HelmGroup&) -> bool = default;
};

[[nodiscard]] inline auto helm_group_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return frame.first(std::min(frame.size(), helm_group_signed_size));
}

inline auto set_helm_group_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (frame.size() == helm_group_size) {
        std::ranges::copy(signature, frame.begin() + helm_group_signed_size);
    }
}

namespace detail {

[[nodiscard]] inline auto check_helm_group(const HelmGroup& g) noexcept
    -> std::expected<void, DecodeError> {
    if (g.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (g.server_id == 0) {
        return std::unexpected(DecodeError::bad_server_id);
    }
    if (g.group_version == 0) {
        return std::unexpected(DecodeError::bad_generation);
    }
    if ((g.flags & ~known_helm_group_flags) != 0) {
        return std::unexpected(DecodeError::unknown_value);
    }
    if (g.guests == 0 || g.guests > max_helm_guests) {
        return std::unexpected(DecodeError::bad_helm_group);
    }
    if ((g.flags & helm_group_handover) != 0 && (g.guests < 2 || all_zero(g.standby_image))) {
        return std::unexpected(DecodeError::bad_helm_group);
    }
    return {};
}

}  // namespace detail

// Strict decode. Does not verify the signature: helm and hull verify
// helm_group_signed_bytes(frame) against `signature` under `key_id`.
[[nodiscard]] inline auto decode_helm_group(std::span<const std::byte> bytes)
    -> std::expected<HelmGroup, DecodeError> {
    if (bytes.size() < helm_group_size) {
        return std::unexpected(DecodeError::truncated);
    }
    if (bytes.size() > helm_group_size) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    // The length is exact, so these reads cannot fail.
    wire::Reader r{bytes};
    const auto magic = r.le32().value_or(0);
    const auto version = r.le16().value_or(0);
    HelmGroup g;
    g.key_id = r.le16().value_or(0);
    g.server_id = r.le64().value_or(0);
    g.group_version = r.le64().value_or(0);
    g.guests = r.u8().value_or(0);
    g.flags = r.u8().value_or(0);
    const bool zero = detail::all_zero(r.bytes(6).value_or(std::span<const std::byte>{}));
    std::ranges::copy(r.bytes(image_digest_size).value_or(std::span<const std::byte>{}),
                      g.standby_image.begin());
    std::ranges::copy(r.bytes(ed25519_signature_size).value_or(std::span<const std::byte>{}),
                      g.signature.begin());
    if (magic != helm_group_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (version != helm_group_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (!zero) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (auto ok = detail::check_helm_group(g); !ok) {
        return std::unexpected(ok.error());
    }
    return g;
}

// Encodes a HelmGroup (with whatever is in `signature`), enforcing every
// rule decode_helm_group checks.
[[nodiscard]] inline auto encode_helm_group(const HelmGroup& g)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_helm_group(g); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(helm_group_size);
    wire::Writer w{out};
    w.le32(helm_group_magic);
    w.le16(helm_group_version);
    w.le16(g.key_id);
    w.le64(g.server_id);
    w.le64(g.group_version);
    w.u8(g.guests);
    w.u8(g.flags);
    w.bytes(std::array<std::byte, 6>{});
    w.bytes(g.standby_image);
    w.bytes(g.signature);
    return out;
}

}  // namespace ak::proto
