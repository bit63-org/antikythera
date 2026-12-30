// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// CardPlacement: how a server with two BlueField cards splits its roles
// between them (.kiro/specs/bluefield2-control-card/ Requirement 7.6,
// design "Combined and split placement"), or whether a one-card server's
// storage runs in VMs on its host (host_storage, .kiro/specs/
// storage-vm-nvme/ Requirement 19). Link record type 26, controller
// -> helm. helm keeps the newest version in its sealed store and applies
// it at the next card boot, never while the host runs (a card's roles
// move only with a host power cycle; design "Migration between
// placements").
//
// Layout (little-endian, fixed 0xA0 bytes):
//   0x00  magic              u32  'AKCP'
//   0x04  version            u16  frame format version (1)
//   0x06  key_id             u16  controller key that signed it; non-zero
//   0x08  server_id          u64  target server; non-zero
//   0x10  placement_version  u64  non-zero, increases on every change
//   0x18  placement          u8   CardPlacementKind
//   0x19  reserved           [7]  zero
//   0x20  control_serial     [32] the card that runs helm (text, non-empty)
//   0x40  data_serial        [32] the data card (text); non-empty exactly
//                                 when placement is split, and not the
//                                 control card's (combined and
//                                 host_storage have no data card)
//   0x60  signature          [64] Ed25519 over bytes [0x00, 0x60)
//
// Both serials are as the cards report them in hardware_identity. helm
// applies a record only when its control serial is the card helm runs on
// and, for split, the data serial is a card the server holds, so a record
// written for a server whose cards were swapped since does nothing.
//
// The design reserved link type 40, but fleet-cells took 40-49 for its
// cell key records before this spec was built (link.hpp); 26 is the
// first free number after server provisioning's 25.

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
#include "proto/report.hpp"

namespace ak::proto {

inline constexpr std::uint32_t card_placement_magic = 0x5043'4B41;  // "AKCP" as little-endian bytes
inline constexpr std::uint16_t card_placement_version = 1;
inline constexpr std::size_t card_placement_signed_size = 0x60;
inline constexpr std::size_t card_placement_size =
    card_placement_signed_size + ed25519_signature_size;

// Values are part of the wire protocol: never renumber.
enum class CardPlacementKind : std::uint8_t {
    combined = 1,  // one card runs helm and every data role
    split = 2,     // the control card runs helm; the data card runs oar-net and oar-blk
    // One card runs helm and oar-net; oar-blk runs only in storage VMs
    // hull starts on the host, so volume keys in use are in host memory.
    // Decoded in every build; helm applies it only with
    // AK_HOST_STORAGE_VM.
    host_storage = 3,
};

struct CardPlacement {
    KeyId key_id{no_key_id};
    std::uint64_t server_id{0};
    std::uint64_t placement_version{0};
    CardPlacementKind placement{CardPlacementKind::combined};
    IdentityText control_serial{};
    IdentityText data_serial{};  // empty unless split
    Ed25519Signature signature{};
    friend auto operator==(const CardPlacement&, const CardPlacement&) -> bool = default;
};

[[nodiscard]] inline auto card_placement_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return frame.first(std::min(frame.size(), card_placement_signed_size));
}

inline auto set_card_placement_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (frame.size() == card_placement_size) {
        std::ranges::copy(signature, frame.begin() + card_placement_signed_size);
    }
}

namespace detail {

[[nodiscard]] constexpr auto known(CardPlacementKind k) noexcept -> bool {
    return k == CardPlacementKind::combined || k == CardPlacementKind::split ||
           k == CardPlacementKind::host_storage;
}

[[nodiscard]] inline auto check_card_placement(const CardPlacement& p) noexcept
    -> std::expected<void, DecodeError> {
    if (p.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (p.server_id == 0) {
        return std::unexpected(DecodeError::bad_server_id);
    }
    if (p.placement_version == 0) {
        return std::unexpected(DecodeError::bad_generation);
    }
    if (!known(p.placement)) {
        return std::unexpected(DecodeError::unknown_value);
    }
    if (!valid_text(p.control_serial) || !valid_text(p.data_serial) ||
        empty_text(p.control_serial)) {
        return std::unexpected(DecodeError::bad_text);
    }
    if (empty_text(p.data_serial) == (p.placement == CardPlacementKind::split) ||
        p.data_serial == p.control_serial) {
        return std::unexpected(DecodeError::bad_card);
    }
    return {};
}

}  // namespace detail

// Strict decode. Does not verify the signature: helm verifies
// card_placement_signed_bytes(frame) against `signature` under `key_id`.
[[nodiscard]] inline auto decode_card_placement(std::span<const std::byte> bytes)
    -> std::expected<CardPlacement, DecodeError> {
    if (bytes.size() < card_placement_size) {
        return std::unexpected(DecodeError::truncated);
    }
    if (bytes.size() > card_placement_size) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    // The length is exact, so these reads cannot fail.
    wire::Reader r{bytes};
    const auto magic = r.le32().value_or(0);
    const auto version = r.le16().value_or(0);
    CardPlacement p;
    p.key_id = r.le16().value_or(0);
    p.server_id = r.le64().value_or(0);
    p.placement_version = r.le64().value_or(0);
    p.placement = static_cast<CardPlacementKind>(r.u8().value_or(0));
    const bool zero = detail::all_zero(r.bytes(7).value_or(std::span<const std::byte>{}));
    for (auto* t : {&p.control_serial, &p.data_serial}) {
        std::ranges::copy(r.bytes(identity_text_size).value_or(std::span<const std::byte>{}),
                          std::as_writable_bytes(std::span{*t}).begin());
    }
    std::ranges::copy(r.bytes(ed25519_signature_size).value_or(std::span<const std::byte>{}),
                      p.signature.begin());
    if (magic != card_placement_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (version != card_placement_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (!zero) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (auto ok = detail::check_card_placement(p); !ok) {
        return std::unexpected(ok.error());
    }
    return p;
}

// Encodes a CardPlacement (with whatever is in `signature`), enforcing
// every rule decode_card_placement checks.
[[nodiscard]] inline auto encode_card_placement(const CardPlacement& p)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_card_placement(p); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(card_placement_size);
    wire::Writer w{out};
    w.le32(card_placement_magic);
    w.le16(card_placement_version);
    w.le16(p.key_id);
    w.le64(p.server_id);
    w.le64(p.placement_version);
    w.u8(static_cast<std::uint8_t>(p.placement));
    w.bytes(std::array<std::byte, 7>{});
    for (const auto* t : {&p.control_serial, &p.data_serial}) {
        w.bytes(std::as_bytes(std::span{*t}));
    }
    w.bytes(p.signature);
    return out;
}

}  // namespace ak::proto
