// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The card image (.kiro/specs/bluefield2-control-card/ Requirements 4.1,
// 4.2 and 4.5, design "The card image"; task 5): the bytes of a host image
// of kind `card`. The release pipeline signs a HostImage descriptor over
// these bytes (host_image.hpp) like any other host image. helm checks the
// descriptor and the digest first, then splits the image here and writes
// the inactive slot's UKI to that slot's ESP entry and the root to the
// slot's partition (task 6).
//
// The image carries two UKIs, one per slot: the same kernel, with command
// lines that differ only in the root partition (PARTLABEL=ak-root-a or
// ak-root-b). Secure Boot covers the command line with the UKI, so helm
// cannot edit it to fit the slot it writes.
//
// Layout (little-endian):
//   0x00  magic        u32   'AKCI'
//   0x04  version      u16   format version (1)
//   0x06  flags        u16   bit 0: debug variant (a console shell;
//                            enrolled only in a bench cell); others zero
//   0x08  uki_a_size   u64   1 .. max_card_uki_size: slot A's signed UKI
//   0x10  uki_b_size   u64   1 .. max_card_uki_size: slot B's
//   0x18  root_size    u64   the erofs root followed by its dm-verity hash
//                            tree; a non-zero multiple of 4096
//   0x20  hash_offset  u64   where the hash tree starts in the root: a
//                            non-zero multiple of 4096 below root_size
//   0x28  root_hash    [32]  the dm-verity root hash (both command lines
//                            carry it too); never all zero
//   0x48  UKI A, UKI B, the root, then nothing
//
// The whole image is at most max_host_image_size, so a card image is
// fetched and stored like a hull UKI.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"
#include "proto/host_image.hpp"

namespace ak::proto {

inline constexpr std::uint32_t card_image_magic = 0x4943'4B41;  // "AKCI" as little-endian bytes
inline constexpr std::uint16_t card_image_version = 1;
inline constexpr std::size_t card_image_header_size = 0x48;
inline constexpr std::uint64_t max_card_uki_size = std::uint64_t{128} << 20;
inline constexpr std::uint64_t card_root_block = 4096;
inline constexpr std::uint16_t card_image_debug = 0x0001;
inline constexpr std::uint16_t known_card_image_flags = card_image_debug;

using VerityRootHash = std::array<std::byte, 32>;

struct CardImageHeader {
    std::uint16_t flags{0};
    std::uint64_t uki_a_size{0};
    std::uint64_t uki_b_size{0};
    std::uint64_t root_size{0};
    std::uint64_t hash_offset{0};
    VerityRootHash root_hash{};
    [[nodiscard]] auto debug() const noexcept -> bool { return (flags & card_image_debug) != 0; }
    friend auto operator==(const CardImageHeader&, const CardImageHeader&) -> bool = default;
};

// A decoded image: the header and views of its parts, into the bytes
// given to decode_card_image.
struct CardImage {
    CardImageHeader header;
    std::span<const std::byte> uki_a;
    std::span<const std::byte> uki_b;
    std::span<const std::byte> root;
};

namespace detail {

[[nodiscard]] inline auto check_card_image(const CardImageHeader& h) noexcept
    -> std::expected<void, DecodeError> {
    if ((h.flags & ~known_card_image_flags) != 0) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    // Each size is bounded before the sum, so the sum cannot wrap.
    if (h.uki_a_size == 0 || h.uki_a_size > max_card_uki_size || h.uki_b_size == 0 ||
        h.uki_b_size > max_card_uki_size || h.root_size == 0 || h.root_size > max_host_image_size ||
        h.root_size % card_root_block != 0 || h.hash_offset == 0 ||
        h.hash_offset % card_root_block != 0 || h.hash_offset >= h.root_size ||
        card_image_header_size + h.uki_a_size + h.uki_b_size + h.root_size > max_host_image_size) {
        return std::unexpected(DecodeError::bad_payload_size);
    }
    if (std::ranges::all_of(h.root_hash, [](std::byte b) { return b == std::byte{0}; })) {
        return std::unexpected(DecodeError::bad_id);
    }
    return {};
}

}  // namespace detail

[[nodiscard]] inline auto encode_card_image_header(const CardImageHeader& h)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_card_image(h); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(card_image_header_size);
    wire::Writer w{out};
    w.le32(card_image_magic);
    w.le16(card_image_version);
    w.le16(h.flags);
    w.le64(h.uki_a_size);
    w.le64(h.uki_b_size);
    w.le64(h.root_size);
    w.le64(h.hash_offset);
    w.bytes(h.root_hash);
    return out;
}

// Strict: the sizes must account for every byte.
[[nodiscard]] inline auto decode_card_image(std::span<const std::byte> bytes)
    -> std::expected<CardImage, DecodeError> {
    if (bytes.size() < card_image_header_size) {
        return std::unexpected(DecodeError::truncated);
    }
    wire::Reader r{bytes.first(card_image_header_size)};
    const auto magic = r.le32().value_or(0);
    const auto version = r.le16().value_or(0);
    CardImageHeader h;
    h.flags = r.le16().value_or(0);
    h.uki_a_size = r.le64().value_or(0);
    h.uki_b_size = r.le64().value_or(0);
    h.root_size = r.le64().value_or(0);
    h.hash_offset = r.le64().value_or(0);
    std::ranges::copy(r.bytes(h.root_hash.size()).value_or(std::span<const std::byte>{}),
                      h.root_hash.begin());
    if (magic != card_image_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (version != card_image_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (auto ok = detail::check_card_image(h); !ok) {
        return std::unexpected(ok.error());
    }
    const auto body = bytes.subspan(card_image_header_size);
    const auto parts = h.uki_a_size + h.uki_b_size + h.root_size;
    if (body.size() < parts) {
        return std::unexpected(DecodeError::truncated);
    }
    if (body.size() > parts) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    return CardImage{.header = h,
                     .uki_a = body.first(h.uki_a_size),
                     .uki_b = body.subspan(h.uki_a_size, h.uki_b_size),
                     .root = body.subspan(h.uki_a_size + h.uki_b_size, h.root_size)};
}

}  // namespace ak::proto
