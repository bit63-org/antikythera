// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// ModelProfile: the signed record that holds one server model's
// configuration, so one hull image boots every model of a fleet
// (.kiro/specs/host-model-profiles/ Requirement 2, design "The record",
// task 1).
//
// hull's allow-list (hull.conf: the mailbox function, backplane slots,
// SR-IOV boards, and on a cardless host the helm group, software boards
// and service VM drives) used to be baked into the UKI's initramfs, so
// Secure Boot covered it and every model needed its own image. It now
// travels here, signed by the fleet's image key, and the Provisioning
// frame (proto/provisioning.hpp, version 4) names the profile's SHA-256,
// so the PCR 15 measurement of the frame covers which profile a host
// booted. hull checks the profile's digest against the frame, then the
// signature, then each section's digest, before it parses a byte of the
// allow-list (hull/model_profile.hpp).
//
// Only the header is signed, so the signed bytes are 160, far under AWS
// KMS's 4096-byte RAW message limit, and the release pipeline signs a
// profile with the same call it signs descriptors (64) and releases (96)
// with. The sections are bound to the header by their SHA-256.
//
// Layout (little-endian):
//   0x00  magic        u32  'AKMP'
//   0x04  version      u16  1
//   0x06  key_id       u16  image key that signed it; non-zero
//   0x08  release      u64  the release's image_version it was built for;
//                           non-zero (hull does not compare it with
//                           anything: the attestation does)
//   0x10  model        [24] ASCII [a-z0-9-], NUL padded, non-empty, not
//                           starting with '-'
//   0x28  hull_len     u32  bytes of the hull section, 1 .. max_model_section_size
//   0x2C  helm_len     u32  bytes of the helm guest section (0 = none)
//   0x30  card_len     u32  bytes of the card section (0 = none)
//   0x34  reserved     u32  zero
//   0x38  hull_sha256  [32] never all zero
//   0x58  helm_sha256  [32] all zero exactly when helm_len is 0
//   0x78  card_sha256  [32] all zero exactly when card_len is 0
//   0x98  reserved     [8]  zero
//   0xA0  signature    [64] Ed25519 over [0x00, 0xA0)
//   0xE0  sections     hull, then helm, then card, back to back; nothing
//                      after them
//
// Each section is text in the format its reader already parses (hull's
// hull.conf, helm's helm.conf, ak-card-init's init.conf): printable ASCII
// lines, each ending in '\n'. The codec checks lengths and that the
// sections are such text; it does not compute digests (proto has no
// hashing: hull/model_profile.hpp does, with OpenSSL) or read what the
// lines mean.
//
// Objects in a boot store: v1/profiles/<hex SHA-256 of the whole record>.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"
#include "proto/host_image.hpp"

namespace ak::proto {

inline constexpr std::uint32_t model_profile_magic = 0x504D'4B41;  // "AKMP" as little-endian bytes
inline constexpr std::uint16_t model_profile_version = 1;
inline constexpr std::size_t model_profile_signed_size = 0xA0;
inline constexpr std::size_t model_profile_header_size =
    model_profile_signed_size + ed25519_signature_size;
inline constexpr std::size_t model_name_size = 24;
// As hull's max_config_bytes: a hull section hull would refuse to read
// is refused here first.
inline constexpr std::size_t max_model_section_size = 64U * 1024U;
inline constexpr std::size_t max_model_profile_size =
    model_profile_header_size + 3 * max_model_section_size;

struct ModelProfile {
    KeyId key_id{no_key_id};
    std::uint64_t release{0};
    std::string model{};
    std::string hull{};  // hull.conf lines; never empty
    std::string helm{};  // the helm guest's helm.conf lines; empty = none
    std::string card{};  // ak-card-init's init lines; empty = none
    ImageDigest hull_sha256{};
    ImageDigest helm_sha256{};
    ImageDigest card_sha256{};
    Ed25519Signature signature{};
    friend auto operator==(const ModelProfile&, const ModelProfile&) -> bool = default;
};

[[nodiscard]] inline auto model_profile_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return frame.first(std::min(frame.size(), model_profile_signed_size));
}

inline auto set_model_profile_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (frame.size() >= model_profile_header_size) {
        std::ranges::copy(signature, frame.begin() + model_profile_signed_size);
    }
}

// v1/profiles/<hex digest>, the digest being SHA-256 of the whole record.
[[nodiscard]] inline auto model_profile_key(const ImageDigest& d) -> std::string {
    return "v1/profiles/" + digest_hex(d);
}

// The size of the profile whose first bytes are `head`, from its section
// lengths, or 0 when the head is shorter than the header or a length is
// out of range (decoding then reports why). Lets a reader that holds a
// frame followed by a profile find where the profile ends.
[[nodiscard]] inline auto model_profile_size(std::span<const std::byte> head) noexcept
    -> std::size_t {
    if (head.size() < model_profile_header_size) {
        return 0;
    }
    wire::Reader r{head.subspan(0x28)};
    std::size_t total = model_profile_header_size;
    for (int i = 0; i < 3; ++i) {
        const auto len = r.le32().value_or(0);
        if (len > max_model_section_size) {
            return 0;
        }
        total += len;
    }
    return total;
}

// Whether `name` may name a model: 1 to 24 of [a-z0-9-], not starting with '-'.
[[nodiscard]] inline auto valid_model_name(std::string_view name) noexcept -> bool {
    return !name.empty() && name.size() <= model_name_size && name.front() != '-' &&
           std::ranges::all_of(name, [](char c) {
               return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
           });
}

// Whether `text` is printable ASCII lines, each ending in '\n'. Empty text
// passes (an absent section).
[[nodiscard]] inline auto model_section_text(std::string_view text) noexcept -> bool {
    return text.empty() || (text.back() == '\n' && std::ranges::all_of(text, [](char c) {
                                return c == '\n' || (c >= 0x20 && c <= 0x7E);
                            }));
}

namespace detail {

[[nodiscard]] inline auto check_model_profile(const ModelProfile& p) noexcept
    -> std::expected<void, DecodeError> {
    if (p.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (p.release == 0) {
        return std::unexpected(DecodeError::bad_generation);
    }
    if (!valid_model_name(p.model)) {
        return std::unexpected(DecodeError::bad_model_profile);
    }
    if (p.hull.empty() || p.hull.size() > max_model_section_size ||
        p.helm.size() > max_model_section_size || p.card.size() > max_model_section_size) {
        return std::unexpected(DecodeError::bad_model_profile);
    }
    if (detail::all_zero(p.hull_sha256) || detail::all_zero(p.helm_sha256) != p.helm.empty() ||
        detail::all_zero(p.card_sha256) != p.card.empty()) {
        return std::unexpected(DecodeError::bad_model_profile);
    }
    if (!model_section_text(p.hull) || !model_section_text(p.helm) || !model_section_text(p.card)) {
        return std::unexpected(DecodeError::bad_text);
    }
    return {};
}

}  // namespace detail

// Strict decode. Checks neither the signature nor the section digests:
// hull::verify_model_profile() does both.
[[nodiscard]] inline auto decode_model_profile(std::span<const std::byte> bytes)
    -> std::expected<ModelProfile, DecodeError> {
    if (bytes.size() < model_profile_header_size) {
        return std::unexpected(DecodeError::truncated);
    }
    wire::Reader r{bytes};
    const auto magic = r.le32().value_or(0);
    const auto version = r.le16().value_or(0);
    if (magic != model_profile_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (version != model_profile_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    ModelProfile p;
    p.key_id = r.le16().value_or(0);
    p.release = r.le64().value_or(0);
    const auto name = r.bytes(model_name_size).value_or(std::span<const std::byte>{});
    const auto hull_len = r.le32().value_or(0);
    const auto helm_len = r.le32().value_or(0);
    const auto card_len = r.le32().value_or(0);
    bool zero = r.le32().value_or(1) == 0;
    std::ranges::copy(r.bytes(image_digest_size).value_or(std::span<const std::byte>{}),
                      p.hull_sha256.begin());
    std::ranges::copy(r.bytes(image_digest_size).value_or(std::span<const std::byte>{}),
                      p.helm_sha256.begin());
    std::ranges::copy(r.bytes(image_digest_size).value_or(std::span<const std::byte>{}),
                      p.card_sha256.begin());
    zero = zero && detail::all_zero(r.bytes(8).value_or(std::span<const std::byte>{}));
    std::ranges::copy(r.bytes(ed25519_signature_size).value_or(std::span<const std::byte>{}),
                      p.signature.begin());
    if (!zero) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    // The name is NUL padded: text up to the first NUL, nothing but NULs after.
    const auto* chars = reinterpret_cast<const char*>(name.data());
    const std::string_view padded{chars, name.size()};
    const auto end = padded.find('\0');
    p.model.assign(padded.substr(0, end));
    if (end != std::string_view::npos &&
        padded.find_first_not_of('\0', end) != std::string_view::npos) {
        return std::unexpected(DecodeError::bad_model_profile);
    }
    if (hull_len > max_model_section_size || helm_len > max_model_section_size ||
        card_len > max_model_section_size) {
        return std::unexpected(DecodeError::bad_model_profile);
    }
    const std::size_t size = model_profile_header_size + hull_len + helm_len + card_len;
    if (bytes.size() < size) {
        return std::unexpected(DecodeError::truncated);
    }
    if (bytes.size() > size) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    const auto take = [&r](std::uint32_t len) {
        const auto b = r.bytes(len).value_or(std::span<const std::byte>{});
        return std::string{reinterpret_cast<const char*>(b.data()), b.size()};
    };
    p.hull = take(hull_len);
    p.helm = take(helm_len);
    p.card = take(card_len);
    if (auto ok = detail::check_model_profile(p); !ok) {
        return std::unexpected(ok.error());
    }
    return p;
}

// Encodes a ModelProfile (with whatever is in `signature` and the digest
// fields, which the caller computes), enforcing every rule
// decode_model_profile checks.
[[nodiscard]] inline auto encode_model_profile(const ModelProfile& p)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_model_profile(p); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(model_profile_header_size + p.hull.size() + p.helm.size() + p.card.size());
    wire::Writer w{out};
    w.le32(model_profile_magic);
    w.le16(model_profile_version);
    w.le16(p.key_id);
    w.le64(p.release);
    std::array<std::byte, model_name_size> name{};
    std::ranges::copy(std::as_bytes(std::span{p.model}), name.begin());
    w.bytes(name);
    w.le32(static_cast<std::uint32_t>(p.hull.size()));
    w.le32(static_cast<std::uint32_t>(p.helm.size()));
    w.le32(static_cast<std::uint32_t>(p.card.size()));
    w.le32(0);
    w.bytes(p.hull_sha256);
    w.bytes(p.helm_sha256);
    w.bytes(p.card_sha256);
    w.bytes(std::array<std::byte, 8>{});
    w.bytes(p.signature);
    w.bytes(std::as_bytes(std::span{p.hull}));
    w.bytes(std::as_bytes(std::span{p.helm}));
    w.bytes(std::as_bytes(std::span{p.card}));
    return out;
}

}  // namespace ak::proto
