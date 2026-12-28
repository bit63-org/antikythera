// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HostRelease: the signed record that ties a host image to the AKIMAGE
// manifest of its chunks (kythira .kiro/specs/fleet-cells/ Requirement 8.1,
// design "Host boot", task 9).
//
// A HostImage descriptor (proto/host_image.hpp) pins the whole image by
// its SHA-256, which helm can check only once every byte has arrived. A
// cell boots from rack caches that fetch each chunk once and serve it to
// the whole rack, so a cache is never trusted: helm checks every chunk as
// it arrives, against a manifest whose name the release key signed here.
// A bad chunk is then refetched from the next source at once, instead of
// failing the whole image at the end.
//
// The release is signed by an image key, like the descriptor, and helm
// accepts it only when it names exactly the assigned descriptor's image
// (digest, size, kind and version), so a release cannot carry an image
// past a descriptor the controller did not assign.
//
// `channel` and `min_firmware` are the release pipeline's and the
// controller's (rollout channel, lowest board firmware the image runs
// on); helm passes them through and does not act on them, because the
// controller picks the image a server boots (fleet-cells task 9,
// option A: hosts boot through helm, with no host-side boot loader).
//
// Layout (little-endian, fixed 0xA0 bytes):
//   0x00  magic          u32  'AKHR'
//   0x04  version        u16  frame format version (1)
//   0x06  key_id         u16  image signing key; non-zero
//   0x08  image_version  u64  non-zero; the release's number
//   0x10  size           u64  image bytes, 1 .. max_host_image_size
//   0x18  kind           u8   HostImageKind
//   0x19  channel        u8   rollout channel (0 none)
//   0x1A  service        u8   as HostImage's: kind service_vm's
//                             ServiceKind, else zero
//   0x1B  reserved       u8   zero
//   0x1C  min_firmware   u32  lowest board firmware (0 any)
//   0x20  digest         [32] SHA-256 of the image bytes; never all zero
//   0x40  manifest       [32] the AKIMAGE manifest's name (its SHA-256);
//                             never all zero
//   0x60  signature      [64] Ed25519 over bytes [0x00, 0x60)
//
// The image's objects in a boot store (cell boot server or rack cache),
// all under v1/images/<hex digest>/:
//
//   release   this record
//   manifest  the AKIMAGE manifest (version 1, unencrypted): its image
//             bytes are `size` rounded up to the manifest's logical block
//             size, the tail zero
//   data      the image itself, exactly `size` bytes (as before releases
//             existed, so a store without them still serves whole images)

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"
#include "proto/host_image.hpp"

namespace ak::proto {

inline constexpr std::uint32_t host_release_magic = 0x5248'4B41;  // "AKHR" as little-endian bytes
inline constexpr std::uint16_t host_release_version = 1;
inline constexpr std::size_t host_release_signed_size = 0x60;
inline constexpr std::size_t host_release_size = host_release_signed_size + ed25519_signature_size;

struct HostRelease {
    KeyId key_id{no_key_id};
    std::uint64_t image_version{0};
    std::uint64_t size{0};
    HostImageKind kind{HostImageKind::hull};
    std::uint8_t channel{0};
    std::uint32_t min_firmware{0};
    ImageDigest digest{};
    ImageDigest manifest{};
    Ed25519Signature signature{};
    ServiceKind service{};  // as HostImage::service
    friend auto operator==(const HostRelease&, const HostRelease&) -> bool = default;
};

[[nodiscard]] inline auto host_release_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return frame.first(std::min(frame.size(), host_release_signed_size));
}

inline auto set_host_release_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (frame.size() == host_release_size) {
        std::ranges::copy(signature, frame.begin() + host_release_signed_size);
    }
}

// True if the release names exactly the image `image` describes.
[[nodiscard]] inline auto release_matches(const HostRelease& r, const HostImage& image) noexcept
    -> bool {
    return r.image_version == image.image_version && r.size == image.size && r.kind == image.kind &&
           r.service == image.service && r.digest == image.digest;
}

// v1/images/<hex digest>/release and v1/images/<hex digest>/manifest.
[[nodiscard]] inline auto host_release_key(const ImageDigest& d) -> std::string {
    return "v1/images/" + digest_hex(d) + "/release";
}
[[nodiscard]] inline auto host_manifest_key(const ImageDigest& d) -> std::string {
    return "v1/images/" + digest_hex(d) + "/manifest";
}

namespace detail {

[[nodiscard]] inline auto check_host_release(const HostRelease& h) noexcept
    -> std::expected<void, DecodeError> {
    if (h.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (h.image_version == 0) {
        return std::unexpected(DecodeError::bad_generation);
    }
    if (h.size == 0 || h.size > max_host_image_size) {
        return std::unexpected(DecodeError::bad_payload_size);
    }
    if (!known(h.kind)) {
        return std::unexpected(DecodeError::unknown_value);
    }
    if (h.kind == HostImageKind::service_vm ? !known(h.service) : h.service != ServiceKind{}) {
        return std::unexpected(DecodeError::bad_service_vm);
    }
    if (all_zero(h.digest) || all_zero(h.manifest)) {
        return std::unexpected(DecodeError::bad_id);
    }
    return {};
}

}  // namespace detail

// Strict decode. Does not verify the signature: helm verifies
// host_release_signed_bytes(frame) against `signature` under `key_id` with
// its image keys.
[[nodiscard]] inline auto decode_host_release(std::span<const std::byte> bytes)
    -> std::expected<HostRelease, DecodeError> {
    if (bytes.size() < host_release_size) {
        return std::unexpected(DecodeError::truncated);
    }
    if (bytes.size() > host_release_size) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    // The length is exact, so these reads cannot fail.
    wire::Reader r{bytes};
    const auto magic = r.le32().value_or(0);
    const auto version = r.le16().value_or(0);
    HostRelease h;
    h.key_id = r.le16().value_or(0);
    h.image_version = r.le64().value_or(0);
    h.size = r.le64().value_or(0);
    h.kind = static_cast<HostImageKind>(r.u8().value_or(0));
    h.channel = r.u8().value_or(0);
    h.service = static_cast<ServiceKind>(r.u8().value_or(0));
    const bool zero = r.u8().value_or(1) == 0;
    h.min_firmware = r.le32().value_or(0);
    std::ranges::copy(r.bytes(image_digest_size).value_or(std::span<const std::byte>{}),
                      h.digest.begin());
    std::ranges::copy(r.bytes(image_digest_size).value_or(std::span<const std::byte>{}),
                      h.manifest.begin());
    std::ranges::copy(r.bytes(ed25519_signature_size).value_or(std::span<const std::byte>{}),
                      h.signature.begin());
    if (magic != host_release_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (version != host_release_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (!zero) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (auto ok = detail::check_host_release(h); !ok) {
        return std::unexpected(ok.error());
    }
    return h;
}

// Encodes a HostRelease (with whatever is in `signature`), enforcing every
// rule decode_host_release checks.
[[nodiscard]] inline auto encode_host_release(const HostRelease& h)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_host_release(h); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(host_release_size);
    wire::Writer w{out};
    w.le32(host_release_magic);
    w.le16(host_release_version);
    w.le16(h.key_id);
    w.le64(h.image_version);
    w.le64(h.size);
    w.u8(static_cast<std::uint8_t>(h.kind));
    w.u8(h.channel);
    w.u8(static_cast<std::uint8_t>(h.service));
    w.u8(0);
    w.le32(h.min_firmware);
    w.bytes(h.digest);
    w.bytes(h.manifest);
    w.bytes(h.signature);
    return out;
}

}  // namespace ak::proto
