// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A host image beside its signed HostImage descriptor (proto/host_image.hpp):
// a helm guest's, a storage VM's or a service VM's. hull checks one before
// it boots a guest from it; ak-image-sign checks the release pipeline's
// result the same way. Apart from the helm supervisor, which first used
// these, so that a build without CONFIG_AK_CARDLESS_HOSTS
// (.kiro/specs/cardless-host-option/) still checks every kind: like the
// descriptor codec, the check does not depend on the build.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <span>

#include "hull/signature_verifier.hpp"
#include "proto/host_image.hpp"

namespace ak::hull {

// --- The image ------------------------------------------------------------------

enum class HelmImageError : std::uint8_t {
    unreadable,     // the image or its descriptor could not be read
    undecodable,    // the descriptor does not decode
    wrong_kind,     // a valid descriptor, but not of a helm guest image
    unknown_key,    // no helm image key has its key ID
    bad_signature,  // the signature does not verify
    wrong_size,     // the image's length is not the descriptor's
    wrong_digest,   // the image's SHA-256 is not the descriptor's
    wrong_service,  // a service VM image signed for another service
};

[[nodiscard]] auto to_string(HelmImageError e) noexcept -> const char*;

// Checks that `image` is the one `descriptor` describes: a descriptor of
// `kind`, its size and its digest. Not its signature, so not enough to
// start a guest from; hull-init reports it at boot (task 10c).
[[nodiscard]] auto match_host_image(proto::HostImageKind kind,
                                    std::span<const std::byte> descriptor,
                                    std::span<const std::byte> image)
    -> std::expected<proto::HostImage, HelmImageError>;
[[nodiscard]] auto match_helm_guest_image(std::span<const std::byte> descriptor,
                                          std::span<const std::byte> image)
    -> std::expected<proto::HostImage, HelmImageError>;

// Reads `image` and its descriptor beside it (as load_helm_guest_image
// below) and matches them, without the signature.
[[nodiscard]] auto inspect_host_image(proto::HostImageKind kind, const std::filesystem::path& image)
    -> std::expected<proto::HostImage, HelmImageError>;
[[nodiscard]] auto inspect_helm_guest_image(const std::filesystem::path& image)
    -> std::expected<proto::HostImage, HelmImageError>;

// Checks a host image of `kind` (a helm guest's, a storage VM's) against
// its descriptor and the image keys; the descriptor when both hold.
[[nodiscard]] auto verify_host_image(proto::HostImageKind kind,
                                     std::span<const std::byte> descriptor,
                                     std::span<const std::byte> image,
                                     const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;
// Reads `image` and its descriptor (`image` with ".akhi" appended) and
// checks them as verify_host_image does.
[[nodiscard]] auto load_host_image(proto::HostImageKind kind, const std::filesystem::path& image,
                                   const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;

// Checks a helm guest image against its descriptor and the helm image
// keys; the descriptor when both hold.
[[nodiscard]] auto verify_helm_guest_image(std::span<const std::byte> descriptor,
                                           std::span<const std::byte> image,
                                           const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;

// Reads `image` and its descriptor (`image` with ".akhi.raw" appended) and
// checks them. Reads at most proto::max_host_image_size bytes of image.
[[nodiscard]] auto load_helm_guest_image(const std::filesystem::path& image,
                                         const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;

}  // namespace ak::hull
