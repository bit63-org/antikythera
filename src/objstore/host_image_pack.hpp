// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Host images as AKIMAGE chunks (kythira .kiro/specs/fleet-cells/
// Requirement 8.1, task 9; proto/host_release.hpp).
//
// A host image (a hull UKI, say) is served from boot stores as one data
// object of exactly its size, with a version 1, unencrypted AKIMAGE
// manifest beside it so every chunk can be checked as it arrives. AKIMAGE
// counts whole logical blocks, so the manifest's image is the host image
// padded with zeros to a 512-byte block; the padding is never stored or
// fetched. Each chunk's digest is taken over the chunk as the manifest
// sees it, padding included, and a chunk of zeros is a hole, as in any
// AKIMAGE.
//
//   pack_host_manifest   the manifest of an image held in memory, and its
//                        name, deterministically (1 MiB chunks)
//   fits_host_image      whether a manifest from a boot store describes an
//                        image of `size` bytes in exactly that form
//   host_chunk_stored    how many bytes of chunk `index` the data object
//                        holds (the chunk less any padding)
//   host_chunk_matches   checks fetched chunk bytes, padding them first

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include "objstore/image_manifest.hpp"

namespace ak::objstore {

inline constexpr std::uint32_t host_block_size = 512;

struct PackedHostManifest {
    ImageManifest manifest;
    std::vector<std::byte> bytes;  // the manifest object
    ImageDigest name{};            // SHA-256 of bytes
    ImageDigest image_digest{};    // SHA-256 of the image itself
};

[[nodiscard]] auto pack_host_manifest(std::span<const std::byte> image)
    -> std::expected<PackedHostManifest, ManifestError>;

[[nodiscard]] auto fits_host_image(const ImageManifest& m, std::uint64_t size) noexcept -> bool;

[[nodiscard]] auto host_chunk_stored(const ImageManifest& m, std::uint64_t size,
                                     std::uint32_t index) noexcept -> std::uint64_t;

[[nodiscard]] auto host_chunk_matches(const ImageManifest& m, std::uint64_t size,
                                      std::uint32_t index, std::span<const std::byte> stored)
    -> bool;

}  // namespace ak::objstore
