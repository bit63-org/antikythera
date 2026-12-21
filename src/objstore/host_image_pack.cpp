// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "objstore/host_image_pack.hpp"

#include <algorithm>

namespace ak::objstore {

namespace {

[[nodiscard]] auto padded(std::uint64_t size) noexcept -> std::uint64_t {
    return (size + host_block_size - 1) / host_block_size * host_block_size;
}

[[nodiscard]] auto all_zero(std::span<const std::byte> b) noexcept -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

}  // namespace

auto pack_host_manifest(std::span<const std::byte> image)
    -> std::expected<PackedHostManifest, ManifestError> {
    if (image.empty()) {
        return std::unexpected(ManifestError::bad_image_size);
    }
    PackedHostManifest out;
    auto& m = out.manifest;
    m.logical_block_size = host_block_size;
    m.chunk_shift = default_chunk_shift;
    m.image_bytes = padded(image.size());
    const auto count = (m.image_bytes + m.chunk_size() - 1) >> m.chunk_shift;
    if (count > max_image_chunks) {
        return std::unexpected(ManifestError::bad_chunk_count);
    }
    m.chunks.resize(static_cast<std::size_t>(count));
    std::vector<std::byte> chunk;
    for (std::uint32_t i = 0; i < m.chunk_count(); ++i) {
        const auto offset = m.chunk_offset(i);
        const auto stored = host_chunk_stored(m, image.size(), i);
        const auto part =
            image.subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(stored));
        if (all_zero(part)) {
            continue;  // a hole: padding is zeros too
        }
        chunk.assign(part.begin(), part.end());
        chunk.resize(static_cast<std::size_t>(m.chunk_length(i)), std::byte{0});
        auto d = sha256_digest(chunk);
        if (!d) {
            return std::unexpected(d.error());
        }
        m.chunks[i] = *d;
    }
    auto bytes = encode_manifest(m);
    if (!bytes) {
        return std::unexpected(bytes.error());
    }
    out.bytes = std::move(*bytes);
    auto name = sha256_digest(out.bytes);
    auto digest = sha256_digest(image);
    if (!name || !digest) {
        return std::unexpected(ManifestError::crypto_failure);
    }
    out.name = *name;
    out.image_digest = *digest;
    return out;
}

auto fits_host_image(const ImageManifest& m, std::uint64_t size) noexcept -> bool {
    return size != 0 && !m.encrypted && !m.chunked && m.logical_block_size == host_block_size &&
           m.image_bytes == padded(size);
}

auto host_chunk_stored(const ImageManifest& m, std::uint64_t size, std::uint32_t index) noexcept
    -> std::uint64_t {
    const auto offset = m.chunk_offset(index);
    if (index >= m.chunk_count() || offset >= size) {
        return 0;
    }
    return std::min(m.chunk_length(index), size - offset);
}

auto host_chunk_matches(const ImageManifest& m, std::uint64_t size, std::uint32_t index,
                        std::span<const std::byte> stored) -> bool {
    if (index >= m.chunk_count() || stored.size() != host_chunk_stored(m, size, index)) {
        return false;
    }
    if (m.is_hole(index)) {
        return all_zero(stored);
    }
    std::vector<std::byte> chunk(stored.begin(), stored.end());
    chunk.resize(static_cast<std::size_t>(m.chunk_length(index)), std::byte{0});
    return chunk_matches(m, index, chunk);
}

}  // namespace ak::objstore
