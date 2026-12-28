// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the streamed manifest decoder (kythira khold-block-service tasks
// 27-28): the same untrusted bytes as fuzz_image_manifest, fed in pieces
// whose sizes the input picks. Named by its own SHA-256, a stream must
// accept exactly what decode_manifest accepts, hand out exactly its chunk
// table in order, and agree on the header.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <span>
#include <vector>

#include "objstore/image_manifest.hpp"
#include "objstore/manifest_stream.hpp"

namespace objstore = ak::objstore;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 1) {
        return 0;
    }
    // The first byte picks the piece size; the rest is the manifest.
    const auto piece = static_cast<std::size_t>(data[0]) + 1;
    const auto raw = std::as_bytes(std::span{data + 1, size - 1});
    const auto name = objstore::sha256_digest(raw);
    if (!name) {
        return 0;
    }
    std::vector<objstore::ImageDigest> seen;
    objstore::ManifestStream stream{*name, [&](std::uint32_t index, const auto& d) {
                                        if (index != seen.size()) {
                                            std::abort();
                                        }
                                        seen.push_back(d);
                                    }};
    bool fed = true;
    for (std::size_t at = 0; at < raw.size() && fed; at += piece) {
        fed = stream.feed(raw.subspan(at, std::min(piece, raw.size() - at))).has_value();
    }
    const std::expected<objstore::ManifestHeader, objstore::ManifestError> streamed =
        fed ? stream.finish()
            : std::expected<objstore::ManifestHeader, objstore::ManifestError>{
                  std::unexpected(objstore::ManifestError::truncated)};
    const auto whole = objstore::decode_manifest(raw);
    if (streamed.has_value() != whole.has_value()) {
        std::abort();
    }
    if (whole && (seen != whole->chunks || *streamed != objstore::header_of(*whole))) {
        std::abort();
    }
    return 0;
}
