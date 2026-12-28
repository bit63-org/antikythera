// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Reading an image manifest a piece at a time (kythira
// khold-block-service tasks 27-28, design "Phase 2: restore, hydration and
// clones"). A version 2 manifest may hold 2^24 chunk digests (512 MiB) for
// a 16 TiB snapshot, more than a reader should hold at once; this decodes
// it from consecutive pieces with no table in memory.
//
// ManifestStream checks the header as soon as it has it (decode_manifest_
// header: every field, the count before anything is sized), then hands
// each digest to `visit` in table order, hashing every byte as it goes.
// The digests it hands out are NOT yet trusted: only finish() checks the
// manifest's SHA-256 against its name and that the table ended exactly
// where the header said. A caller keeps what it is given somewhere it can
// throw away (a scratch file, the digests of one column) and acts on it
// only once finish() succeeds. Errors are sticky: after one, every call
// returns it.
//
// stream_manifest() drives a ManifestStream from an ObjectStore with
// ranged GETs of at most `piece_bytes`, after a HEAD whose size it bounds
// by the largest manifest of either version before reading any of it.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <variant>

#include "objstore/image_manifest.hpp"
#include "objstore/object_store.hpp"

namespace ak::objstore {

class ManifestStream {
public:
    using Visit = std::function<void(std::uint32_t index, const ImageDigest& digest)>;

    ManifestStream(const ImageDigest& name, Visit visit);
    ManifestStream(const ManifestStream&) = delete;
    auto operator=(const ManifestStream&) -> ManifestStream& = delete;
    ManifestStream(ManifestStream&&) noexcept;
    auto operator=(ManifestStream&&) noexcept -> ManifestStream&;
    ~ManifestStream();

    // The next bytes of the manifest, in order.
    [[nodiscard]] auto feed(std::span<const std::byte> bytes) -> std::expected<void, ManifestError>;
    // After the last byte: the header, once the length and name check out.
    [[nodiscard]] auto finish() -> std::expected<ManifestHeader, ManifestError>;
    // The header once it has been read and checked (still unnamed).
    [[nodiscard]] auto header() const noexcept -> const std::optional<ManifestHeader>& {
        return _header;
    }
    // Bytes fed so far.
    [[nodiscard]] auto consumed() const noexcept -> std::uint64_t { return _consumed; }

private:
    struct Hash;
    auto fail(ManifestError e) -> std::expected<void, ManifestError>;

    ImageDigest _name;
    Visit _visit;
    std::unique_ptr<Hash> _hash;
    std::array<std::byte, manifest_header_size_chunked> _head{};
    std::size_t _head_len{0};
    std::optional<ManifestHeader> _header;
    ImageDigest _digest{};
    std::size_t _digest_len{0};
    std::uint32_t _next{0};
    std::uint64_t _consumed{0};
    std::optional<ManifestError> _error;
};

using StreamError = std::variant<FetchError, ManifestError>;

[[nodiscard]] auto to_string(const StreamError& e) noexcept -> const char*;

inline constexpr std::size_t default_manifest_piece = std::size_t{1} << 20U;  // 1 MiB

// Streams the manifest at `key`, which must be named `name`, through
// `visit` (see ManifestStream: its digests count only once this returns a
// header). Memory is one piece of at most `piece_bytes` (non-zero).
[[nodiscard]] auto stream_manifest(ObjectStore& store, std::string_view key,
                                   const ImageDigest& name, ObjectStore::Clock::time_point deadline,
                                   const ManifestStream::Visit& visit,
                                   std::size_t piece_bytes = default_manifest_piece)
    -> std::expected<ManifestHeader, StreamError>;

}  // namespace ak::objstore
