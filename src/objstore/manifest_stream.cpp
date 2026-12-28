// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "objstore/manifest_stream.hpp"

#include <algorithm>
#include <utility>
#include <vector>

#include <openssl/evp.h>

namespace ak::objstore {

namespace {

// Bytes into the header at which the version (u16 at 8) is known.
constexpr std::size_t version_known = 10;
constexpr std::size_t version_offset = 8;

}  // namespace

struct ManifestStream::Hash {
    struct Free {
        auto operator()(EVP_MD_CTX* c) const noexcept -> void { EVP_MD_CTX_free(c); }
    };
    std::unique_ptr<EVP_MD_CTX, Free> ctx{EVP_MD_CTX_new()};
    bool ok{ctx != nullptr && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1};
};

ManifestStream::ManifestStream(const ImageDigest& name, Visit visit)
    : _name{name}, _visit{std::move(visit)}, _hash{std::make_unique<Hash>()} {}
ManifestStream::ManifestStream(ManifestStream&&) noexcept = default;
auto ManifestStream::operator=(ManifestStream&&) noexcept -> ManifestStream& = default;
ManifestStream::~ManifestStream() = default;

auto ManifestStream::fail(ManifestError e) -> std::expected<void, ManifestError> {
    _error = e;
    return std::unexpected(e);
}

auto ManifestStream::feed(std::span<const std::byte> bytes) -> std::expected<void, ManifestError> {
    if (_error) {
        return std::unexpected(*_error);
    }
    if (!_hash->ok) {
        return fail(ManifestError::crypto_failure);
    }
    if (bytes.empty()) {
        return {};
    }
    // Past the end the header promised: refuse before hashing more.
    if (_header && bytes.size() > _header->manifest_size() - _consumed) {
        return fail(ManifestError::wrong_size);
    }
    if (EVP_DigestUpdate(_hash->ctx.get(), bytes.data(), bytes.size()) != 1) {
        return fail(ManifestError::crypto_failure);
    }
    while (!_header && !bytes.empty()) {
        // The header's length depends on its version.
        std::size_t need = version_known;
        if (_head_len >= version_known) {
            const auto v = static_cast<std::uint16_t>(
                std::to_integer<unsigned>(_head[version_offset]) |
                (std::to_integer<unsigned>(_head[version_offset + 1]) << 8U));
            need =
                v == manifest_version_chunked ? manifest_header_size_chunked : manifest_header_size;
        }
        const auto n = std::min(need - _head_len, bytes.size());
        std::copy_n(bytes.begin(), n, _head.begin() + static_cast<std::ptrdiff_t>(_head_len));
        _head_len += n;
        _consumed += n;
        bytes = bytes.subspan(n);
        if (_head_len == need && need != version_known) {
            auto h = decode_manifest_header(std::span{_head}.first(_head_len));
            if (!h) {
                return fail(h.error());
            }
            _header = *h;
            if (bytes.size() > _header->manifest_size() - _consumed) {
                return fail(ManifestError::wrong_size);
            }
        }
    }
    while (!bytes.empty()) {
        const auto n = std::min(image_digest_size - _digest_len, bytes.size());
        std::copy_n(bytes.begin(), n, _digest.begin() + static_cast<std::ptrdiff_t>(_digest_len));
        _digest_len += n;
        _consumed += n;
        bytes = bytes.subspan(n);
        if (_digest_len == image_digest_size) {
            if (_visit) {
                _visit(_next, _digest);
            }
            ++_next;
            _digest_len = 0;
        }
    }
    return {};
}

auto ManifestStream::finish() -> std::expected<ManifestHeader, ManifestError> {
    if (_error) {
        return std::unexpected(*_error);
    }
    if (!_header || _consumed != _header->manifest_size()) {
        _error = ManifestError::truncated;
        return std::unexpected(*_error);
    }
    ImageDigest digest{};
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(_hash->ctx.get(), reinterpret_cast<unsigned char*>(digest.data()),
                           &len) != 1 ||
        len != digest.size()) {
        _error = ManifestError::crypto_failure;
        return std::unexpected(*_error);
    }
    if (digest != _name) {
        _error = ManifestError::name_mismatch;
        return std::unexpected(*_error);
    }
    // finish() once: a second call reports the stream as spent.
    _error = ManifestError::truncated;
    return *_header;
}

auto to_string(const StreamError& e) noexcept -> const char* {
    if (const auto* f = std::get_if<FetchError>(&e)) {
        return to_string(*f);
    }
    return to_string(std::get<ManifestError>(e));
}

auto stream_manifest(ObjectStore& store, std::string_view key, const ImageDigest& name,
                     ObjectStore::Clock::time_point deadline, const ManifestStream::Visit& visit,
                     std::size_t piece_bytes) -> std::expected<ManifestHeader, StreamError> {
    const auto size = store.head(key, deadline);
    if (!size) {
        return std::unexpected(StreamError{size.error()});
    }
    // The store's size is untrusted too: bound it before reading.
    if (*size < manifest_header_size) {
        return std::unexpected(StreamError{ManifestError::truncated});
    }
    if (*size > max_manifest_size(true)) {
        return std::unexpected(StreamError{ManifestError::wrong_size});
    }
    ManifestStream stream{name, visit};
    std::vector<std::byte> piece(static_cast<std::size_t>(
        std::min<std::uint64_t>(std::max<std::size_t>(piece_bytes, 1), *size)));
    for (std::uint64_t at = 0; at < *size;) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(piece.size(), *size - at));
        const auto out = std::span{piece}.first(n);
        if (auto r = store.get_range(key, at, out, deadline); !r) {
            return std::unexpected(StreamError{r.error()});
        }
        if (auto r = stream.feed(out); !r) {
            return std::unexpected(StreamError{r.error()});
        }
        at += n;
    }
    auto h = stream.finish();
    if (!h) {
        return std::unexpected(StreamError{h.error()});
    }
    return *h;
}

}  // namespace ak::objstore
