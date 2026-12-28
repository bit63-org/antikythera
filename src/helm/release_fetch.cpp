// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/release_fetch.hpp"

#include <cstddef>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

#include "objstore/host_image_pack.hpp"
#include "objstore/image_manifest.hpp"
#include "proto/host_image.hpp"
#include "proto/host_release.hpp"
#include "proto/model_profile.hpp"

namespace ak::helm {

namespace {

using objstore::FetchError;
using Deadline = objstore::ObjectStore::Clock::time_point;

[[nodiscard]] auto keyed(const BootStore& s, const std::string& key) -> std::string {
    return s.prefix.empty() ? key : s.prefix + "/" + key;
}

auto bump(ReleaseFetchStats* stats, std::uint64_t ReleaseFetchStats::* field) -> void {
    if (stats != nullptr) {
        ++(stats->*field);
    }
}

// Remembers the error to report when no store serves something: a
// mismatch (corrupt) or a store failure outranks not_found, since it says
// more about why the image could not be had.
class Failure {
public:
    auto note(FetchError e) noexcept -> void {
        if (!_error || *_error == FetchError::not_found) {
            _error = e;
        }
    }
    [[nodiscard]] auto error() const noexcept -> FetchError {
        return _error.value_or(FetchError::not_found);
    }

private:
    std::optional<FetchError> _error;
};

[[nodiscard]] auto digest_matches(std::span<const std::byte> bytes, const proto::ImageDigest& want)
    -> bool {
    const auto d = objstore::sha256_digest(bytes);
    return d && *d == want;
}

class Fetch {
public:
    Fetch(const std::vector<BootStore>& stores, const RecordVerifier* keys,
          ReleaseFetchStats* stats, const proto::HostImage& image, Deadline deadline)
        : _stores{stores}, _keys{keys}, _stats{stats}, _image{image}, _deadline{deadline} {}

    auto run() -> std::expected<std::vector<std::byte>, FetchError> {
        Failure failure;
        const auto release = find_release(failure);
        if (_timed_out) {
            return std::unexpected(FetchError::timed_out);
        }
        if (release) {
            const auto manifest = find_manifest(*release, failure);
            if (_timed_out) {
                return std::unexpected(FetchError::timed_out);
            }
            if (manifest) {
                return chunks(*manifest);
            }
        }
        return whole_image(failure);
    }

private:
    // Tracks a timeout, so the caller stops at once.
    auto noted(Failure& failure, FetchError e) -> void {
        if (e == FetchError::timed_out) {
            _timed_out = true;
        }
        failure.note(e);
    }

    auto find_release(Failure& failure) -> std::optional<proto::HostRelease> {
        if (_keys == nullptr) {
            return std::nullopt;
        }
        const auto key = proto::host_release_key(_image.digest);
        for (const auto& s : _stores) {
            auto bytes = s.store->get(keyed(s, key), proto::host_release_size, _deadline);
            if (!bytes) {
                noted(failure, bytes.error());
                if (_timed_out) {
                    return std::nullopt;
                }
                continue;
            }
            auto r = proto::decode_host_release(*bytes);
            if (!r ||
                !_keys->verify(
                    proto::host_release_signed_bytes(*bytes),
                    std::span<const std::byte, proto::ed25519_signature_size>{r->signature},
                    r->key_id) ||
                !proto::release_matches(*r, _image)) {
                bump(_stats, &ReleaseFetchStats::bad_releases);
                failure.note(FetchError::corrupt);
                continue;
            }
            return *r;
        }
        return std::nullopt;
    }

    auto find_manifest(const proto::HostRelease& release, Failure& failure)
        -> std::optional<objstore::ImageManifest> {
        const auto key = proto::host_manifest_key(_image.digest);
        const auto chunk_count =
            (_image.size + (std::uint64_t{1} << objstore::default_chunk_shift) - 1) >>
            objstore::default_chunk_shift;
        const auto max_bytes = static_cast<std::size_t>(
            objstore::manifest_header_size + (objstore::image_digest_size * chunk_count));
        for (const auto& s : _stores) {
            auto bytes = s.store->get(keyed(s, key), max_bytes, _deadline);
            if (!bytes) {
                noted(failure, bytes.error());
                if (_timed_out) {
                    return std::nullopt;
                }
                continue;
            }
            auto m = objstore::decode_named_manifest(*bytes, release.manifest);
            if (!m || !objstore::fits_host_image(*m, _image.size)) {
                bump(_stats, &ReleaseFetchStats::bad_manifests);
                failure.note(FetchError::corrupt);
                continue;
            }
            return *m;
        }
        return std::nullopt;
    }

    auto chunks(const objstore::ImageManifest& m)
        -> std::expected<std::vector<std::byte>, FetchError> {
        // Holes stay zero: they are never fetched.
        std::vector<std::byte> out(static_cast<std::size_t>(_image.size));
        const auto key = proto::host_image_data_key(_image.digest);
        for (std::uint32_t i = 0; i < m.chunk_count(); ++i) {
            const auto stored = objstore::host_chunk_stored(m, _image.size, i);
            if (stored == 0 || m.is_hole(i)) {
                continue;
            }
            const auto part = std::span{out}.subspan(static_cast<std::size_t>(m.chunk_offset(i)),
                                                     static_cast<std::size_t>(stored));
            Failure failure;
            bool got = false;
            for (std::size_t n = 0; n < _stores.size() && !got; ++n) {
                if (n != 0) {
                    bump(_stats, &ReleaseFetchStats::chunk_retries);
                }
                const auto& s = _stores[n];
                auto read = s.store->get_range(keyed(s, key), m.chunk_offset(i), part, _deadline);
                if (!read) {
                    if (read.error() == FetchError::timed_out) {
                        return std::unexpected(FetchError::timed_out);
                    }
                    failure.note(read.error());
                    continue;
                }
                if (!objstore::host_chunk_matches(m, _image.size, i, part)) {
                    failure.note(FetchError::corrupt);
                    continue;
                }
                got = true;
            }
            if (!got) {
                return std::unexpected(failure.error());
            }
            bump(_stats, &ReleaseFetchStats::chunks);
        }
        // The manifest pinned every chunk, so only a hole the manifest
        // claimed falsely can fail here.
        if (!digest_matches(out, _image.digest)) {
            return std::unexpected(FetchError::corrupt);
        }
        bump(_stats, &ReleaseFetchStats::releases);
        return out;
    }

    auto whole_image(Failure& failure) -> std::expected<std::vector<std::byte>, FetchError> {
        const auto key = proto::host_image_data_key(_image.digest);
        for (const auto& s : _stores) {
            auto bytes =
                s.store->get(keyed(s, key), static_cast<std::size_t>(_image.size), _deadline);
            if (!bytes) {
                noted(failure, bytes.error());
                if (_timed_out) {
                    return std::unexpected(FetchError::timed_out);
                }
                continue;
            }
            if (bytes->size() != _image.size || !digest_matches(*bytes, _image.digest)) {
                failure.note(FetchError::corrupt);
                continue;
            }
            bump(_stats, &ReleaseFetchStats::whole_images);
            return std::move(*bytes);
        }
        return std::unexpected(failure.error());
    }

    const std::vector<BootStore>& _stores;
    const RecordVerifier* _keys;
    ReleaseFetchStats* _stats;
    const proto::HostImage& _image;
    Deadline _deadline;
    bool _timed_out{false};
};

}  // namespace

auto release_fetch(std::vector<BootStore> stores, const RecordVerifier* image_keys,
                   ReleaseFetchStats* stats) -> ImageFetch {
    return [stores = std::move(stores), image_keys, stats](
               const proto::HostImage& image,
               Deadline deadline) -> std::expected<std::vector<std::byte>, FetchError> {
        if (stores.empty()) {
            return std::unexpected(FetchError::not_found);
        }
        return Fetch{stores, image_keys, stats, image, deadline}.run();
    };
}

auto profile_fetch(std::vector<BootStore> stores) -> ProfileFetch {
    return [stores = std::move(stores)](
               const proto::ImageDigest& digest,
               Deadline deadline) -> std::expected<std::vector<std::byte>, FetchError> {
        const auto key = proto::model_profile_key(digest);
        Failure failure;
        for (const auto& s : stores) {
            auto bytes = s.store->get(keyed(s, key), proto::max_model_profile_size, deadline);
            if (!bytes) {
                if (bytes.error() == FetchError::timed_out) {
                    return std::unexpected(FetchError::timed_out);
                }
                failure.note(bytes.error());
                continue;
            }
            if (!digest_matches(*bytes, digest)) {
                failure.note(FetchError::corrupt);
                continue;
            }
            return std::move(*bytes);
        }
        return std::unexpected(failure.error());
    };
}

}  // namespace ak::helm
