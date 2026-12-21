// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/fleet-cells/ Requirement 8, task 9: helm fetches the
// assigned host image chunk by chunk from rack caches and the cell boot
// servers, trusting none of them. The release and manifest from the first
// store that has good ones, each chunk from the first store that serves
// it right, holes never fetched, the whole-image path for stores without
// releases, and one deadline for all of it.

#define BOOST_TEST_MODULE release_fetch_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "helm/release_fetch.hpp"
#include "objstore/host_image_pack.hpp"
#include "objstore/object_store.hpp"
#include "proto/host_image.hpp"
#include "proto/host_release.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace proto = ak::proto;
namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;
using objstore::FetchError;

namespace {

constexpr std::size_t mib = std::size_t{1} << 20U;
constexpr std::byte good_sig{0x5A};
constexpr std::byte bad_sig{0x00};

// Accepts key 1 with a signature of 0x5A bytes, standing in for Ed25519
// (the codec tests sign for real).
struct FakeVerifier final : helm::RecordVerifier {
    [[nodiscard]] auto verify(std::span<const std::byte> /*message*/,
                              std::span<const std::byte, proto::ed25519_signature_size> sig,
                              std::uint16_t key_id) const -> bool override {
        return key_id == 1 && std::ranges::all_of(sig, [](std::byte b) { return b == good_sig; });
    }
};

// Three chunks and a tail: 3 MiB + 700 bytes, with chunk 1 all zero (a
// hole) unless `hole` is false.
auto make_image(bool hole = true) -> std::vector<std::byte> {
    std::vector<std::byte> b((3 * mib) + 700);
    for (std::size_t i = 0; i < b.size(); ++i) {
        b[i] = static_cast<std::byte>(((i * 131) + (i / mib) + 1) & 0xFFU);
    }
    if (hole) {
        std::fill(b.begin() + mib, b.begin() + (2 * mib), std::byte{0});
    }
    return b;
}

struct Image {
    std::vector<std::byte> bytes;
    objstore::PackedHostManifest packed;
    proto::HostImage descriptor;
    std::vector<std::byte> release;

    explicit Image(bool hole = true, std::byte release_sig = good_sig) : bytes{make_image(hole)} {
        auto p = objstore::pack_host_manifest(bytes);
        BOOST_REQUIRE(p.has_value());
        packed = *p;
        descriptor = proto::HostImage{.key_id = 1,
                                      .image_version = 9,
                                      .size = bytes.size(),
                                      .kind = proto::HostImageKind::hull,
                                      .digest = packed.image_digest,
                                      .signature = {}};
        descriptor.signature.fill(good_sig);
        release = release_frame(release_sig);
    }

    [[nodiscard]] auto release_frame(std::byte sig, std::uint64_t version = 9) const
        -> std::vector<std::byte> {
        proto::HostRelease r{.key_id = 1,
                             .image_version = version,
                             .size = bytes.size(),
                             .kind = proto::HostImageKind::hull,
                             .channel = 1,
                             .min_firmware = 0,
                             .digest = packed.image_digest,
                             .manifest = packed.name,
                             .signature = {}};
        r.signature.fill(sig);
        auto f = proto::encode_host_release(r);
        BOOST_REQUIRE(f.has_value());
        return *f;
    }

    [[nodiscard]] auto data_key() const -> std::string {
        return proto::host_image_data_key(packed.image_digest);
    }
    [[nodiscard]] auto release_key() const -> std::string {
        return proto::host_release_key(packed.image_digest);
    }
    [[nodiscard]] auto manifest_key() const -> std::string {
        return proto::host_manifest_key(packed.image_digest);
    }
};

// A boot store: objects by key, the ranges asked for, and ways to fail.
class Store final : public objstore::ObjectStore {
public:
    auto put_object(const std::string& key, std::span<const std::byte> b) -> void {
        objects[key].assign(b.begin(), b.end());
    }
    // Everything of `img`: release, manifest and data.
    auto serve(const Image& img, bool with_release = true) -> void {
        if (with_release) {
            put_object(img.release_key(), img.release);
            put_object(img.manifest_key(), img.packed.bytes);
        }
        put_object(img.data_key(), img.bytes);
    }

    auto get_range(std::string_view key, std::uint64_t offset, std::span<std::byte> out,
                   Clock::time_point deadline) -> std::expected<void, FetchError> override {
        last_deadline = deadline;
        ranges.push_back(offset);
        if (fail) {
            return std::unexpected(*fail);
        }
        if (failing_offsets.contains(offset)) {
            return std::unexpected(FetchError::io);
        }
        const auto it = objects.find(std::string{key});
        if (it == objects.end() || offset + out.size() > it->second.size()) {
            return std::unexpected(FetchError::not_found);
        }
        std::copy_n(it->second.begin() + static_cast<std::ptrdiff_t>(offset), out.size(),
                    out.begin());
        return {};
    }
    auto get(std::string_view key, std::size_t max_bytes, Clock::time_point deadline)
        -> std::expected<std::vector<std::byte>, FetchError> override {
        last_deadline = deadline;
        ++gets;
        if (fail) {
            return std::unexpected(*fail);
        }
        const auto it = objects.find(std::string{key});
        if (it == objects.end()) {
            return std::unexpected(FetchError::not_found);
        }
        if (it->second.size() > max_bytes) {
            return std::unexpected(FetchError::too_large);
        }
        return it->second;
    }

    std::map<std::string, std::vector<std::byte>> objects;
    std::optional<FetchError> fail;
    std::set<std::uint64_t> failing_offsets;
    std::vector<std::uint64_t> ranges;
    int gets{0};
    Clock::time_point last_deadline{};
};

struct Fixture {
    FakeVerifier keys;
    Store cache;
    Store cell;
    helm::ReleaseFetchStats stats;
    objstore::ObjectStore::Clock::time_point deadline{objstore::ObjectStore::Clock::now() +
                                                      std::chrono::seconds{30}};

    auto fetch(const Image& img, const helm::RecordVerifier* k)
        -> std::expected<std::vector<std::byte>, FetchError> {
        const auto f = helm::release_fetch(
            {{.store = &cache, .prefix = {}}, {.store = &cell, .prefix = {}}}, k, &stats);
        return f(img.descriptor, deadline);
    }
    auto fetch(const Image& img) -> std::expected<std::vector<std::byte>, FetchError> {
        return fetch(img, &keys);
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(release_fetch, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_FIXTURE_TEST_CASE(fetches_chunks_from_the_rack_cache, Fixture) {
    const Image img;
    cache.serve(img);
    cell.serve(img);
    const auto got = fetch(img);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == img.bytes));
    // Chunks 0, 2 and the tail; the hole at chunk 1 is never asked for.
    BOOST_TEST((cache.ranges == std::vector<std::uint64_t>{0, 2 * mib, 3 * mib}));
    BOOST_TEST(cell.ranges.empty());
    BOOST_TEST(cell.gets == 0);
    BOOST_TEST(stats.releases == 1U);
    BOOST_TEST(stats.chunks == 3U);
    BOOST_TEST(stats.chunk_retries == 0U);
    BOOST_TEST((cache.last_deadline == deadline));
}

BOOST_FIXTURE_TEST_CASE(a_bad_chunk_is_asked_of_the_next_store, Fixture) {
    const Image img;
    cache.serve(img);
    cell.serve(img);
    // The cache corrupts chunk 2 and cannot serve the tail.
    cache.objects[img.data_key()][(2 * mib) + 5] ^= std::byte{1};
    cache.failing_offsets.insert(3 * mib);
    const auto got = fetch(img);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == img.bytes));
    BOOST_TEST((cell.ranges == std::vector<std::uint64_t>{2 * mib, 3 * mib}));
    BOOST_TEST(stats.chunk_retries == 2U);
    BOOST_TEST(stats.releases == 1U);
}

BOOST_FIXTURE_TEST_CASE(a_chunk_no_store_serves_right_fails_the_fetch, Fixture) {
    const Image img;
    cache.serve(img);
    cell.serve(img);
    cache.objects[img.data_key()][7] ^= std::byte{1};
    cell.objects[img.data_key()][7] ^= std::byte{1};
    const auto got = fetch(img);
    BOOST_REQUIRE(!got.has_value());
    BOOST_TEST((got.error() == FetchError::corrupt));
}

BOOST_FIXTURE_TEST_CASE(a_cache_without_the_image_falls_through, Fixture) {
    const Image img;
    cell.serve(img);
    const auto got = fetch(img);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == img.bytes));
    BOOST_TEST(stats.releases == 1U);
    BOOST_TEST(stats.chunk_retries == 3U);
}

BOOST_FIXTURE_TEST_CASE(releases_that_do_not_verify_or_match_are_refused, Fixture) {
    const Image img;
    cache.serve(img);
    cell.serve(img);
    // The cache's release is unsigned; the cell's is good.
    cache.put_object(img.release_key(), img.release_frame(bad_sig));
    auto got = fetch(img);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST(stats.bad_releases == 1U);
    BOOST_TEST(stats.releases == 1U);

    // A release for another version of the image matches nothing, so
    // with none left the whole image is fetched instead.
    stats = {};
    cache.put_object(img.release_key(), img.release_frame(good_sig, 10));
    cell.put_object(img.release_key(), img.release_frame(good_sig, 10));
    got = fetch(img);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == img.bytes));
    BOOST_TEST(stats.bad_releases == 2U);
    BOOST_TEST(stats.releases == 0U);
    BOOST_TEST(stats.whole_images == 1U);
}

BOOST_FIXTURE_TEST_CASE(a_manifest_must_hash_to_the_releases_name, Fixture) {
    const Image img;
    const Image other{false};
    cache.serve(img);
    cell.serve(img);
    cache.put_object(img.manifest_key(), other.packed.bytes);
    const auto got = fetch(img);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == img.bytes));
    BOOST_TEST(stats.bad_manifests == 1U);
    BOOST_TEST(stats.releases == 1U);
}

BOOST_FIXTURE_TEST_CASE(stores_without_releases_serve_whole_images, Fixture) {
    const Image img;
    cache.serve(img, false);
    cell.serve(img, false);
    // The cache's copy is wrong, so the cell's is taken.
    cache.objects[img.data_key()][0] ^= std::byte{1};
    const auto got = fetch(img);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == img.bytes));
    BOOST_TEST(stats.whole_images == 1U);
    BOOST_TEST(stats.releases == 0U);
    BOOST_TEST(cache.ranges.empty());
}

BOOST_FIXTURE_TEST_CASE(no_image_keys_means_whole_images_only, Fixture) {
    const Image img;
    cache.serve(img);
    const auto got = fetch(img, nullptr);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST(stats.whole_images == 1U);
    BOOST_TEST(cache.ranges.empty());
}

BOOST_FIXTURE_TEST_CASE(a_timeout_ends_the_fetch, Fixture) {
    const Image img;
    cache.serve(img);
    cell.serve(img);
    cache.fail = FetchError::timed_out;
    const auto got = fetch(img);
    BOOST_REQUIRE(!got.has_value());
    BOOST_TEST((got.error() == FetchError::timed_out));
    BOOST_TEST(cell.gets == 0);
}

BOOST_FIXTURE_TEST_CASE(nothing_anywhere_is_not_found, Fixture) {
    const Image img;
    const auto got = fetch(img);
    BOOST_REQUIRE(!got.has_value());
    BOOST_TEST((got.error() == FetchError::not_found));
    const auto none = helm::release_fetch({}, &keys)(img.descriptor, deadline);
    BOOST_TEST((none.error() == FetchError::not_found));
}

BOOST_FIXTURE_TEST_CASE(prefixes_name_each_stores_keys, Fixture) {
    const Image img;
    cache.put_object("rack/" + img.release_key(), img.release);
    cache.put_object("rack/" + img.manifest_key(), img.packed.bytes);
    cache.put_object("rack/" + img.data_key(), img.bytes);
    const auto f = helm::release_fetch({{.store = &cache, .prefix = "rack"}}, &keys, &stats);
    const auto got = f(img.descriptor, deadline);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == img.bytes));
    BOOST_TEST(stats.releases == 1U);
}

BOOST_AUTO_TEST_SUITE_END()
