// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira khold-block-service tasks 27-28: version 2 manifests up to 2^24
// chunks, and reading one a piece at a time. The stream agrees with
// decode_manifest at every piece size, refuses what it refuses as soon as
// the header shows it, trusts nothing before the name checks out, and
// stream_manifest bounds the store's size before reading and never holds
// more than one piece.

#define BOOST_TEST_MODULE manifest_stream_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <chrono>
#include <expected>
#include <map>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <variant>
#include <vector>

#include "objstore/image_manifest.hpp"
#include "objstore/manifest_stream.hpp"
#include "objstore/object_store.hpp"
#include "test_support.hpp"

namespace ak::objstore {
auto operator<<(std::ostream& os, ManifestError e) -> std::ostream& {
    return os << to_string(e);
}
}  // namespace ak::objstore

namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;
using objstore::ImageDigest;
using objstore::ManifestError;

namespace {

constexpr std::uint64_t lineage = 0x0123'4567'89AB'CDEF;
constexpr std::uint8_t mib_shift = 20;

auto digest_of(std::uint32_t i) -> ImageDigest {
    ImageDigest d{};
    for (std::size_t b = 0; b < d.size(); ++b) {
        d[b] = static_cast<std::byte>((i >> ((b % 4) * 8)) + b);
    }
    return d;
}

// A snapshot of `chunks` 1 MiB chunks, every fifth a hole.
auto snapshot(std::uint32_t chunks) -> objstore::ImageManifest {
    objstore::ImageManifest m;
    m.encrypted = true;
    m.key_id.fill(std::byte{0x11});
    m.chunked = true;
    m.lineage_id = lineage;
    m.parent.fill(std::byte{0x22});
    m.logical_block_size = 4096;
    m.chunk_shift = mib_shift;
    m.image_bytes = (std::uint64_t{chunks} << mib_shift) - 4096;  // short last chunk
    m.chunks.resize(chunks);
    for (std::uint32_t i = 0; i < chunks; ++i) {
        if (i % 5 != 4) {
            m.chunks[i] = digest_of(i);
        }
    }
    return m;
}

auto encoded(const objstore::ImageManifest& m) -> std::vector<std::byte> {
    auto e = objstore::encode_manifest(m);
    BOOST_REQUIRE(e.has_value());
    return *e;
}

struct Run {
    std::expected<objstore::ManifestHeader, ManifestError> result;
    std::vector<ImageDigest> seen;
};

auto stream_in_pieces(std::span<const std::byte> bytes, const ImageDigest& name, std::size_t piece)
    -> Run {
    Run run{std::unexpected(ManifestError::truncated), {}};
    objstore::ManifestStream s{name, [&](std::uint32_t index, const ImageDigest& d) {
                                   BOOST_REQUIRE(index == run.seen.size());
                                   run.seen.push_back(d);
                               }};
    for (std::size_t at = 0; at < bytes.size(); at += piece) {
        if (auto r = s.feed(bytes.subspan(at, std::min(piece, bytes.size() - at))); !r) {
            run.result = std::unexpected(r.error());
            return run;
        }
    }
    run.result = s.finish();
    return run;
}

// A store with HEAD that records the largest range it was asked for.
class Store final : public objstore::ObjectStore {
public:
    std::map<std::string, std::vector<std::byte>> objects;
    std::optional<std::uint64_t> head_size;  // overrides the real size
    std::size_t largest_range{0};
    std::size_t ranges{0};
    std::optional<objstore::FetchError> range_error;

    auto get_range(std::string_view key, std::uint64_t offset, std::span<std::byte> out,
                   Clock::time_point /*deadline*/)
        -> std::expected<void, objstore::FetchError> override {
        ++ranges;
        largest_range = std::max(largest_range, out.size());
        if (range_error) {
            return std::unexpected(*range_error);
        }
        const auto it = objects.find(std::string{key});
        if (it == objects.end() || offset > it->second.size() ||
            out.size() > it->second.size() - offset) {
            return std::unexpected(objstore::FetchError::not_found);
        }
        std::copy_n(it->second.begin() + static_cast<std::ptrdiff_t>(offset), out.size(),
                    out.begin());
        return {};
    }
    auto get(std::string_view /*key*/, std::size_t /*max_bytes*/, Clock::time_point /*deadline*/)
        -> std::expected<std::vector<std::byte>, objstore::FetchError> override {
        return std::unexpected(objstore::FetchError::denied);  // the stream must not use it
    }
    auto head(std::string_view key, Clock::time_point /*deadline*/)
        -> std::expected<std::uint64_t, objstore::FetchError> override {
        const auto it = objects.find(std::string{key});
        if (it == objects.end()) {
            return std::unexpected(objstore::FetchError::not_found);
        }
        return head_size.value_or(it->second.size());
    }
};

auto deadline() -> objstore::ObjectStore::Clock::time_point {
    return objstore::ObjectStore::Clock::now() + std::chrono::seconds{10};
}

}  // namespace

BOOST_AUTO_TEST_CASE(version_limits_differ, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(objstore::max_manifest_chunks(false) == objstore::max_image_chunks);
    BOOST_TEST(objstore::max_manifest_chunks(true) == objstore::max_snapshot_chunks);
    BOOST_TEST(objstore::max_manifest_size(true) == 96U + (32ULL << 24U));
    // A header for 2^20 + 1 chunks: a snapshot may say so, an image may not.
    auto m = snapshot(1);
    m.image_bytes = ((std::uint64_t{1} << 20U) + 1) << mib_shift;
    m.chunks.resize((std::size_t{1} << 20U) + 1);
    const auto bytes = encoded(m);
    const auto h = objstore::decode_manifest_header(bytes);
    BOOST_REQUIRE(h.has_value());
    BOOST_TEST(h->chunk_count == (1U << 20U) + 1);
    BOOST_TEST(h->manifest_size() == bytes.size());
    BOOST_TEST(objstore::decode_manifest(bytes).has_value());
    auto image = m;
    image.chunked = false;
    image.lineage_id = 0;
    image.parent = {};
    BOOST_TEST(objstore::encode_manifest(image).error() == ManifestError::bad_chunk_count);
    // The largest snapshot's count passes, one more does not (header only:
    // no 512 MiB table is built).
    auto header = std::vector<std::byte>(bytes.begin(), bytes.begin() + 96);
    const auto set = [&](std::uint64_t image_bytes, std::uint32_t count) {
        for (std::size_t i = 0; i < 8; ++i) {
            header[24 + i] = static_cast<std::byte>(image_bytes >> (8 * i));
        }
        for (std::size_t i = 0; i < 4; ++i) {
            header[32 + i] = static_cast<std::byte>(count >> (8 * i));
        }
    };
    set(std::uint64_t{objstore::max_snapshot_chunks} << mib_shift, objstore::max_snapshot_chunks);
    BOOST_TEST(objstore::decode_manifest_header(header).has_value());
    set((std::uint64_t{objstore::max_snapshot_chunks} + 1) << mib_shift,
        objstore::max_snapshot_chunks + 1);
    BOOST_TEST(objstore::decode_manifest_header(header).error() == ManifestError::bad_chunk_count);
}

BOOST_AUTO_TEST_CASE(every_piece_size_agrees_with_decode,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    for (const auto& m : {snapshot(1), snapshot(7)}) {
        const auto bytes = encoded(m);
        const auto name = objstore::sha256_digest(bytes).value();
        for (std::size_t piece = 1; piece <= bytes.size(); ++piece) {
            BOOST_TEST_CONTEXT("piece " << piece) {
                const auto run = stream_in_pieces(bytes, name, piece);
                BOOST_REQUIRE(run.result.has_value());
                BOOST_TEST((*run.result == objstore::header_of(m)));
                BOOST_TEST((run.seen == m.chunks));
            }
        }
    }
    // Version 1 too.
    auto image = snapshot(3);
    image.chunked = false;
    image.lineage_id = 0;
    image.parent = {};
    const auto bytes = encoded(image);
    const auto run = stream_in_pieces(bytes, objstore::sha256_digest(bytes).value(), 13);
    BOOST_REQUIRE(run.result.has_value());
    BOOST_TEST((run.seen == image.chunks));
}

BOOST_AUTO_TEST_CASE(nothing_is_trusted_before_the_name,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto bytes = encoded(snapshot(6));
    auto wrong = objstore::sha256_digest(bytes).value();
    wrong[0] ^= std::byte{1};
    const auto run = stream_in_pieces(bytes, wrong, 64);
    BOOST_TEST(run.result.error() == ManifestError::name_mismatch);
    BOOST_TEST(run.seen.size() == 6U);  // handed out, but finish() refused them
}

BOOST_AUTO_TEST_CASE(refusals_are_early_and_sticky,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto good = encoded(snapshot(4));
    const auto name = objstore::sha256_digest(good).value();
    // A bad block size is refused once the header is in, before any table.
    auto bad = good;
    bad[13] = std::byte{4};
    {
        objstore::ManifestStream s{name, {}};
        BOOST_TEST(s.feed(std::span{bad}.first(95)).has_value());
        BOOST_TEST(s.feed(std::span{bad}.subspan(95, 1)).error() == ManifestError::bad_block_size);
        BOOST_TEST(s.feed(std::span{bad}.subspan(96)).error() == ManifestError::bad_block_size);
        BOOST_TEST(s.finish().error() == ManifestError::bad_block_size);
    }
    // One byte past the table, in the same piece or the next.
    auto longer = good;
    longer.push_back(std::byte{0});
    BOOST_TEST(stream_in_pieces(longer, name, longer.size()).result.error() ==
               ManifestError::wrong_size);
    BOOST_TEST(stream_in_pieces(longer, name, good.size()).result.error() ==
               ManifestError::wrong_size);
    // Short of the table, or of the header.
    BOOST_TEST(stream_in_pieces(std::span{good}.first(good.size() - 1), name, 7).result.error() ==
               ManifestError::truncated);
    BOOST_TEST(stream_in_pieces(std::span{good}.first(40), name, 7).result.error() ==
               ManifestError::truncated);
    // A huge count is refused from the header, before any table byte.
    auto huge = good;
    std::fill_n(huge.begin() + 32, 4, std::byte{0xFF});
    {
        objstore::ManifestStream s{name, {}};
        BOOST_TEST(s.feed(std::span{huge}.first(96)).error() == ManifestError::bad_chunk_count);
    }
    // finish() once.
    objstore::ManifestStream s{name, {}};
    BOOST_TEST(s.feed(good).has_value());
    BOOST_TEST(s.finish().has_value());
    BOOST_TEST(!s.finish().has_value());
}

BOOST_AUTO_TEST_CASE(store_streams_in_bounded_pieces,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    // Beyond version 1's limit: 2^20 + 3 chunks, a 32 MiB manifest.
    const auto m = snapshot((1U << 20U) + 3);
    const auto bytes = encoded(m);
    const auto name = objstore::sha256_digest(bytes).value();
    Store store;
    store.objects["snap"] = bytes;
    constexpr std::size_t piece = 256U * 1024U;
    std::uint32_t count = 0;
    bool in_order = true;
    const auto h = objstore::stream_manifest(
        store, "snap", name, deadline(),
        [&](std::uint32_t index, const ImageDigest& d) {
            in_order = in_order && index == count && d == m.chunks[index];
            ++count;
        },
        piece);
    BOOST_REQUIRE(h.has_value());
    BOOST_TEST(h->chunk_count == m.chunks.size());
    BOOST_TEST(count == m.chunks.size());
    BOOST_TEST(in_order);
    BOOST_TEST(store.largest_range == piece);
    BOOST_TEST(store.ranges == (bytes.size() + piece - 1) / piece);
}

BOOST_AUTO_TEST_CASE(store_size_is_bounded_before_reading,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto bytes = encoded(snapshot(2));
    const auto name = objstore::sha256_digest(bytes).value();
    Store store;
    store.objects["snap"] = bytes;
    const auto error = [&] {
        auto r = objstore::stream_manifest(store, "snap", name, deadline(), {});
        BOOST_REQUIRE(!r.has_value());
        return r.error();
    };
    store.head_size = objstore::max_manifest_size(true) + 1;
    BOOST_TEST((error() == objstore::StreamError{ManifestError::wrong_size}));
    BOOST_TEST(store.ranges == 0U);
    store.head_size = 55;
    BOOST_TEST((error() == objstore::StreamError{ManifestError::truncated}));
    BOOST_TEST(store.ranges == 0U);
    // A size that disagrees with the header.
    store.head_size = bytes.size() + 32;
    store.objects["snap"].resize(bytes.size() + 32);
    BOOST_TEST((error() == objstore::StreamError{ManifestError::wrong_size}));
    store.objects["snap"] = bytes;
    store.head_size.reset();
    store.range_error = objstore::FetchError::timed_out;
    BOOST_TEST((error() == objstore::StreamError{objstore::FetchError::timed_out}));
    store.range_error.reset();
    BOOST_TEST((objstore::stream_manifest(store, "gone", name, deadline(), {}).error() ==
                objstore::StreamError{objstore::FetchError::not_found}));
    BOOST_TEST(objstore::stream_manifest(store, "snap", name, deadline(), {}).has_value());
}
