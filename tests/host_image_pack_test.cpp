// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/fleet-cells/ Requirement 8.1, task 9: a host image's
// AKIMAGE manifest, its padding to whole blocks and the chunk checks helm
// makes as chunks arrive from boot stores.

#define BOOST_TEST_MODULE host_image_pack_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "objstore/host_image_pack.hpp"
#include "objstore/image_manifest.hpp"
#include "test_support.hpp"

namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;

namespace {

constexpr std::size_t mib = std::size_t{1} << 20U;

// `size` bytes, never zero, differing from chunk to chunk, so no chunk is
// all zero or equal to another unless made so on purpose.
auto image(std::size_t size) -> std::vector<std::byte> {
    std::vector<std::byte> b(size);
    for (std::size_t i = 0; i < size; ++i) {
        b[i] = static_cast<std::byte>((i + 1 + (7 * (i / mib))) & 0xFFU);
        if (b[i] == std::byte{0}) {
            b[i] = std::byte{1};
        }
    }
    return b;
}

auto packed(std::span<const std::byte> img) -> objstore::PackedHostManifest {
    auto p = objstore::pack_host_manifest(img);
    BOOST_REQUIRE(p.has_value());
    return *p;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(host_image_pack, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(pads_to_whole_blocks_and_names_itself) {
    const auto img = image((2 * mib) + 1000);
    const auto p = packed(img);
    BOOST_TEST(p.manifest.image_bytes == (2 * mib) + 1024);
    BOOST_TEST(p.manifest.chunk_count() == 3U);
    BOOST_TEST(!p.manifest.encrypted);
    BOOST_TEST(!p.manifest.chunked);
    BOOST_TEST(p.manifest.logical_block_size == 512U);
    BOOST_TEST(p.manifest.chunk_size() == mib);
    BOOST_TEST((p.name == *objstore::sha256_digest(p.bytes)));
    BOOST_TEST((p.image_digest == *objstore::sha256_digest(img)));
    auto back = objstore::decode_named_manifest(p.bytes, p.name);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == p.manifest));
    BOOST_TEST(objstore::fits_host_image(*back, img.size()));
    // Deterministic.
    BOOST_TEST((packed(img).name == p.name));
}

BOOST_AUTO_TEST_CASE(stored_lengths_leave_out_the_padding) {
    const auto img = image((2 * mib) + 1000);
    const auto p = packed(img);
    BOOST_TEST(objstore::host_chunk_stored(p.manifest, img.size(), 0) == mib);
    BOOST_TEST(objstore::host_chunk_stored(p.manifest, img.size(), 1) == mib);
    BOOST_TEST(objstore::host_chunk_stored(p.manifest, img.size(), 2) == 1000U);
    BOOST_TEST(objstore::host_chunk_stored(p.manifest, img.size(), 3) == 0U);
}

BOOST_AUTO_TEST_CASE(chunks_check_as_stored) {
    const auto img = image((2 * mib) + 1000);
    const auto p = packed(img);
    const std::span all{img};
    for (std::uint32_t i = 0; i < 3; ++i) {
        const auto part =
            all.subspan(i * mib, objstore::host_chunk_stored(p.manifest, img.size(), i));
        BOOST_TEST(objstore::host_chunk_matches(p.manifest, img.size(), i, part));
    }
    // A changed byte, a short read, the wrong index and a padded read fail.
    auto bad = std::vector<std::byte>(all.begin(), all.begin() + mib);
    bad[17] ^= std::byte{1};
    BOOST_TEST(!objstore::host_chunk_matches(p.manifest, img.size(), 0, bad));
    BOOST_TEST(!objstore::host_chunk_matches(p.manifest, img.size(), 0, all.first(mib - 1)));
    BOOST_TEST(!objstore::host_chunk_matches(p.manifest, img.size(), 1, all.first(mib)));
    std::vector<std::byte> tail(all.begin() + (2 * mib), all.end());
    tail.resize(1024);
    BOOST_TEST(!objstore::host_chunk_matches(p.manifest, img.size(), 2, tail));
}

BOOST_AUTO_TEST_CASE(zero_chunks_are_holes) {
    auto img = image(3 * mib);
    std::fill(img.begin() + mib, img.begin() + (2 * mib), std::byte{0});
    const auto p = packed(img);
    BOOST_TEST(p.manifest.is_hole(1));
    BOOST_TEST(!p.manifest.is_hole(0));
    const std::span all{img};
    BOOST_TEST(objstore::host_chunk_matches(p.manifest, img.size(), 1, all.subspan(mib, mib)));
    auto nonzero = std::vector<std::byte>(mib);
    nonzero[3] = std::byte{1};
    BOOST_TEST(!objstore::host_chunk_matches(p.manifest, img.size(), 1, nonzero));
}

BOOST_AUTO_TEST_CASE(exact_block_images_need_no_padding) {
    const auto img = image(4096);
    const auto p = packed(img);
    BOOST_TEST(p.manifest.image_bytes == 4096U);
    BOOST_TEST(objstore::host_chunk_stored(p.manifest, img.size(), 0) == 4096U);
    BOOST_TEST(objstore::host_chunk_matches(p.manifest, img.size(), 0, img));
}

BOOST_AUTO_TEST_CASE(fits_only_a_plain_manifest_of_that_size) {
    const auto img = image(5000);
    const auto p = packed(img);
    BOOST_TEST(objstore::fits_host_image(p.manifest, 5000));
    BOOST_TEST(objstore::fits_host_image(p.manifest, 4609));  // same padded size
    BOOST_TEST(!objstore::fits_host_image(p.manifest, 4608));
    BOOST_TEST(!objstore::fits_host_image(p.manifest, 5121));
    BOOST_TEST(!objstore::fits_host_image(p.manifest, 0));
    auto m = p.manifest;
    m.encrypted = true;
    BOOST_TEST(!objstore::fits_host_image(m, 5000));
    m = p.manifest;
    m.logical_block_size = 4096;
    BOOST_TEST(!objstore::fits_host_image(m, 5000));
    BOOST_TEST(!objstore::pack_host_manifest({}).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
