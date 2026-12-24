// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 5: the card image's container
// (proto/card_image.hpp). The layout, every header rule both ways, and
// strict splitting into the two UKIs and the root.

#define BOOST_TEST_MODULE proto_card_image_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "proto/card_image.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;

namespace {

auto header() -> proto::CardImageHeader {
    proto::CardImageHeader h;
    h.uki_a_size = 3;
    h.uki_b_size = 5;
    h.root_size = 2 * proto::card_root_block;
    h.hash_offset = proto::card_root_block;
    for (std::size_t i = 0; i < h.root_hash.size(); ++i) {
        h.root_hash[i] = static_cast<std::byte>(i + 1);
    }
    return h;
}

auto image(const proto::CardImageHeader& h) -> std::vector<std::byte> {
    auto out = proto::encode_card_image_header(h).value();
    for (std::uint64_t i = 0; i < h.uki_a_size; ++i) {
        out.push_back(std::byte{0xA0});
    }
    for (std::uint64_t i = 0; i < h.uki_b_size; ++i) {
        out.push_back(std::byte{0xB0});
    }
    for (std::uint64_t i = 0; i < h.root_size; ++i) {
        out.push_back(std::byte{0xC0});
    }
    return out;
}

auto le64_at(std::vector<std::byte>& b, std::size_t at, std::uint64_t v) -> void {
    for (std::size_t i = 0; i < 8; ++i) {
        b[at + i] = static_cast<std::byte>((v >> (8 * i)) & 0xFF);
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_header_has_the_documented_layout,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto h = header();
    h.flags = proto::card_image_debug;
    const auto b = proto::encode_card_image_header(h).value();
    BOOST_TEST(b.size() == proto::card_image_header_size);
    const std::vector<std::byte> lead{std::byte{'A'}, std::byte{'K'}, std::byte{'C'},
                                      std::byte{'I'}, std::byte{1},   std::byte{0},
                                      std::byte{1},   std::byte{0},   std::byte{3}};
    BOOST_TEST(std::ranges::equal(std::span{b}.first(lead.size()), lead));
    BOOST_TEST((b[0x10] == std::byte{5}));
    BOOST_TEST((b[0x19] == std::byte{0x20}));  // root 0x2000
    BOOST_TEST((b[0x21] == std::byte{0x10}));  // hash tree at 0x1000
    BOOST_TEST((b[0x28] == std::byte{1}));
    BOOST_TEST((b[0x47] == std::byte{32}));
}

BOOST_AUTO_TEST_CASE(an_image_splits_into_its_parts,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto h = header();
    const auto bytes = image(h);
    const auto img = proto::decode_card_image(bytes).value();
    BOOST_TEST((img.header == h));
    BOOST_TEST(!img.header.debug());
    BOOST_TEST(img.uki_a.size() == 3U);
    BOOST_TEST(img.uki_b.size() == 5U);
    BOOST_TEST(img.root.size() == 2 * proto::card_root_block);
    BOOST_TEST(std::ranges::all_of(img.uki_a, [](std::byte x) { return x == std::byte{0xA0}; }));
    BOOST_TEST(std::ranges::all_of(img.uki_b, [](std::byte x) { return x == std::byte{0xB0}; }));
    BOOST_TEST(std::ranges::all_of(img.root, [](std::byte x) { return x == std::byte{0xC0}; }));
    BOOST_TEST(img.root.data() == bytes.data() + proto::card_image_header_size + 8);
}

BOOST_AUTO_TEST_CASE(sizes_must_account_for_every_byte,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto bytes = image(header());
    bytes.push_back(std::byte{0});
    BOOST_TEST((proto::decode_card_image(bytes).error() == DecodeError::trailing_bytes));
    bytes.resize(bytes.size() - 2);
    BOOST_TEST((proto::decode_card_image(bytes).error() == DecodeError::truncated));
    bytes.resize(proto::card_image_header_size - 1);
    BOOST_TEST((proto::decode_card_image(bytes).error() == DecodeError::truncated));
}

BOOST_AUTO_TEST_CASE(magic_and_version_are_checked,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto bytes = image(header());
    bytes[3] = std::byte{'X'};
    BOOST_TEST((proto::decode_card_image(bytes).error() == DecodeError::bad_magic));
    bytes = image(header());
    bytes[4] = std::byte{2};
    BOOST_TEST((proto::decode_card_image(bytes).error() == DecodeError::bad_version));
}

BOOST_AUTO_TEST_CASE(header_rules_hold_both_ways,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    struct Case {
        void (*bend)(proto::CardImageHeader&);
        DecodeError error;
    };
    const Case cases[] = {
        {[](proto::CardImageHeader& h) { h.flags = 0x0002; }, DecodeError::reserved_not_zero},
        {[](proto::CardImageHeader& h) { h.uki_a_size = 0; }, DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.uki_b_size = 0; }, DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.uki_a_size = proto::max_card_uki_size + 1; },
         DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.root_size = 0; }, DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.root_size += 1; }, DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.hash_offset = 0; }, DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.hash_offset = 100; }, DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.hash_offset = h.root_size; },
         DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.root_size = proto::max_host_image_size; },
         DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.root_size = std::uint64_t{1} << 63; },
         DecodeError::bad_payload_size},
        {[](proto::CardImageHeader& h) { h.root_hash = {}; }, DecodeError::bad_id},
    };
    for (const auto& c : cases) {
        auto h = header();
        c.bend(h);
        BOOST_TEST((proto::encode_card_image_header(h).error() == c.error));
        // The same header on the wire, written past the encoder's checks.
        auto bytes = proto::encode_card_image_header(header()).value();
        bytes[6] = static_cast<std::byte>(h.flags & 0xFF);
        bytes[7] = static_cast<std::byte>(h.flags >> 8);
        le64_at(bytes, 0x08, h.uki_a_size);
        le64_at(bytes, 0x10, h.uki_b_size);
        le64_at(bytes, 0x18, h.root_size);
        le64_at(bytes, 0x20, h.hash_offset);
        std::ranges::copy(h.root_hash, bytes.begin() + 0x28);
        BOOST_TEST((proto::decode_card_image(bytes).error() == c.error));
    }
}
