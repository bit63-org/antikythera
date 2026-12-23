// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// EdgeGroup, an edge group's members and public prefixes
// (.kiro/specs/fleet-scale-networking/ Requirement 8, task 14): layout
// and the strict decoder.

#define BOOST_TEST_MODULE edge_group_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "edge_group_support.hpp"
#include "proto/edge_group.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
namespace eg = ak::test::edge_group;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;

namespace {

auto encoded(const proto::EdgeGroup& g) -> std::vector<std::byte> {
    auto b = proto::encode_edge_group(g);
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto decode_error(const std::vector<std::byte>& b) -> DecodeError {
    auto g = proto::decode_edge_group(b);
    BOOST_REQUIRE(!g.has_value());
    return g.error();
}

auto encode_error(const proto::EdgeGroup& g) -> DecodeError {
    auto b = proto::encode_edge_group(g);
    BOOST_REQUIRE(!b.has_value());
    return b.error();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(edge_group, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(layout_round_trips) {
    auto g = eg::group(0x51, 2, {1, 2});
    g.signature[0] = std::byte{0xAA};
    const auto b = encoded(g);
    BOOST_TEST(b.size() == proto::edge_group_size(2, 2));
    // magic, then the header fields at their offsets.
    BOOST_TEST((b[0] == std::byte{'A'} && b[1] == std::byte{'K'} && b[2] == std::byte{'E'} &&
                b[3] == std::byte{'G'}));
    BOOST_TEST(std::to_integer<int>(b[0x0C]) == 0x51);
    BOOST_TEST(std::to_integer<int>(b[0x10]) == 2);
    BOOST_TEST(std::to_integer<int>(b[0x18]) == 2);
    BOOST_TEST(std::to_integer<int>(b[0x1A]) == 2);
    BOOST_TEST(std::to_integer<int>(b[0x20]) == 0xFD);    // first role's vtep
    BOOST_TEST(std::to_integer<int>(b[0x20 + 48]) == 4);  // first prefix's family
    BOOST_TEST(std::to_integer<int>(b[0x20 + 48 + 1]) == 24);
    BOOST_TEST(std::to_integer<int>(b[0x20 + 48 + 8]) == 198);
    BOOST_TEST(std::to_integer<int>(b[b.size() - 64]) == 0xAA);
    const auto back = proto::decode_edge_group(b);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == g));
    BOOST_TEST(back->has_role(eg::vtep(2)));
    BOOST_TEST(!back->has_role(eg::vtep(3)));
    BOOST_TEST(proto::edge_group_signed_bytes(b).size() == b.size() - 64);
}

BOOST_AUTO_TEST_CASE(an_empty_group_is_valid) {
    auto g = eg::group(9, 1, {});
    g.prefixes.clear();
    const auto b = encoded(g);
    BOOST_TEST(b.size() == proto::min_edge_group_size);
    BOOST_TEST((proto::decode_edge_group(b).value() == g));
}

BOOST_AUTO_TEST_CASE(encoder_refuses_what_the_decoder_would) {
    auto g = eg::group(1, 1, {1});
    g.key_id = proto::no_key_id;
    BOOST_TEST((encode_error(g) == DecodeError::bad_key_id));
    g = eg::group(0, 1, {1});
    BOOST_TEST((encode_error(g) == DecodeError::bad_edge_group));
    g = eg::group(1, 0, {1});
    BOOST_TEST((encode_error(g) == DecodeError::bad_edge_group));
    g = eg::group(1, 1, {2, 1});
    BOOST_TEST((encode_error(g) == DecodeError::not_ascending));
    g = eg::group(1, 1, {1, 1});
    BOOST_TEST((encode_error(g) == DecodeError::not_ascending));
    g = eg::group(1, 1, {1});
    g.roles[0].vtep = {};
    BOOST_TEST((encode_error(g) == DecodeError::bad_vtep));
    g.roles[0].vtep[0] = std::byte{0xFF};
    BOOST_TEST((encode_error(g) == DecodeError::bad_vtep));
    g = eg::group(1, 1, {1});
    g.roles[0].flags = 1;
    BOOST_TEST((encode_error(g) == DecodeError::reserved_not_zero));
    g = eg::group(1, 1, {1});
    g.prefixes[0] = eg::prefix4(198, 51, 100, 1, 24);  // host bits set
    BOOST_TEST((encode_error(g) == DecodeError::bad_edge_group));
    g.prefixes[0] = eg::prefix4(198, 51, 100, 0, 33);
    BOOST_TEST((encode_error(g) == DecodeError::bad_edge_group));
    g.prefixes[0] = eg::prefix4(198, 51, 100, 0, 24);
    g.prefixes[0].prefix[4] = std::byte{1};  // IPv4 with a nonzero tail
    BOOST_TEST((encode_error(g) == DecodeError::bad_edge_group));
    g.prefixes[0] = eg::prefix4(198, 51, 100, 0, 24);
    g.prefixes[0].family = 5;
    BOOST_TEST((encode_error(g) == DecodeError::bad_edge_group));
    g = eg::group(1, 1, {1});
    std::swap(g.prefixes[0], g.prefixes[1]);  // v6 before v4
    BOOST_TEST((encode_error(g) == DecodeError::not_ascending));
    g = eg::group(1, 1, {1});
    g.prefixes[1] = g.prefixes[0];
    BOOST_TEST((encode_error(g) == DecodeError::not_ascending));
    // The same prefix at two lengths is two prefixes, shorter first.
    g.prefixes[0] = eg::prefix4(198, 51, 0, 0, 16);
    g.prefixes[1] = eg::prefix4(198, 51, 0, 0, 24);
    BOOST_TEST(proto::encode_edge_group(g).has_value());
}

BOOST_AUTO_TEST_CASE(decoder_is_strict) {
    const auto good = encoded(eg::group(0x51, 2, {1, 2}));
    for (std::size_t n = 0; n < good.size(); ++n) {
        const std::vector<std::byte> cut(good.begin(), good.begin() + static_cast<long>(n));
        BOOST_TEST_CONTEXT("length " << n) {
            BOOST_TEST((decode_error(cut) == DecodeError::truncated));
        }
    }
    auto longer = good;
    longer.push_back(std::byte{0});
    BOOST_TEST((decode_error(longer) == DecodeError::trailing_bytes));
    BOOST_TEST((decode_error(std::vector<std::byte>(proto::max_edge_group_size + 1)) ==
                DecodeError::record_too_large));
    auto b = good;
    b[0] = std::byte{0};
    BOOST_TEST((decode_error(b) == DecodeError::bad_magic));
    b = good;
    b[4] = std::byte{2};
    BOOST_TEST((decode_error(b) == DecodeError::bad_version));
    // Flag bits other than peer (task 15), a role's reserved tail, a
    // prefix's reserved bytes.
    for (const std::size_t off :
         {std::size_t{0x1D}, std::size_t{0x1F}, std::size_t{0x20 + 0x11}, std::size_t{0x20 + 0x17},
          std::size_t{0x20 + 48 + 2}, std::size_t{0x20 + 48 + 7}}) {
        BOOST_TEST_CONTEXT("offset " << off) {
            b = good;
            b[off] = std::byte{1};
            BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero));
        }
    }
    b = good;
    b[0x1C] = std::byte{2};
    BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero));
    b[0x1C] = std::byte{1};
    BOOST_TEST(proto::decode_edge_group(b).value().flags == proto::edge_group_flag_peer);
    // A hostile count is refused before anything is allocated.
    b = good;
    b[0x18] = std::byte{0xFF};
    b[0x19] = std::byte{0xFF};
    BOOST_TEST((decode_error(b) == DecodeError::too_many_entries));
    b = good;
    b[0x1A] = std::byte{0x01};
    b[0x1B] = std::byte{0x10};  // 4097
    BOOST_TEST((decode_error(b) == DecodeError::too_many_entries));
    // A count that does not match the length.
    b = good;
    b[0x18] = std::byte{3};
    BOOST_TEST((decode_error(b) == DecodeError::truncated));
    b = good;
    b[0x18] = std::byte{1};
    BOOST_TEST((decode_error(b) == DecodeError::trailing_bytes));
}

BOOST_AUTO_TEST_SUITE_END()
