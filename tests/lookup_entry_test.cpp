// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// LookupEntry, the signed looked-up mapping of a lookup VNI
// (.kiro/specs/fleet-scale-networking/ Requirement 7, task 13): layout,
// the answer-the-query rule and the strict decoder.

#define BOOST_TEST_MODULE lookup_entry_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

#include "proto/lookup_entry.hpp"
#include "test_support.hpp"
#include "vpc_stream_support.hpp"

namespace proto = ak::proto;
namespace st = ak::test::stream;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;

namespace {

auto ip4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> proto::Ipv4Address {
    return {std::byte{a}, std::byte{b}, std::byte{c}, std::byte{d}};
}

const proto::LookupQuery by_ipv4 = proto::lookup_ipv4(ip4(10, 0, 1, 5));

auto encoded(const proto::LookupEntry& e) -> std::vector<std::byte> {
    auto b = proto::encode_lookup_entry(e);
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto encode_error(const proto::LookupEntry& e) -> DecodeError {
    auto b = proto::encode_lookup_entry(e);
    BOOST_REQUIRE(!b.has_value());
    return b.error();
}

auto decode_error(std::span<const std::byte> b) -> DecodeError {
    auto e = proto::decode_lookup_entry(b);
    BOOST_REQUIRE(!e.has_value());
    return e.error();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(lookup_entry, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(layout_and_round_trip) {
    auto e = st::lookup_entry(by_ipv4);
    e.signature.fill(std::byte{0x5C});
    const auto b = encoded(e);
    BOOST_TEST(b.size() == proto::min_lookup_entry_size + (4 * proto::stream_record_header_size) +
                               proto::stream_nic_binding_size + proto::stream_ipv4_address_size +
                               proto::stream_ipv6_address_size + 24);
    BOOST_TEST((b[0] == std::byte{0x41} && b[3] == std::byte{0x45}));  // "AKME"
    BOOST_TEST((b[0x08] == std::byte{0xCD}));                          // VNI
    BOOST_TEST((b[0x10] == std::byte{9}));                             // sequence
    BOOST_TEST((b[0x20] == std::byte{1}));                             // ipv4 query
    BOOST_TEST((b[0x28] == std::byte{10} && b[0x2B] == std::byte{5}));
    BOOST_TEST((b[0x38] == std::byte{4}));  // records
    BOOST_TEST((b[0x40] == std::byte{1}));  // the binding first
    BOOST_TEST((b.back() == std::byte{0x5C}));
    BOOST_TEST((proto::decode_lookup_entry(b).value() == e));
    BOOST_TEST(proto::lookup_entry_signed_bytes(b).size() == b.size() - 64);
    BOOST_TEST(b.size() <= proto::max_lookup_entry_size);
}

BOOST_AUTO_TEST_CASE(every_query_kind_must_be_answered) {
    const std::array<std::byte, 6> mac{std::byte{2}, std::byte{0}, std::byte{0},
                                       std::byte{0}, std::byte{0}, std::byte{0x11}};
    for (const auto& q : {by_ipv4, proto::lookup_ipv6(st::ula(5)), proto::lookup_mac(mac),
                          proto::lookup_nic(0x11)}) {
        BOOST_TEST(proto::encode_lookup_entry(st::lookup_entry(q)).has_value(),
                   proto::to_string(q.kind));
    }
    const std::array<std::byte, 6> other{std::byte{2}, std::byte{0}, std::byte{0},
                                         std::byte{0}, std::byte{0}, std::byte{0x12}};
    for (const auto& q : {proto::lookup_ipv4(ip4(10, 0, 1, 6)), proto::lookup_ipv6(st::ula(6)),
                          proto::lookup_mac(other), proto::lookup_nic(0x12)}) {
        BOOST_TEST((encode_error(st::lookup_entry(q)) == DecodeError::bad_stream_record),
                   proto::to_string(q.kind));
    }
}

BOOST_AUTO_TEST_CASE(a_negative_answer_has_no_records) {
    auto e = st::lookup_entry(proto::lookup_ipv4(ip4(10, 0, 1, 99)));
    e.records.clear();
    BOOST_TEST(e.negative());
    const auto b = encoded(e);
    BOOST_TEST(b.size() == proto::min_lookup_entry_size);
    BOOST_TEST((proto::decode_lookup_entry(b).value() == e));
}

BOOST_AUTO_TEST_CASE(records_follow_the_rules) {
    using T = proto::StreamRecordType;
    const auto refused = [](std::function<void(proto::LookupEntry&)> change, DecodeError want) {
        auto e = st::lookup_entry(by_ipv4);
        change(e);
        const auto got = encode_error(e);
        BOOST_TEST((got == want), proto::to_string(got) << " for " << proto::to_string(want));
    };
    refused([](auto& e) { e.key_id = 0; }, DecodeError::bad_key_id);
    refused([](auto& e) { e.vni = 0x1000000; }, DecodeError::bad_vni);
    refused([](auto& e) { e.incarnation = 0; }, DecodeError::bad_id);
    refused([](auto& e) { e.sequence = 0; }, DecodeError::bad_id);
    refused([](auto& e) { e.not_after = 0; }, DecodeError::bad_id);
    refused([](auto& e) { e.query.address[4] = std::byte{1}; }, DecodeError::reserved_not_zero);
    refused([](auto& e) { e.query = proto::lookup_nic(0); }, DecodeError::bad_id);
    refused([](auto& e) { e.query.kind = static_cast<proto::LookupKind>(9); },
            DecodeError::unknown_value);
    // The binding first, then v4, v6, membership, each naming the NIC.
    refused([](auto& e) { std::swap(e.records[0], e.records[1]); }, DecodeError::bad_stream_record);
    refused([](auto& e) { std::swap(e.records[1], e.records[2]); }, DecodeError::bad_stream_record);
    refused([](auto& e) { e.records.push_back(st::membership(0x11, {0x52})); },
            DecodeError::bad_stream_record);
    refused([](auto& e) { e.records[2] = st::ipv6_address(5, 0x12); },
            DecodeError::bad_stream_record);
    refused([](auto& e) { e.records[3] = st::membership(0x12, {0x51}); },
            DecodeError::bad_stream_record);
    refused([](auto& e) { e.records.insert(e.records.begin() + 1, st::subnet(0x5B01, 0, 1)); },
            DecodeError::bad_stream_record);
    refused([](auto& e) { e.records[1].op = proto::StreamOp::remove; },
            DecodeError::bad_stream_record);
    refused(
        [](auto& e) {
            e.records.insert(e.records.begin() + 1, st::ipv4_address({10, 0, 1, 7}, 0x11));
        },
        DecodeError::not_ascending);
    refused([](auto& e) { e.records[0].body[32] = std::byte{0x01}; }, DecodeError::bad_mac);
    refused(
        [](auto& e) {
            for (std::uint8_t i = 0; i < proto::max_lookup_entry_addresses; ++i) {
                e.records.insert(
                    e.records.begin() + 2 + i,
                    st::ipv4_address({10, 0, 1, static_cast<std::uint8_t>(10 + i)}, 0x11));
            }
        },
        DecodeError::too_many_entries);
    // Ascending addresses of both families are fine.
    auto e = st::lookup_entry(by_ipv4);
    e.records.insert(e.records.begin() + 2, st::ipv4_address({10, 0, 1, 9}, 0x11));
    e.records.insert(e.records.begin() + 4, st::ipv6_address(9, 0x11));
    BOOST_TEST(proto::encode_lookup_entry(e).has_value());
    static_cast<void>(T::nic_binding);
}

BOOST_AUTO_TEST_CASE(the_decoder_is_strict) {
    const auto good = encoded(st::lookup_entry(by_ipv4));
    auto b = good;
    b[0] = std::byte{0};
    BOOST_TEST((decode_error(b) == DecodeError::bad_magic));
    b = good;
    b[4] = std::byte{2};
    BOOST_TEST((decode_error(b) == DecodeError::bad_version));
    for (const std::size_t off : {std::size_t{0x21}, std::size_t{0x27}, std::size_t{0x3A}}) {
        b = good;
        b[off] = std::byte{1};
        BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero), "offset " << off);
    }
    b = good;
    b[0x3C] = std::byte{0};  // records_len disagrees
    BOOST_TEST((decode_error(b) == DecodeError::bad_stream_header));
    b = good;
    b[0x38] = std::byte{0xFF};
    BOOST_TEST((decode_error(b) == DecodeError::too_many_entries));
    b = good;
    b[0x40] = std::byte{0x40};  // unknown record type
    BOOST_TEST((decode_error(b) == DecodeError::unknown_value));
    b = good;
    b.pop_back();
    BOOST_TEST((decode_error(b) == DecodeError::bad_stream_header));
    b = good;
    b.resize(0x30);
    BOOST_TEST((decode_error(b) == DecodeError::truncated));
    b = good;
    b.resize(proto::max_lookup_entry_size + 1);
    BOOST_TEST((decode_error(b) == DecodeError::record_too_large));
}

BOOST_AUTO_TEST_CASE(paths_have_one_spelling) {
    const std::array<std::byte, 6> mac{std::byte{2},    std::byte{0},    std::byte{0},
                                       std::byte{0xAB}, std::byte{0xCD}, std::byte{0x11}};
    const std::array<std::pair<proto::LookupQuery, std::string_view>, 4> cases{{
        {by_ipv4, "/v1/lookup/43981/1/ipv4/0a000105"},
        {proto::lookup_ipv6(st::ula(5)),
         "/v1/lookup/43981/1/ipv6/fd000000000000000000000000000005"},
        {proto::lookup_mac(mac), "/v1/lookup/43981/1/mac/020000abcd11"},
        {proto::lookup_nic(0x1122), "/v1/lookup/43981/1/nic/0000000000001122"},
    }};
    for (const auto& [q, text] : cases) {
        const proto::LookupPath p{.vni = 0xABCD, .incarnation = 1, .query = q};
        BOOST_TEST(proto::lookup_path(p) == text);
        BOOST_TEST((proto::parse_lookup_path(text) == std::optional{p}), text);
    }
    for (const std::string_view bad : {
             "/v1/lookup/43981/1/ipv4/0A000105",       // uppercase
             "/v1/lookup/043981/1/ipv4/0a000105",      // leading zero
             "/v1/lookup/43981/1/ipv4/0a00010",        // short
             "/v1/lookup/43981/1/ipv4/0a000105/",      // trailing slash
             "/v1/lookup/43981/1/ipv5/0a000105",       // unknown kind
             "/v1/lookup/43981/ipv4/0a000105",         // no incarnation
             "/v1/lookup/4294967296/1/ipv4/0a000105",  // past u32
             "/v1/frames/0a000105",
         }) {
        BOOST_TEST(!proto::parse_lookup_path(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_SUITE_END()
