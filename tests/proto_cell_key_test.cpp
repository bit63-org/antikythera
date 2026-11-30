// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/fleet-cells/ Requirement 5, design "Keys and
// certificates": the CellKeyCertificate and CellKeyRevocations codecs,
// their layouts, their signed bytes, and their strict decode.

#define BOOST_TEST_MODULE proto_cell_key_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "proto/cell_key.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
using proto::DecodeError;

namespace {

auto sample() -> proto::CellKeyCertificate {
    proto::CellKeyCertificate c{.key_id = 1,
                                .cell_id = 7,
                                .cell_key_id = 0x21,
                                .purpose = proto::CellKeyPurpose::cell,
                                .public_key = {},
                                .not_before = 1'000,
                                .not_after = 2'000,
                                .serial = 42,
                                .signature = {}};
    c.public_key.fill(std::byte{0x33});
    c.signature.fill(std::byte{0x5A});
    return c;
}

auto sample_list() -> proto::CellKeyRevocations {
    proto::CellKeyRevocations l{
        .key_id = 1,
        .list_version = 9,
        .entries = {{.serial = 5, .not_after = 100}, {.serial = 11, .not_after = 200}},
        .signature = {}};
    l.signature.fill(std::byte{0x6B});
    return l;
}

auto le_at(const std::vector<std::byte>& b, std::size_t off, std::size_t n) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < n; ++i) {
        v |= std::to_integer<std::uint64_t>(b[off + i]) << (8 * i);
    }
    return v;
}

auto put_le(std::vector<std::byte>& b, std::size_t off, std::size_t n, std::uint64_t v) -> void {
    for (std::size_t i = 0; i < n; ++i) {
        b[off + i] = static_cast<std::byte>((v >> (8 * i)) & 0xFF);
    }
}

auto encoded(const proto::CellKeyCertificate& c) -> std::vector<std::byte> {
    auto b = proto::encode_cell_key_certificate(c);
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto encoded(const proto::CellKeyRevocations& l) -> std::vector<std::byte> {
    auto b = proto::encode_cell_key_revocations(l);
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto cert_error(std::span<const std::byte> b) -> DecodeError {
    auto c = proto::decode_cell_key_certificate(b);
    BOOST_REQUIRE(!c.has_value());
    return c.error();
}

auto list_error(std::span<const std::byte> b) -> DecodeError {
    auto l = proto::decode_cell_key_revocations(b);
    BOOST_REQUIRE(!l.has_value());
    return l.error();
}

auto encode_error(const proto::CellKeyCertificate& c) -> DecodeError {
    auto b = proto::encode_cell_key_certificate(c);
    BOOST_REQUIRE(!b.has_value());
    return b.error();
}

auto encode_error(const proto::CellKeyRevocations& l) -> DecodeError {
    auto b = proto::encode_cell_key_revocations(l);
    BOOST_REQUIRE(!b.has_value());
    return b.error();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(cell_key, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(certificate_layout_is_pinned) {
    const auto b = encoded(sample());
    BOOST_REQUIRE(b.size() == proto::cell_key_certificate_size);
    BOOST_TEST(le_at(b, 0x00, 4) == 0x4B43'4B41U);  // "AKCK"
    BOOST_TEST(std::to_integer<char>(b[0]) == 'A');
    BOOST_TEST(std::to_integer<char>(b[2]) == 'C');
    BOOST_TEST(le_at(b, 0x04, 2) == 1U);
    BOOST_TEST(le_at(b, 0x06, 2) == 1U);
    BOOST_TEST(le_at(b, 0x08, 4) == 7U);
    BOOST_TEST(le_at(b, 0x0C, 2) == 0x21U);
    BOOST_TEST(le_at(b, 0x0E, 1) == 1U);
    BOOST_TEST(le_at(b, 0x0F, 5) == 0U);
    BOOST_TEST(le_at(b, 0x14, 1) == 0x33U);
    BOOST_TEST(le_at(b, 0x33, 1) == 0x33U);
    BOOST_TEST(le_at(b, 0x34, 8) == 1'000U);
    BOOST_TEST(le_at(b, 0x3C, 8) == 2'000U);
    BOOST_TEST(le_at(b, 0x44, 8) == 42U);
    BOOST_TEST(le_at(b, 0x4C, 1) == 0x5AU);
    BOOST_TEST(proto::cell_key_signed_bytes(b).size() == 0x4CU);
}

BOOST_AUTO_TEST_CASE(certificate_round_trips) {
    for (auto purpose : {proto::CellKeyPurpose::cell, proto::CellKeyPurpose::regional_network}) {
        auto c = sample();
        c.purpose = purpose;
        if (purpose == proto::CellKeyPurpose::regional_network) {
            c.cell_id = 0;
        }
        auto back = proto::decode_cell_key_certificate(encoded(c));
        BOOST_TEST_REQUIRE(back.has_value());
        BOOST_TEST((*back == c));
    }
    // Cell 0 with purpose cell: a one-cell deployment moving to delegation.
    auto zero = sample();
    zero.cell_id = 0;
    BOOST_TEST(proto::decode_cell_key_certificate(encoded(zero)).has_value());
}

BOOST_AUTO_TEST_CASE(set_signature_fills_the_trailing_bytes) {
    auto b = encoded(sample());
    std::array<std::byte, proto::ed25519_signature_size> sig{};
    sig.fill(std::byte{0xC3});
    proto::set_cell_key_signature(b, sig);
    BOOST_TEST(le_at(b, 0x4B, 1) == 0U);
    BOOST_TEST(le_at(b, 0x4C, 1) == 0xC3U);
    BOOST_TEST(le_at(b, b.size() - 1, 1) == 0xC3U);
}

BOOST_AUTO_TEST_CASE(certificate_decode_is_strict) {
    const auto good = encoded(sample());
    BOOST_TEST((cert_error(std::span{good}.first(good.size() - 1)) == DecodeError::truncated));
    auto longer = good;
    longer.push_back(std::byte{0});
    BOOST_TEST((cert_error(longer) == DecodeError::trailing_bytes));

    const auto with = [&](std::size_t off, std::size_t n, std::uint64_t v) {
        auto b = good;
        put_le(b, off, n, v);
        return cert_error(b);
    };
    BOOST_TEST((with(0x00, 4, 0x4B43'4B42) == DecodeError::bad_magic));
    BOOST_TEST((with(0x04, 2, 2) == DecodeError::bad_version));
    BOOST_TEST((with(0x06, 2, 0) == DecodeError::bad_key_id));
    BOOST_TEST((with(0x0C, 2, 0) == DecodeError::bad_key_id));
    BOOST_TEST((with(0x0C, 2, 1) == DecodeError::bad_key_id));  // same as the root's
    BOOST_TEST((with(0x0E, 1, 0) == DecodeError::unknown_value));
    BOOST_TEST((with(0x0E, 1, 3) == DecodeError::unknown_value));
    BOOST_TEST((with(0x0E, 1, 2) == DecodeError::bad_cell_key));  // network key in cell 7
    for (std::size_t off = 0x0F; off < 0x14; ++off) {
        BOOST_TEST((with(off, 1, 1) == DecodeError::reserved_not_zero));
    }
    auto zero_key = good;
    std::fill_n(zero_key.begin() + 0x14, 32, std::byte{0});
    BOOST_TEST((cert_error(zero_key) == DecodeError::bad_public_key));
    BOOST_TEST((with(0x34, 8, 2'000) == DecodeError::bad_validity));
    BOOST_TEST((with(0x44, 8, 0) == DecodeError::bad_id));
}

BOOST_AUTO_TEST_CASE(certificate_encode_enforces_the_decoder_rules) {
    auto c = sample();
    c.cell_key_id = c.key_id;
    BOOST_TEST((encode_error(c) == DecodeError::bad_key_id));
    c = sample();
    c.purpose = proto::CellKeyPurpose::regional_network;
    BOOST_TEST((encode_error(c) == DecodeError::bad_cell_key));
    c = sample();
    c.purpose = static_cast<proto::CellKeyPurpose>(9);
    BOOST_TEST((encode_error(c) == DecodeError::unknown_value));
    c = sample();
    c.public_key = {};
    BOOST_TEST((encode_error(c) == DecodeError::bad_public_key));
    c = sample();
    c.not_after = c.not_before;
    BOOST_TEST((encode_error(c) == DecodeError::bad_validity));
    c = sample();
    c.serial = 0;
    BOOST_TEST((encode_error(c) == DecodeError::bad_id));
}

BOOST_AUTO_TEST_CASE(revocations_layout_is_pinned) {
    const auto b = encoded(sample_list());
    BOOST_REQUIRE(b.size() == proto::cell_key_revocations_size(2));
    BOOST_TEST(le_at(b, 0x00, 4) == 0x524B'4B41U);  // "AKKR"
    BOOST_TEST(le_at(b, 0x04, 2) == 1U);
    BOOST_TEST(le_at(b, 0x06, 2) == 1U);
    BOOST_TEST(le_at(b, 0x08, 8) == 0U);
    BOOST_TEST(le_at(b, 0x10, 8) == 9U);
    BOOST_TEST(le_at(b, 0x18, 4) == 2U);
    BOOST_TEST(le_at(b, 0x1C, 4) == 0U);
    BOOST_TEST(le_at(b, 0x20, 8) == 5U);
    BOOST_TEST(le_at(b, 0x28, 8) == 100U);
    BOOST_TEST(le_at(b, 0x30, 8) == 11U);
    BOOST_TEST(le_at(b, 0x38, 8) == 200U);
    BOOST_TEST(le_at(b, 0x40, 1) == 0x6BU);
}

BOOST_AUTO_TEST_CASE(revocations_round_trip) {
    auto back = proto::decode_cell_key_revocations(encoded(sample_list()));
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST((*back == sample_list()));

    auto empty = sample_list();
    empty.entries.clear();
    auto e = proto::decode_cell_key_revocations(encoded(empty));
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(e->entries.empty());

    auto full = sample_list();
    full.entries.clear();
    for (std::uint64_t s = 1; s <= proto::max_cell_key_revocations; ++s) {
        full.entries.push_back({.serial = s, .not_after = s * 10});
    }
    const auto fb = encoded(full);
    BOOST_TEST(fb.size() == proto::max_cell_key_revocations_size);
    auto f = proto::decode_cell_key_revocations(fb);
    BOOST_TEST_REQUIRE(f.has_value());
    BOOST_TEST((*f == full));
}

BOOST_AUTO_TEST_CASE(revocations_decode_is_strict) {
    const auto good = encoded(sample_list());
    BOOST_TEST((list_error(std::span{good}.first(0x1F)) == DecodeError::truncated));
    BOOST_TEST((list_error(std::span{good}.first(good.size() - 1)) == DecodeError::truncated));
    auto longer = good;
    longer.push_back(std::byte{0});
    BOOST_TEST((list_error(longer) == DecodeError::trailing_bytes));

    const auto with = [&](std::size_t off, std::size_t n, std::uint64_t v) {
        auto b = good;
        put_le(b, off, n, v);
        return list_error(b);
    };
    BOOST_TEST((with(0x00, 4, 0) == DecodeError::bad_magic));
    BOOST_TEST((with(0x04, 2, 2) == DecodeError::bad_version));
    BOOST_TEST((with(0x06, 2, 0) == DecodeError::bad_key_id));
    BOOST_TEST((with(0x08, 4, 1) == DecodeError::reserved_not_zero));
    BOOST_TEST((with(0x0C, 4, 1) == DecodeError::reserved_not_zero));
    BOOST_TEST((with(0x1C, 4, 1) == DecodeError::reserved_not_zero));
    BOOST_TEST((with(0x10, 8, 0) == DecodeError::bad_list_version));
    // A hostile count is refused before anything is allocated.
    BOOST_TEST(
        (with(0x18, 4, proto::max_cell_key_revocations + 1) == DecodeError::too_many_entries));
    BOOST_TEST((with(0x18, 4, 3) == DecodeError::truncated));
    BOOST_TEST((with(0x18, 4, 1) == DecodeError::trailing_bytes));
    BOOST_TEST((with(0x20, 8, 0) == DecodeError::bad_id));
    BOOST_TEST((with(0x30, 8, 5) == DecodeError::not_ascending));
}

BOOST_AUTO_TEST_CASE(revocations_encode_enforces_the_decoder_rules) {
    auto l = sample_list();
    l.list_version = 0;
    BOOST_TEST((encode_error(l) == DecodeError::bad_list_version));
    l = sample_list();
    l.key_id = proto::no_key_id;
    BOOST_TEST((encode_error(l) == DecodeError::bad_key_id));
    l = sample_list();
    std::swap(l.entries[0], l.entries[1]);
    BOOST_TEST((encode_error(l) == DecodeError::not_ascending));
    l = sample_list();
    l.entries.resize(proto::max_cell_key_revocations + 1);
    BOOST_TEST((encode_error(l) == DecodeError::too_many_entries));
}

BOOST_AUTO_TEST_CASE(new_error_has_a_name) {
    BOOST_TEST(std::string_view{proto::to_string(DecodeError::bad_cell_key)} != "unknown");
}

BOOST_AUTO_TEST_SUITE_END()
