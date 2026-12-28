// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/host-model-profiles/ Requirement 2, tasks 1-2: the signed
// model profile. Layout, rules both ways, strict decoding, and hull's
// check in its order (frame digest, record, signature, section digests)
// with the RFC 8032 keys; the partition's frame-then-profile split.

#define BOOST_TEST_MODULE model_profile_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/model_profile.hpp"
#include "proto/model_profile.hpp"
#include "proto/provisioning.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
namespace hull = ak::hull;
using ak::test::from_hex;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;

namespace {

constexpr proto::KeyId key_id = 3;

auto sections() -> hull::ProfileSections {
    return {.model = "r640-bf2",
            .release = 42,
            .key_id = key_id,
            .hull = "mailbox 1af4:1041\nserver-id partition\n",
            .helm = "",
            .card = "link p0 uplink\n"};
}

auto unsigned_record(const hull::ProfileSections& s = sections()) -> std::vector<std::byte> {
    auto b = hull::build_model_profile(s);
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto signed_record(const hull::ProfileSections& s = sections()) -> std::vector<std::byte> {
    auto b = unsigned_record(s);
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    const auto sig = signer.sign(proto::model_profile_signed_bytes(b));
    proto::set_model_profile_signature(b, sig);
    return b;
}

auto verifier() -> hull::SignatureVerifier {
    const std::vector keys{ak::test::controller_key(key_id, ak::test::rfc_test1_public)};
    auto v = hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(v.has_value());
    return std::move(*v);
}

auto error(std::span<const std::byte> b) -> DecodeError {
    auto p = proto::decode_model_profile(b);
    BOOST_REQUIRE(!p.has_value());
    return p.error();
}

auto put32(std::vector<std::byte>& b, std::size_t at, std::uint32_t v) -> void {
    for (std::size_t i = 0; i < 4; ++i) {
        b.at(at + i) = static_cast<std::byte>((v >> (8U * i)) & 0xFFU);
    }
}

}  // namespace

BOOST_AUTO_TEST_SUITE(model_profile, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips_and_is_pinned) {
    const auto s = sections();
    const auto b = unsigned_record();
    BOOST_TEST(b.size() == 0xE0U + s.hull.size() + s.card.size());
    BOOST_TEST(proto::model_profile_header_size == 0xE0U);
    // magic, version 1, key 3, release 42, then the name NUL padded.
    BOOST_TEST(std::ranges::equal(std::span{b}.first(0x18), from_hex("414b4d5001000300"
                                                                     "2a00000000000000"
                                                                     "72363430"
                                                                     "2d626632")));
    BOOST_TEST(std::ranges::all_of(std::span{b}.subspan(0x18, 0x10),
                                   [](std::byte x) { return x == std::byte{0}; }));
    // hull_len, helm_len 0, card_len, reserved.
    BOOST_TEST(std::ranges::equal(std::span{b}.subspan(0x28, 0x10), from_hex("26000000"
                                                                             "00000000"
                                                                             "0f000000"
                                                                             "00000000")));
    // The hull section's SHA-256 is SHA-256 of its text; helm's is zero.
    const auto hull_digest = hull::model_profile_digest(std::as_bytes(std::span{s.hull}));
    BOOST_REQUIRE(hull_digest.has_value());
    BOOST_TEST(std::ranges::equal(std::span{b}.subspan(0x38, 32), *hull_digest));
    BOOST_TEST(std::ranges::all_of(std::span{b}.subspan(0x58, 32),
                                   [](std::byte x) { return x == std::byte{0}; }));
    BOOST_TEST(std::to_integer<char>(b.at(0xE0)) == 'm');
    BOOST_TEST(std::to_integer<char>(b.at(0xE0 + s.hull.size())) == 'l');
    BOOST_TEST(proto::model_profile_signed_bytes(b).size() == 0xA0U);
    BOOST_TEST(proto::model_profile_size(b) == b.size());
    BOOST_TEST(proto::model_profile_size(std::span{b}.first(0xE0)) == b.size());
    BOOST_TEST(proto::model_profile_size(std::span{b}.first(0xDF)) == 0U);

    const auto d = proto::decode_model_profile(b);
    BOOST_REQUIRE(d.has_value());
    BOOST_TEST(d->model == "r640-bf2");
    BOOST_TEST(d->release == 42U);
    BOOST_TEST(d->hull == s.hull);
    BOOST_TEST(d->helm.empty());
    BOOST_TEST(d->card == s.card);
    BOOST_TEST((*proto::encode_model_profile(*d) == b));
    BOOST_TEST(proto::model_profile_key(proto::ImageDigest{}) ==
               "v1/profiles/" + std::string(64, '0'));
}

BOOST_AUTO_TEST_CASE(the_signature_lands_after_the_signed_bytes) {
    auto b = unsigned_record();
    proto::Ed25519Signature sig{};
    sig.fill(std::byte{0x5A});
    proto::set_model_profile_signature(b, sig);
    BOOST_TEST(std::to_integer<unsigned>(b.at(0x9F)) == 0U);
    BOOST_TEST(std::to_integer<unsigned>(b.at(0xA0)) == 0x5AU);
    BOOST_TEST(std::to_integer<unsigned>(b.at(0xDF)) == 0x5AU);
    BOOST_TEST(std::to_integer<char>(b.at(0xE0)) == 'm');
    BOOST_TEST((proto::decode_model_profile(b)->signature == sig));
}

BOOST_AUTO_TEST_CASE(refuses_what_breaks_the_rules) {
    const auto good = unsigned_record();
    BOOST_TEST((error(std::span{good}.first(0xDF)) == DecodeError::truncated));
    BOOST_TEST((error(std::span{good}.first(good.size() - 1)) == DecodeError::truncated));
    auto b = good;
    b.push_back(std::byte{'\n'});
    BOOST_TEST((error(b) == DecodeError::trailing_bytes));
    b = good;
    b.at(0) = std::byte{'B'};
    BOOST_TEST((error(b) == DecodeError::bad_magic));
    b = good;
    b.at(4) = std::byte{2};
    BOOST_TEST((error(b) == DecodeError::bad_version));
    b = good;
    b.at(6) = std::byte{0};
    BOOST_TEST((error(b) == DecodeError::bad_key_id));
    b = good;
    std::fill(b.begin() + 0x08, b.begin() + 0x10, std::byte{0});
    BOOST_TEST((error(b) == DecodeError::bad_generation));
    for (const std::size_t at : {std::size_t{0x34}, std::size_t{0x98}, std::size_t{0x9F}}) {
        b = good;
        b.at(at) = std::byte{1};
        BOOST_TEST((error(b) == DecodeError::reserved_not_zero));
    }
    // The name: upper case, a byte after the padding, empty, a leading '-'.
    for (const auto& [at, v] : {std::pair{0x10, 'R'}, {0x20, 'x'}, {0x10, '\0'}, {0x10, '-'}}) {
        b = good;
        b.at(static_cast<std::size_t>(at)) = static_cast<std::byte>(v);
        BOOST_TEST((error(b) == DecodeError::bad_model_profile));
    }
    // A section over the limit, even with the bytes to back it.
    b = good;
    put32(b, 0x28, proto::max_model_section_size + 1);
    BOOST_TEST(proto::model_profile_size(b) == 0U);
    BOOST_TEST((error(b) == DecodeError::bad_model_profile));
    // A digest that says a section is there when it is not, or the reverse.
    b = good;
    b.at(0x58) = std::byte{1};
    BOOST_TEST((error(b) == DecodeError::bad_model_profile));
    b = good;
    std::fill(b.begin() + 0x78, b.begin() + 0x98, std::byte{0});
    BOOST_TEST((error(b) == DecodeError::bad_model_profile));
    b = good;
    std::fill(b.begin() + 0x38, b.begin() + 0x58, std::byte{0});
    BOOST_TEST((error(b) == DecodeError::bad_model_profile));
    // Not text: a tab, a NUL, no final newline.
    for (const std::string& text :
         {std::string{"mailbox\t1af4:1041\n"}, std::string{"a\0b\n", 4}, std::string{"x"}}) {
        auto s = sections();
        s.hull = text;
        BOOST_TEST((hull::build_model_profile(s).error() == DecodeError::bad_text));
        auto raw = good;
        raw.resize(0xE0);
        put32(raw, 0x28, static_cast<std::uint32_t>(text.size()));
        put32(raw, 0x30, 0);
        std::fill(raw.begin() + 0x78, raw.begin() + 0x98, std::byte{0});
        for (const char c : text) {
            raw.push_back(static_cast<std::byte>(c));
        }
        BOOST_TEST((error(raw) == DecodeError::bad_text));
    }
    // Encoding enforces the same rules.
    auto s = sections();
    s.hull.clear();
    BOOST_TEST((hull::build_model_profile(s).error() == DecodeError::bad_model_profile));
    s = sections();
    s.model = std::string(proto::model_name_size + 1, 'a');
    BOOST_TEST((hull::build_model_profile(s).error() == DecodeError::bad_model_profile));
    s.model = std::string(proto::model_name_size, 'a');
    BOOST_TEST(hull::build_model_profile(s).has_value());
    s = sections();
    s.key_id = proto::no_key_id;
    BOOST_TEST((hull::build_model_profile(s).error() == DecodeError::bad_key_id));
    s = sections();
    s.helm = std::string(proto::max_model_section_size, 'x');
    s.helm.back() = '\n';
    BOOST_TEST(hull::build_model_profile(s).has_value());
    s.helm.insert(0, "x");
    BOOST_TEST((hull::build_model_profile(s).error() == DecodeError::bad_model_profile));
}

BOOST_AUTO_TEST_CASE(hull_checks_digest_signature_and_sections_in_order) {
    const auto v = verifier();
    const auto b = signed_record();
    const auto digest = hull::model_profile_digest(b);
    BOOST_REQUIRE(digest.has_value());
    const auto ok = hull::verify_model_profile(b, v, digest);
    BOOST_REQUIRE(ok.has_value());
    BOOST_TEST(ok->profile.hull == sections().hull);
    BOOST_TEST((ok->digest == *digest));
    BOOST_TEST(hull::verify_model_profile(b, v, std::nullopt).has_value());

    // Another profile than the frame names: refused before decoding.
    auto other = *digest;
    other.at(0) ^= std::byte{1};
    BOOST_TEST(
        (hull::verify_model_profile(b, v, other).error() == hull::ProfileError::wrong_profile));
    std::vector<std::byte> junk(8, std::byte{0xFF});
    BOOST_TEST(
        (hull::verify_model_profile(junk, v, digest).error() == hull::ProfileError::wrong_profile));
    BOOST_TEST((hull::verify_model_profile(junk, v, std::nullopt).error() ==
                hull::ProfileError::bad_record));
    // Unsigned, signed by another key, or under a key ID the image lacks.
    BOOST_TEST((hull::verify_model_profile(unsigned_record(), v, std::nullopt).error() ==
                hull::ProfileError::bad_signature));
    auto wrong_key = unsigned_record();
    const ak::test::TestSigner other_signer{ak::test::rfc_test2_secret};
    proto::set_model_profile_signature(
        wrong_key, other_signer.sign(proto::model_profile_signed_bytes(wrong_key)));
    BOOST_TEST((hull::verify_model_profile(wrong_key, v, std::nullopt).error() ==
                hull::ProfileError::bad_signature));
    auto s = sections();
    s.key_id = key_id + 1;
    BOOST_TEST((hull::verify_model_profile(signed_record(s), v, std::nullopt).error() ==
                hull::ProfileError::unknown_key));
    // A section changed after signing: the header still verifies, the
    // section's digest does not (and the record's, so the frame catches
    // it first).
    auto changed = b;
    changed.at(0xE0) = std::byte{'n'};
    BOOST_TEST((hull::verify_model_profile(changed, v, std::nullopt).error() ==
                hull::ProfileError::section_digest));
    BOOST_TEST((hull::verify_model_profile(changed, v, digest).error() ==
                hull::ProfileError::wrong_profile));
    // A header field changed after signing.
    auto header = b;
    header.at(0x08) = std::byte{43};
    BOOST_TEST((hull::verify_model_profile(header, v, std::nullopt).error() ==
                hull::ProfileError::bad_signature));
}

BOOST_AUTO_TEST_CASE(the_partition_holds_the_frame_then_the_profile) {
    const auto profile = signed_record();
    const auto digest = hull::model_profile_digest(profile);
    BOOST_REQUIRE(digest.has_value());
    const auto frame = proto::encode_provisioning(
        {.server_id = 7, .boot_epoch = 2, .sequence_floor = 1, .profile_sha256 = digest});
    BOOST_REQUIRE(frame.has_value());
    std::vector<std::byte> content = *frame;
    content.insert(content.end(), profile.begin(), profile.end());
    // A partition is larger than what it holds.
    content.resize(content.size() + 4096, std::byte{0xEE});
    const auto split = hull::split_provisioning_content(content);
    BOOST_REQUIRE(split.has_value());
    BOOST_TEST(std::ranges::equal(split->frame, *frame));
    BOOST_TEST(std::ranges::equal(split->profile, profile));

    // Cut inside the profile, or inside its header.
    BOOST_TEST(!hull::split_provisioning_content(
                    std::span{content}.first(frame->size() + profile.size() - 1))
                    .has_value());
    BOOST_TEST(!hull::split_provisioning_content(std::span{content}.first(frame->size() + 0x10))
                    .has_value());
    BOOST_TEST(!hull::split_provisioning_content(std::span{content}.first(0x10)).has_value());

    // An older frame is followed by nothing.
    const auto v1 = proto::encode_provisioning({.server_id = 7, .boot_epoch = 2});
    BOOST_REQUIRE(v1.has_value());
    std::vector<std::byte> old = *v1;
    old.resize(old.size() + 512, std::byte{0xEE});
    const auto split_old = hull::split_provisioning_content(old);
    BOOST_REQUIRE(split_old.has_value());
    BOOST_TEST(split_old->frame.size() == proto::provisioning_size);
    BOOST_TEST(split_old->profile.empty());
}

BOOST_AUTO_TEST_SUITE_END()
