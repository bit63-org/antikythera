// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/fleet-cells/ Requirement 8.1, task 9: the signed host
// release. Layout, rules both ways, strict decoding, the descriptor match
// and object keys.

#define BOOST_TEST_MODULE proto_host_release_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "ed25519_test_support.hpp"
#include "proto/host_release.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
using ak::test::from_hex;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;

namespace {

auto sample() -> proto::HostRelease {
    proto::HostRelease h{.key_id = 2,
                         .image_version = 7,
                         .size = 4096,
                         .kind = proto::HostImageKind::hull,
                         .channel = 3,
                         .min_firmware = 0x0102,
                         .digest = {},
                         .manifest = {},
                         .signature = {}};
    h.digest.fill(std::byte{0xAB});
    h.manifest.fill(std::byte{0xCD});
    h.signature.fill(std::byte{0x11});
    return h;
}

auto encoded(const proto::HostRelease& h) -> std::vector<std::byte> {
    auto b = proto::encode_host_release(h);
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto error(std::span<const std::byte> b) -> DecodeError {
    auto h = proto::decode_host_release(b);
    BOOST_REQUIRE(!h.has_value());
    return h.error();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(host_release, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips_and_is_pinned) {
    const auto b = encoded(sample());
    BOOST_TEST(b.size() == proto::host_release_size);
    BOOST_TEST(b.size() == 0xA0U);
    BOOST_TEST(std::ranges::equal(std::span{b}.first(0x20), from_hex("414b485201000200"
                                                                     "0700000000000000"
                                                                     "0010000000000000"
                                                                     "0103000002010000")));
    BOOST_TEST(std::to_integer<unsigned>(b[0x40]) == 0xCDU);
    BOOST_TEST(std::to_integer<unsigned>(b[0x60]) == 0x11U);
    auto d = proto::decode_host_release(b);
    BOOST_REQUIRE(d.has_value());
    BOOST_TEST((*d == sample()));
    BOOST_TEST(proto::host_release_signed_bytes(b).size() == 0x60U);
}

BOOST_AUTO_TEST_CASE(signature_lands_after_the_signed_bytes) {
    auto b = encoded(sample());
    proto::Ed25519Signature sig{};
    sig.fill(std::byte{0x5A});
    proto::set_host_release_signature(b, sig);
    BOOST_TEST(std::to_integer<unsigned>(b[0x5F]) == 0xCDU);
    BOOST_TEST(std::to_integer<unsigned>(b[0x60]) == 0x5AU);
    BOOST_TEST(std::to_integer<unsigned>(b[0x9F]) == 0x5AU);
}

BOOST_AUTO_TEST_CASE(encode_refuses_what_decode_refuses) {
    auto h = sample();
    h.key_id = 0;
    BOOST_TEST((proto::encode_host_release(h).error() == DecodeError::bad_key_id));
    h = sample();
    h.image_version = 0;
    BOOST_TEST((proto::encode_host_release(h).error() == DecodeError::bad_generation));
    h = sample();
    h.size = 0;
    BOOST_TEST((proto::encode_host_release(h).error() == DecodeError::bad_payload_size));
    h.size = proto::max_host_image_size + 1;
    BOOST_TEST((proto::encode_host_release(h).error() == DecodeError::bad_payload_size));
    h = sample();
    h.kind = static_cast<proto::HostImageKind>(200);
    BOOST_TEST((proto::encode_host_release(h).error() == DecodeError::unknown_value));
    h = sample();
    h.digest = {};
    BOOST_TEST((proto::encode_host_release(h).error() == DecodeError::bad_id));
    h = sample();
    h.manifest = {};
    BOOST_TEST((proto::encode_host_release(h).error() == DecodeError::bad_id));
}

BOOST_AUTO_TEST_CASE(decode_is_strict) {
    const auto good = encoded(sample());
    auto b = good;
    b[1] ^= std::byte{1};
    BOOST_TEST((error(b) == DecodeError::bad_magic));
    b = good;
    b[4] = std::byte{2};
    BOOST_TEST((error(b) == DecodeError::bad_version));
    b = good;
    b[0x1A] = std::byte{1};  // a service on a hull image
    BOOST_TEST((error(b) == DecodeError::bad_service_vm));
    b = good;
    b[0x1B] = std::byte{1};
    BOOST_TEST((error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[0x18] = std::byte{0};
    BOOST_TEST((error(b) == DecodeError::unknown_value));
    BOOST_TEST((error(std::span{good}.first(0x9F)) == DecodeError::truncated));
    b = good;
    b.push_back(std::byte{0});
    BOOST_TEST((error(b) == DecodeError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(matches_only_the_descriptors_image) {
    const auto r = sample();
    proto::HostImage image{.key_id = 9,
                           .image_version = r.image_version,
                           .size = r.size,
                           .kind = r.kind,
                           .digest = r.digest,
                           .signature = {}};
    // The key that signed each may differ.
    BOOST_TEST(proto::release_matches(r, image));
    auto other = image;
    other.image_version = 8;
    BOOST_TEST(!proto::release_matches(r, other));
    other = image;
    other.size = 4097;
    BOOST_TEST(!proto::release_matches(r, other));
    other = image;
    other.kind = proto::HostImageKind::wipe;
    BOOST_TEST(!proto::release_matches(r, other));
    other = image;
    other.digest[5] = std::byte{0};
    BOOST_TEST(!proto::release_matches(r, other));
}

BOOST_AUTO_TEST_CASE(a_service_vm_release_names_its_service) {
    auto r = sample();
    r.kind = proto::HostImageKind::service_vm;
    BOOST_TEST((proto::encode_host_release(r).error() == DecodeError::bad_service_vm));
    r.service = proto::ServiceKind::s3_storage;
    const auto b = encoded(r);
    BOOST_TEST((b[0x1A] == std::byte{2}));
    const auto back = proto::decode_host_release(b);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST((*back == r));
    proto::HostImage image{.key_id = 9,
                           .image_version = r.image_version,
                           .size = r.size,
                           .kind = r.kind,
                           .digest = r.digest,
                           .signature = {},
                           .service = proto::ServiceKind::s3_storage};
    BOOST_TEST(proto::release_matches(r, image));
    image.service = proto::ServiceKind::khold;
    BOOST_TEST(!proto::release_matches(r, image));
    auto bad = b;
    bad[0x1A] = std::byte{3};
    BOOST_TEST((error(bad) == DecodeError::bad_service_vm));
}

BOOST_AUTO_TEST_CASE(object_keys_sit_beside_the_image) {
    proto::ImageDigest d{};
    d[0] = std::byte{0x0F};
    d[31] = std::byte{0xA0};
    const std::string hex = "0f" + std::string(60, '0') + "a0";
    BOOST_TEST(proto::host_release_key(d) == "v1/images/" + hex + "/release");
    BOOST_TEST(proto::host_manifest_key(d) == "v1/images/" + hex + "/manifest");
}

BOOST_AUTO_TEST_SUITE_END()
