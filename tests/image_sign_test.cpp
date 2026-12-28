// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/image-release-pipeline/ Requirements 4.2-4.3 and
// 4.5, task 5: ak-image-sign's core places detached signatures into the
// records ak-image-pack wrote, and check_signed_image accepts the result
// only when helm's and hull's checks would: right key, right signatures,
// the release naming the descriptor's image, every chunk matching the
// manifest, and a service VM image's root naming its descriptor's service.

#define BOOST_TEST_MODULE image_sign_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/image_sign.hpp"
#include "hull/initrd_cpio.hpp"
#include "hull/signature_verifier.hpp"
#include "objstore/host_image_pack.hpp"
#include "proto/host_image.hpp"
#include "proto/host_release.hpp"
#include "proto/service_vm.hpp"

#if AK_HAS_ZSTD
#include <zstd.h>
#endif

namespace ak::hull::image_sign {
auto operator<<(std::ostream& os, SignError e) -> std::ostream& {
    return os << to_string(e);
}
}  // namespace ak::hull::image_sign

// Optional errors are compared but not printed.
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<ak::hull::image_sign::SignError>)

namespace {

namespace proto = ak::proto;
namespace sign = ak::hull::image_sign;
using ak::test::TestSigner;
using sign::SignError;

constexpr ak::hull::KeyId image_key_id = 7;
constexpr std::uint64_t release_number = 42;
constexpr std::size_t image_bytes = (std::size_t{1} << 20) * 2 + 1234;  // three chunks
constexpr std::uint8_t channel = 2;
constexpr std::uint32_t min_firmware = 5;

auto bytes_of(std::string_view s) -> std::vector<std::byte> {
    const auto b = std::as_bytes(std::span{s.data(), s.size()});
    return {b.begin(), b.end()};
}

auto verifier(std::string_view public_hex, ak::hull::KeyId id = image_key_id)
    -> ak::hull::SignatureVerifier {
    const std::array keys{ak::test::controller_key(id, public_hex)};
    auto v = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(v);
    return std::move(*v);
}

// A fake image: patterned bytes, with `root` (a newc archive) in the
// middle, as a vmlinux carries its built-in initramfs.
auto make_image(std::span<const std::byte> root = {}) -> std::vector<std::byte> {
    std::vector<std::byte> image(image_bytes);
    for (std::size_t i = 0; i < image.size(); ++i) {
        image[i] = static_cast<std::byte>((i * 131U) ^ (i >> 9U));
    }
    // Odd offset: the archive is not 4-aligned inside the image.
    std::ranges::copy(root, image.begin() + 4097);
    return image;
}

auto marker_root(std::string_view text) -> std::vector<std::byte> {
    const std::array entries{
        ak::hull::CpioEntry{.path = "etc", .mode = 0755, .directory = true},
        ak::hull::CpioEntry{.path = "etc/kythira", .mode = 0755, .directory = true},
        ak::hull::CpioEntry{.path = std::string{sign::service_marker_name}, .data = bytes_of(text)},
        ak::hull::CpioEntry{.path = "init",
                            .mode = 0755,
                            .data = bytes_of("\x7f"
                                             "ELF")},
    };
    return ak::hull::newc_archive(entries);
}

// A zstd frame's magic number, as it starts every frame.
const std::array<std::byte, 4> zstd_magic{std::byte{0x28}, std::byte{0xB5}, std::byte{0x2F},
                                          std::byte{0xFD}};

#if AK_HAS_ZSTD
// `root` compressed as kythira's kernel build compresses its initramfs.
auto zstd_frame(std::span<const std::byte> root) -> std::vector<std::byte> {
    std::vector<std::byte> out(ZSTD_compressBound(root.size()));
    const auto n = ZSTD_compress(out.data(), out.size(), root.data(), root.size(), 19);
    BOOST_REQUIRE(ZSTD_isError(n) == 0U);
    out.resize(n);
    return out;
}
#endif

// The four objects ak-image-pack --host writes for `image`.
struct Packed {
    std::vector<std::byte> data;
    std::vector<std::byte> manifest;
    std::vector<std::byte> descriptor;
    std::vector<std::byte> release;
};

auto pack(std::vector<std::byte> image, proto::HostImageKind kind = proto::HostImageKind::hull,
          proto::ServiceKind service = {}) -> Packed {
    auto m = ak::objstore::pack_host_manifest(image);
    BOOST_REQUIRE(m);
    const proto::HostImage d{.key_id = image_key_id,
                             .image_version = release_number,
                             .size = image.size(),
                             .kind = kind,
                             .digest = m->image_digest,
                             .signature = {},
                             .service = service};
    const proto::HostRelease r{.key_id = image_key_id,
                               .image_version = release_number,
                               .size = image.size(),
                               .kind = kind,
                               .channel = channel,
                               .min_firmware = min_firmware,
                               .digest = m->image_digest,
                               .manifest = m->name,
                               .signature = {},
                               .service = service};
    auto de = proto::encode_host_image(d);
    auto re = proto::encode_host_release(r);
    BOOST_REQUIRE(de && re);
    return {.data = std::move(image),
            .manifest = std::move(m->bytes),
            .descriptor = std::move(*de),
            .release = std::move(*re)};
}

// Signs as the pipeline does: the signer sees only the signed bytes.
auto sign_with(const Packed& p, const TestSigner& signer)
    -> std::expected<sign::SignedRecords, SignError> {
    const auto sd = signer.sign(proto::host_image_signed_bytes(p.descriptor));
    const auto sr = signer.sign(proto::host_release_signed_bytes(p.release));
    return sign::place_signatures(p.descriptor, p.release, sd, sr);
}

auto check(const Packed& p, const sign::SignedRecords& s, const ak::hull::SignatureVerifier& v)
    -> std::expected<sign::CheckedImage, SignError> {
    return sign::check_signed_image(s.descriptor, s.release, p.manifest, p.data, v);
}

auto error_of(const std::expected<sign::CheckedImage, SignError>& r) -> std::optional<SignError> {
    return r ? std::nullopt : std::optional{r.error()};
}

auto marker_error(std::span<const std::byte> image) -> std::optional<SignError> {
    const auto r = sign::find_service_marker(image);
    return r ? std::nullopt : std::optional{r.error()};
}

auto place_error(std::span<const std::byte> d, std::span<const std::byte> r)
    -> std::optional<SignError> {
    const std::array<std::byte, proto::ed25519_signature_size> sig{};
    const auto placed = sign::place_signatures(d, r, sig, sig);
    return placed ? std::nullopt : std::optional{placed.error()};
}

const TestSigner key1{ak::test::rfc_test1_secret};
const TestSigner key2{ak::test::rfc_test2_secret};

}  // namespace

BOOST_AUTO_TEST_CASE(signed_hull_image_checks_and_keeps_its_fields) {
    const auto p = pack(make_image());
    const auto s = sign_with(p, key1);
    BOOST_REQUIRE(s);
    // Only the signature bytes changed.
    BOOST_TEST(std::ranges::equal(proto::host_image_signed_bytes(s->descriptor),
                                  proto::host_image_signed_bytes(p.descriptor)));
    BOOST_TEST(std::ranges::equal(proto::host_release_signed_bytes(s->release),
                                  proto::host_release_signed_bytes(p.release)));
    const auto c = check(p, *s, verifier(ak::test::rfc_test1_public));
    BOOST_REQUIRE(c);
    BOOST_TEST(c->descriptor.image_version == release_number);
    BOOST_TEST(c->release.channel == channel);
    BOOST_TEST(c->release.min_firmware == min_firmware);
}

BOOST_AUTO_TEST_CASE(another_key_or_key_id_is_refused) {
    const auto p = pack(make_image());
    const auto s = sign_with(p, key2);
    BOOST_REQUIRE(s);
    BOOST_TEST(error_of(check(p, *s, verifier(ak::test::rfc_test1_public))) ==
               SignError::bad_signature);
    // The fleet's keys do not include the record's key ID.
    BOOST_TEST(error_of(check(p, *s, verifier(ak::test::rfc_test2_public, 8))) ==
               SignError::unknown_key);
}

BOOST_AUTO_TEST_CASE(a_bad_release_signature_alone_is_refused) {
    const auto p = pack(make_image());
    const auto sd = key1.sign(proto::host_image_signed_bytes(p.descriptor));
    const auto sr = key2.sign(proto::host_release_signed_bytes(p.release));
    const auto s = sign::place_signatures(p.descriptor, p.release, sd, sr);
    BOOST_REQUIRE(s);
    BOOST_TEST(error_of(check(p, *s, verifier(ak::test::rfc_test1_public))) ==
               SignError::bad_signature);
}

BOOST_AUTO_TEST_CASE(swapped_signatures_are_refused) {
    const auto p = pack(make_image());
    const auto sd = key1.sign(proto::host_image_signed_bytes(p.descriptor));
    const auto sr = key1.sign(proto::host_release_signed_bytes(p.release));
    const auto s = sign::place_signatures(p.descriptor, p.release, sr, sd);
    BOOST_REQUIRE(s);
    BOOST_TEST(error_of(check(p, *s, verifier(ak::test::rfc_test1_public))) ==
               SignError::bad_signature);
}

BOOST_AUTO_TEST_CASE(signed_records_are_not_signed_again) {
    const auto p = pack(make_image());
    const auto s = sign_with(p, key1);
    BOOST_REQUIRE(s);
    const auto sd = key1.sign(proto::host_image_signed_bytes(s->descriptor));
    const auto again = sign::place_signatures(s->descriptor, p.release, sd, sd);
    BOOST_REQUIRE(!again);
    BOOST_TEST(again.error() == SignError::already_signed);
}

BOOST_AUTO_TEST_CASE(undecodable_records_are_refused) {
    const auto p = pack(make_image());
    auto d = p.descriptor;
    d[0] = std::byte{0};
    BOOST_TEST(place_error(d, p.release) == SignError::bad_descriptor);
    const auto short_release = std::span{p.release}.first(p.release.size() - 1);
    BOOST_TEST(place_error(p.descriptor, short_release) == SignError::bad_release);
}

BOOST_AUTO_TEST_CASE(data_that_is_not_the_descriptors_image_is_refused) {
    auto p = pack(make_image());
    const auto s = sign_with(p, key1);
    BOOST_REQUIRE(s);
    const auto v = verifier(ak::test::rfc_test1_public);
    auto flipped = p;
    flipped.data[100] ^= std::byte{1};
    BOOST_TEST(error_of(check(flipped, *s, v)) == SignError::wrong_digest);
    auto shorter = p;
    shorter.data.pop_back();
    BOOST_TEST(error_of(check(shorter, *s, v)) == SignError::wrong_size);
}

BOOST_AUTO_TEST_CASE(a_release_for_another_image_is_refused) {
    const auto p = pack(make_image());
    auto other_image = make_image();
    other_image[0] ^= std::byte{1};
    const auto other = pack(other_image);
    const auto sd = key1.sign(proto::host_image_signed_bytes(p.descriptor));
    const auto sr = key1.sign(proto::host_release_signed_bytes(other.release));
    const auto s = sign::place_signatures(p.descriptor, other.release, sd, sr);
    BOOST_REQUIRE(s);
    BOOST_TEST(error_of(check(p, *s, verifier(ak::test::rfc_test1_public))) ==
               SignError::release_mismatch);
}

BOOST_AUTO_TEST_CASE(a_manifest_the_release_does_not_name_is_refused) {
    auto p = pack(make_image());
    const auto s = sign_with(p, key1);
    BOOST_REQUIRE(s);
    p.manifest.back() ^= std::byte{1};
    BOOST_TEST(error_of(check(p, *s, verifier(ak::test::rfc_test1_public))) ==
               SignError::bad_manifest);
}

BOOST_AUTO_TEST_CASE(service_vm_image_needs_its_marker_to_name_its_service) {
    const auto v = verifier(ak::test::rfc_test1_public);
    using K = proto::HostImageKind;
    using S = proto::ServiceKind;

    const auto khold = pack(make_image(marker_root("khold\n")), K::service_vm, S::khold);
    const auto s = sign_with(khold, key1);
    BOOST_REQUIRE(s);
    const auto c = check(khold, *s, v);
    BOOST_REQUIRE(c);
    BOOST_TEST((c->descriptor.service == S::khold));

    // The khold image signed as the S3 service VM.
    const auto mislabelled = pack(make_image(marker_root("khold\n")), K::service_vm, S::s3_storage);
    const auto sm = sign_with(mislabelled, key1);
    BOOST_REQUIRE(sm);
    BOOST_TEST(error_of(check(mislabelled, *sm, v)) == SignError::wrong_service);

    // No marker at all.
    const auto bare = pack(make_image(), K::service_vm, S::s3_storage);
    const auto sb = sign_with(bare, key1);
    BOOST_REQUIRE(sb);
    BOOST_TEST(error_of(check(bare, *sb, v)) == SignError::no_service_marker);
}

BOOST_AUTO_TEST_CASE(marker_text_is_one_known_service) {
    BOOST_TEST((sign::find_service_marker(marker_root("s3_storage\n")).value() ==
                proto::ServiceKind::s3_storage));
    // Without its newline too.
    BOOST_TEST(
        (sign::find_service_marker(marker_root("khold")).value() == proto::ServiceKind::khold));
    for (const auto* text : {"khold\n\n", "redis\n", " khold\n", "KHOLD\n"}) {
        BOOST_TEST_INFO(text);
        BOOST_TEST(marker_error(marker_root(text)) == SignError::bad_service_marker);
    }
    // Empty and oversized markers.
    BOOST_TEST(marker_error(marker_root("")) == SignError::bad_service_marker);
    BOOST_TEST(marker_error(marker_root(std::string(40, 'k'))) == SignError::bad_service_marker);
}

BOOST_AUTO_TEST_CASE(marker_name_outside_an_entry_is_not_a_marker) {
    // The path as a string in a program, with its NUL.
    auto image = make_image();
    const std::string_view s{"etc/kythira/service-vm\0", 23};
    const auto b = bytes_of(s);
    std::ranges::copy(b, image.begin() + 200000);
    const auto r = sign::find_service_marker(image);
    BOOST_REQUIRE(r);
    BOOST_TEST(!r->has_value());
}

BOOST_AUTO_TEST_CASE(two_markers_must_agree) {
    auto root = marker_root("khold\n");
    const auto second = marker_root("s3_storage\n");
    root.insert(root.end(), second.begin(), second.end());
    BOOST_TEST(marker_error(root) == SignError::conflicting_markers);
    auto same = marker_root("khold\n");
    const auto again = marker_root("khold\n");
    same.insert(same.end(), again.begin(), again.end());
    BOOST_TEST((sign::find_service_marker(same).value() == proto::ServiceKind::khold));
}

BOOST_AUTO_TEST_CASE(truncated_or_corrupt_marker_entry_is_refused) {
    const auto root = marker_root("khold\n");
    const auto needle = bytes_of(std::string_view{"etc/kythira/service-vm\0", 23});
    const auto hit = std::ranges::search(root, needle);
    BOOST_REQUIRE(!hit.empty());
    const auto name_at = static_cast<std::size_t>(hit.begin() - root.begin());
    // Cut inside the data.
    BOOST_TEST(marker_error(std::span{root}.first(name_at + 25)) == SignError::bad_service_marker);
    // A directory of that name.
    auto dir = root;
    dir[name_at - 110 + 6 + 8 + 4] = std::byte{'4'};  // mode 0x81A4 -> 0x41A4: a directory
    BOOST_TEST(marker_error(dir) == SignError::bad_service_marker);
    // A non-hex digit in a field.
    auto junk = root;
    junk[name_at - 110 + 6 + (6 * 8)] = std::byte{'x'};  // filesize
    BOOST_TEST(marker_error(junk) == SignError::bad_service_marker);
}

#if AK_HAS_ZSTD
BOOST_AUTO_TEST_CASE(marker_in_a_zstd_compressed_root_is_found) {
    const auto v = verifier(ak::test::rfc_test1_public);
    using K = proto::HostImageKind;
    using S = proto::ServiceKind;
    // kythira's service VM vmlinux carries its root as one zstd frame.
    const auto root = zstd_frame(marker_root("khold\n"));
    BOOST_TEST(std::ranges::search(root, bytes_of("service-vm")).empty());
    const auto image = make_image(root);
    BOOST_TEST((sign::find_service_marker(image).value() == S::khold));

    const auto khold = pack(image, K::service_vm, S::khold);
    const auto s = sign_with(khold, key1);
    BOOST_REQUIRE(s);
    BOOST_TEST(check(khold, *s, v).has_value());
    const auto mislabelled = pack(image, K::service_vm, S::s3_storage);
    const auto sm = sign_with(mislabelled, key1);
    BOOST_REQUIRE(sm);
    BOOST_TEST(error_of(check(mislabelled, *sm, v)) == SignError::wrong_service);
}

BOOST_AUTO_TEST_CASE(frames_that_are_not_a_newc_root_are_skipped) {
    // A stray magic number, a frame of something else, and a root frame
    // cut short: none is a root, so there is no marker.
    auto image = make_image();
    std::ranges::copy(zstd_magic, image.begin() + 1000);
    const auto other = zstd_frame(bytes_of(std::string(5000, 'x')));
    std::ranges::copy(other, image.begin() + 9000);
    const auto root = zstd_frame(marker_root("khold\n"));
    const auto cut = std::span{root}.first(root.size() / 2);
    image.resize(image.size() + cut.size());
    std::ranges::copy(cut, image.end() - static_cast<std::ptrdiff_t>(cut.size()));
    const auto r = sign::find_service_marker(image);
    BOOST_REQUIRE(r);
    BOOST_TEST(!r->has_value());
}

BOOST_AUTO_TEST_CASE(compressed_root_past_the_limit_is_refused) {
    std::vector<std::byte> big(std::size_t{1} << 20);
    const auto marker = marker_root("khold\n");
    std::ranges::copy(marker, big.begin());
    const auto image = make_image(zstd_frame(big));
    BOOST_TEST((sign::find_service_marker(image).value() == proto::ServiceKind::khold));
    const auto r = sign::find_service_marker(image, std::size_t{1} << 19);
    BOOST_REQUIRE(!r);
    BOOST_TEST((r.error() == SignError::root_too_large));
}

BOOST_AUTO_TEST_CASE(plain_and_compressed_markers_must_agree) {
    auto image = make_image(marker_root("s3_storage\n"));
    const auto frame = zstd_frame(marker_root("khold\n"));
    std::ranges::copy(frame, image.begin() + 300000);
    BOOST_TEST(marker_error(image) == SignError::conflicting_markers);
}
#else
BOOST_AUTO_TEST_CASE(without_zstd_a_possible_compressed_root_is_refused) {
    auto image = make_image();
    std::ranges::copy(zstd_magic, image.begin() + 1000);
    BOOST_TEST(marker_error(image) == SignError::no_zstd);
    // A plain marker still counts.
    auto plain = make_image(marker_root("khold\n"));
    std::ranges::copy(zstd_magic, plain.begin() + 300000);
    BOOST_TEST((sign::find_service_marker(plain).value() == proto::ServiceKind::khold));
}
#endif
