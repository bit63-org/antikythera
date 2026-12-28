// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes ak-image-sign's parsers (kythira .kiro/specs/image-release-pipeline/
// task 5): the service marker scan over arbitrary image bytes, plain
// and inside zstd frames (built with libzstd), and the
// signed-image check over arbitrary records, manifest and data split from
// one input. Neither may crash; a marker found must be a known service.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "hull/image_sign.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/host_image.hpp"
#include "proto/host_release.hpp"

namespace {

// RFC 8032 7.1 TEST 1's public key: any valid key will do, no input can
// carry a signature it made.
constexpr std::array<std::uint8_t, 32> test_key{
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};

auto verifier() -> const ak::hull::SignatureVerifier& {
    static const auto v = [] {
        ak::hull::ControllerKey k{.id = 1};
        for (std::size_t i = 0; i < k.key.size(); ++i) {
            k.key[i] = static_cast<std::byte>(test_key[i]);
        }
        auto made = ak::hull::SignatureVerifier::create(std::span{&k, 1});
        if (!made) {
            std::abort();
        }
        return std::move(*made);
    }();
    return v;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    namespace sign = ak::hull::image_sign;
    namespace proto = ak::proto;
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};

    // A small inflation limit keeps a zstd bomb in the input cheap.
    constexpr std::size_t max_inflated = std::size_t{1} << 20;
    if (auto m = sign::find_service_marker(bytes, max_inflated); m && *m && !proto::known(**m)) {
        std::abort();
    }

    // descriptor | release | manifest length (1 byte, x16) | manifest | data
    constexpr std::size_t records = proto::host_image_size + proto::host_release_size;
    if (size <= records) {
        return 0;
    }
    const auto descriptor = bytes.first(proto::host_image_size);
    const auto release = bytes.subspan(proto::host_image_size, proto::host_release_size);
    auto rest = bytes.subspan(records);
    const std::size_t manifest_len =
        std::min<std::size_t>(std::to_integer<std::size_t>(rest[0]) * 16, rest.size() - 1);
    const auto manifest = rest.subspan(1, manifest_len);
    const auto image = rest.subspan(1 + manifest_len);
    // No input can sign with test_key's secret, so nothing is accepted.
    if (sign::check_signed_image(descriptor, release, manifest, image, verifier())) {
        std::abort();
    }
    const std::array<std::byte, proto::ed25519_signature_size> sig{};
    (void)sign::place_signatures(descriptor, release, sig, sig);
    return 0;
}
