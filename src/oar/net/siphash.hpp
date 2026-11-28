// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// SipHash-2-4 (Aumasson and Bernstein), the keyed hash the security
// engine's flow table and fragment cache index with
// (.kiro/specs/vpc-security-groups/ Requirement 4.3): under a secret key,
// a peer cannot choose flows that collide in the table.

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <span>

namespace ak::oar::net {

using SipKey = std::array<std::uint64_t, 2>;

namespace detail {

inline auto sip_le64(std::span<const std::byte> b) noexcept -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < b.size(); ++i) {
        v |= std::uint64_t{std::to_integer<std::uint8_t>(b[i])} << (8U * i);
    }
    return v;
}

struct SipState {
    std::uint64_t v0, v1, v2, v3;

    auto round() noexcept -> void {
        v0 += v1;
        v1 = std::rotl(v1, 13);
        v1 ^= v0;
        v0 = std::rotl(v0, 32);
        v2 += v3;
        v3 = std::rotl(v3, 16);
        v3 ^= v2;
        v0 += v3;
        v3 = std::rotl(v3, 21);
        v3 ^= v0;
        v2 += v1;
        v1 = std::rotl(v1, 17);
        v1 ^= v2;
        v2 = std::rotl(v2, 32);
    }
};

}  // namespace detail

// SipHash-2-4 of `data` under `key` (k0 is the first eight key bytes read
// little-endian, k1 the last eight).
[[nodiscard]] inline auto siphash24(const SipKey& key, std::span<const std::byte> data) noexcept
    -> std::uint64_t {
    constexpr std::size_t word = 8;
    detail::SipState s{.v0 = key[0] ^ 0x736f6d6570736575ULL,
                       .v1 = key[1] ^ 0x646f72616e646f6dULL,
                       .v2 = key[0] ^ 0x6c7967656e657261ULL,
                       .v3 = key[1] ^ 0x7465646279746573ULL};
    const std::size_t whole = data.size() - (data.size() % word);
    for (std::size_t i = 0; i < whole; i += word) {
        const std::uint64_t m = detail::sip_le64(data.subspan(i, word));
        s.v3 ^= m;
        s.round();
        s.round();
        s.v0 ^= m;
    }
    const std::uint64_t last =
        detail::sip_le64(data.subspan(whole)) | (std::uint64_t{data.size() & 0xFFU} << 56U);
    s.v3 ^= last;
    s.round();
    s.round();
    s.v0 ^= last;
    s.v2 ^= 0xFFU;
    for (int i = 0; i < 4; ++i) {
        s.round();
    }
    return s.v0 ^ s.v1 ^ s.v2 ^ s.v3;
}

}  // namespace ak::oar::net
