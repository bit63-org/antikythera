// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Builders for EdgeGroup frames (.kiro/specs/fleet-scale-networking/
// task 14), shared by the codec, vector, role and helm tests.

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <initializer_list>
#include <optional>
#include <vector>

#include "proto/edge_group.hpp"

namespace ak::test::edge_group {

// fd00::<n> as an underlay VTEP.
inline auto vtep(std::uint8_t n) -> proto::VtepAddress {
    proto::VtepAddress v{};
    v[0] = std::byte{0xFD};
    v[15] = std::byte{n};
    return v;
}

inline auto prefix4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
                    std::uint8_t length) -> proto::EdgeGroupPrefix {
    proto::EdgeGroupPrefix p{.family = 4, .length = length, .prefix = {}};
    p.prefix[0] = std::byte{a};
    p.prefix[1] = std::byte{b};
    p.prefix[2] = std::byte{c};
    p.prefix[3] = std::byte{d};
    return p;
}

// 2001:db8:<n>::/48.
inline auto prefix6(std::uint8_t n) -> proto::EdgeGroupPrefix {
    proto::EdgeGroupPrefix p{.family = 6, .length = 48, .prefix = {}};
    p.prefix[0] = std::byte{0x20};
    p.prefix[1] = std::byte{0x01};
    p.prefix[2] = std::byte{0x0D};
    p.prefix[3] = std::byte{0xB8};
    p.prefix[5] = std::byte{n};
    return p;
}

// Group `id` at `version` with edge roles fd00::<n> for each n (ascending)
// and two public prefixes, unsigned.
inline auto group(std::uint32_t id, std::uint64_t version,
                  std::initializer_list<std::uint8_t> roles) -> proto::EdgeGroup {
    proto::EdgeGroup g{.key_id = 1,
                       .cell_id = 3,
                       .group_id = id,
                       .group_version = version,
                       .flags = 0,
                       .roles = {},
                       .prefixes = {prefix4(198, 51, 100, 0, 24), prefix6(7)},
                       .signature = {}};
    for (const auto n : roles) {
        g.roles.push_back({.vtep = vtep(n), .flags = 0});
    }
    return g;
}

// A signed EdgeGroup frame with no prefixes for `roles` (sorted here),
// for the network-namespace drivers (tests/edge_groups_netns.sh); `signer`
// is a TestSigner.
template<class Signer>
auto signed_frame(const Signer& signer, std::uint16_t key_id, std::uint32_t id,
                  std::uint64_t version, std::uint32_t flags, std::vector<proto::VtepAddress> roles)
    -> std::optional<std::vector<std::byte>> {
    std::ranges::sort(roles);
    proto::EdgeGroup g{.key_id = key_id,
                       .cell_id = 0,
                       .group_id = id,
                       .group_version = version,
                       .flags = flags,
                       .roles = {},
                       .prefixes = {},
                       .signature = {}};
    for (const auto& r : roles) {
        g.roles.push_back({.vtep = r, .flags = 0});
    }
    auto bytes = proto::encode_edge_group(g);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_edge_group_signature(*bytes, signer.sign(proto::edge_group_signed_bytes(*bytes)));
    return *bytes;
}

}  // namespace ak::test::edge_group
