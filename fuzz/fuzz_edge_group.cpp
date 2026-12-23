// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the EdgeGroup decoder (.kiro/specs/fleet-scale-networking/
// task 14): helm forwards the controller's frame to network and edge
// roles, which decode it before checking the signature. Anything accepted
// must re-encode to exactly the input, with its roles and prefixes in
// order.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "proto/edge_group.hpp"

namespace proto = ak::proto;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto raw = std::as_bytes(std::span{data, size});
    const auto g = proto::decode_edge_group(raw);
    if (!g) {
        return 0;
    }
    const auto again = proto::encode_edge_group(*g);
    if (!again || again->size() != size || !std::equal(again->begin(), again->end(), raw.begin())) {
        std::abort();
    }
    if (g->group_id == 0 || g->group_version == 0 ||
        size != proto::edge_group_size(g->roles.size(), g->prefixes.size())) {
        std::abort();
    }
    for (const auto& r : g->roles) {
        if (!g->has_role(r.vtep)) {
            std::abort();
        }
    }
    return 0;
}
