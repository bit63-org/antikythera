// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the EdgeMapping decoder (.kiro/specs/vpc-internet-gateways/
// design "EdgeMapping frame"): an accepted frame must re-encode to
// identical bytes (the encoding is canonical), decode again to the same
// value, and satisfy the rules the edge table relies on when it applies
// entries without checking them again: sequences in order, removes that
// carry only their key, and every put's fields in range for its kind.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "proto/edge_mapping.hpp"

namespace proto = ak::proto;

namespace {

auto check_entry(const proto::EdgeEntry& e, proto::EdgeMappingKind frame) -> bool {
    if (e.op == proto::EdgeOp::remove) {
        return frame == proto::EdgeMappingKind::delta && e == proto::detail::edge_remove_key(e);
    }
    switch (e.kind) {
        case proto::EdgeEntryKind::pool:
            return (e.family == proto::edge_family_ipv4 || e.family == proto::edge_family_ipv6) &&
                   e.length <= proto::detail::edge_full_length(e.family) && e.id == 0;
        case proto::EdgeEntryKind::internet_gateway:
        case proto::EdgeEntryKind::egress_only_gateway:
            return e.vni != 0 && e.vni <= proto::max_vni && e.id != 0 &&
                   e.family == proto::edge_family_none;
        case proto::EdgeEntryKind::address:
            return e.vni != 0 && e.id != 0 && e.port == 0 &&
                   e.length == proto::detail::edge_full_length(e.family) &&
                   (e.family != proto::edge_family_ipv6 ||
                    (e.public_address == e.private_address &&
                     !proto::detail::all_zero(e.owner_vtep)));
        case proto::EdgeEntryKind::forward:
            return e.vni == 0 && e.id != 0 && e.id <= 0xFFFF'FFFFU && e.port == 0 &&
                   e.length == proto::detail::edge_full_length(e.family) &&
                   proto::detail::all_zero(e.owner_vtep);
        case proto::EdgeEntryKind::nat_block:
            return e.family == proto::edge_family_ipv4 && e.vni != 0 && e.id != 0 &&
                   e.port >= proto::nat_first_port &&
                   (e.port - proto::nat_first_port) % proto::nat_block_ports == 0 &&
                   !proto::detail::all_zero(e.owner_vtep);
        case proto::EdgeEntryKind::forward_block:
            return e.family == proto::edge_family_ipv4 && e.vni == 0 && e.id != 0 &&
                   e.id <= 0xFFFF'FFFFU && e.port >= proto::nat_first_port &&
                   (e.port - proto::nat_first_port) % proto::nat_block_ports == 0 &&
                   proto::detail::all_zero(e.private_address) &&
                   proto::detail::all_zero(e.owner_vtep);
    }
    return false;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): libFuzzer's byte API
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto m = proto::decode_edge_mapping(bytes);
    if (!m) {
        return 0;
    }
    auto again = proto::encode_edge_mapping(*m);
    if (!again || !std::ranges::equal(*again, bytes) || m->server_id == 0 ||
        m->key_id == proto::no_key_id || m->entries.size() > proto::max_edge_entries) {
        std::abort();
    }
    if (m->kind == proto::EdgeMappingKind::snapshot) {
        if (m->snapshot_id == 0 || m->part >= m->part_count ||
            m->part_count > proto::max_edge_parts || m->from_sequence != 0) {
            std::abort();
        }
    } else if (m->from_sequence == 0 || m->to_sequence < m->from_sequence || m->entries.empty() ||
               m->snapshot_id != 0) {
        std::abort();
    }
    for (const auto& e : m->entries) {
        if (!check_entry(e, m->kind)) {
            std::abort();
        }
    }
    auto back = proto::decode_edge_mapping(*again);
    if (!back || !(*back == *m)) {
        std::abort();
    }
    return 0;
}
