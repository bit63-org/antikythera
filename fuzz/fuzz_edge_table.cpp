// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes EdgeTable's ordering against a regional change log
// (.kiro/specs/vpc-internet-gateways/ Requirements 7.2 and 13.2, task 4).
//
// The input first describes a log of up to 48 changes, one per sequence
// number, over a small key space. The rest drives the table: deltas
// covering any range of the log (in order, out of order, replayed or
// overlapping), snapshots of any log prefix split into parts that arrive
// in any order or not at all, and polls. After every poll the table's
// state must equal the naive model replaying the log up to the sequence
// the table reports applied, so the table can never apply a change out of
// order, skip one, or apply one twice.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "../tests/edge_table_model.hpp"
#include "oar/net/edge/edge_table.hpp"
#include "proto/edge_mapping.hpp"

namespace {

namespace net = ak::oar::net;
namespace proto = ak::proto;
using proto::EdgeEntry;
using proto::EdgeEntryKind;

struct Input {
    std::span<const std::uint8_t> data;
    std::size_t at{0};
    auto next() -> std::uint8_t { return at < data.size() ? data[at++] : 0; }
    [[nodiscard]] auto done() const -> bool { return at >= data.size(); }
};

auto a4(std::uint8_t c, std::uint8_t d) -> proto::Ipv6Address {
    return {std::byte{203}, std::byte{0}, std::byte{c}, std::byte{d}};
}

// One change over a small key space, canonical as the codec would accept.
auto change(Input& in) -> EdgeEntry {
    const auto kind = in.next();
    const auto key = in.next();
    const auto value = in.next();
    const bool remove = (in.next() & 3U) == 0;
    EdgeEntry e{};
    switch (kind % 6) {
        case 0:
            e.kind = EdgeEntryKind::pool;
            e.family = proto::edge_family_ipv4;
            e.length = static_cast<std::uint8_t>(24 + (key % 3));
            e.public_address = a4(static_cast<std::uint8_t>(key % 2), 0);
            break;
        case 1:
            e.kind = (key & 1U) != 0 ? EdgeEntryKind::internet_gateway
                                     : EdgeEntryKind::egress_only_gateway;
            e.family = proto::edge_family_none;
            e.vni = 1U + ((key >> 1U) % 3U);
            e.id = remove ? 0 : 0x6000U + value;
            break;
        case 2:
            e.kind = EdgeEntryKind::address;
            e.family = proto::edge_family_ipv4;
            e.length = 32;
            e.public_address = a4(0, static_cast<std::uint8_t>(key % 8));
            if (!remove) {
                e.vni = 1U + (value % 2U);
                e.private_address = {std::byte{10}, std::byte{0}, std::byte{1},
                                     std::byte{static_cast<std::uint8_t>(1 + ((value >> 1U) % 4))}};
                e.id = 0x10U + (value >> 3U);
                e.owner_vtep[0] = std::byte{0xFD};
                e.owner_vtep[15] = std::byte{static_cast<std::uint8_t>(1 + (value % 3))};
            }
            break;
        case 3:
            // A forward over the same addresses as case 2 (task 15).
            e.kind = EdgeEntryKind::forward;
            e.family = proto::edge_family_ipv4;
            e.length = 32;
            e.public_address = a4(0, static_cast<std::uint8_t>(key % 8));
            e.id = remove ? 0 : 1U + (value % 3U);
            break;
        case 4:
            // A forward_block over the same blocks as the default case
            // (task 20).
            e.kind = EdgeEntryKind::forward_block;
            e.family = proto::edge_family_ipv4;
            e.length = 32;
            e.public_address = a4(1, static_cast<std::uint8_t>(key % 3));
            e.port = static_cast<std::uint16_t>(1024 * (1 + ((key >> 2U) % 4)));
            e.id = remove ? 0 : 1U + (value % 3U);
            break;
        default:
            e.kind = EdgeEntryKind::nat_block;
            e.family = proto::edge_family_ipv4;
            e.length = 32;
            e.public_address = a4(1, static_cast<std::uint8_t>(key % 3));
            e.port = static_cast<std::uint16_t>(1024 * (1 + ((key >> 2U) % 4)));
            if (!remove) {
                e.vni = 1;
                e.id = 0x6003;
                e.owner_vtep[0] = std::byte{0xFD};
                e.owner_vtep[15] = std::byte{static_cast<std::uint8_t>(1 + (value % 3))};
            }
            break;
    }
    if (remove) {
        e.op = proto::EdgeOp::remove;
        e.id = 0;
    }
    return e;
}

auto replay(const std::vector<EdgeEntry>& log, std::uint64_t upto) -> ak::test::NaiveEdgeTable {
    ak::test::NaiveEdgeTable m;
    for (std::uint64_t i = 0; i < upto; ++i) {
        m.apply(log[i]);
    }
    return m;
}

auto frame(proto::EdgeMappingKind kind) -> proto::EdgeMapping {
    proto::EdgeMapping m{};
    m.server_id = 7;
    m.key_id = 1;
    m.kind = kind;
    return m;
}

auto check(const net::EdgeTable& t, const std::vector<EdgeEntry>& log) -> void {
    const auto applied = t.applied_sequence();
    if (applied > log.size() || applied > t.accepted_sequence() ||
        !replay(log, applied).matches(t.state())) {
        std::abort();
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    Input in{.data = {data, size}, .at = 0};
    const std::size_t n = 1 + (in.next() % 48);
    std::vector<EdgeEntry> log;
    for (std::size_t i = 0; i < n; ++i) {
        log.push_back(change(in));
    }
    net::EdgeTable table{net::default_edge_capacity, {3, 4}};
    std::uint64_t snapshot_id = 0;
    while (!in.done()) {
        const auto op = in.next();
        if (op % 4 == 0 || op % 4 == 1) {  // a delta over log[from, to]
            const std::uint64_t from = 1 + (in.next() % n);
            const std::uint64_t to = std::min<std::uint64_t>(n, from + (in.next() % 4));
            auto d = frame(proto::EdgeMappingKind::delta);
            d.from_sequence = from;
            d.to_sequence = to;
            d.entries.assign(log.begin() + static_cast<std::ptrdiff_t>(from - 1),
                             log.begin() + static_cast<std::ptrdiff_t>(to));
            if (!table.submit(d)) {
                std::abort();  // deltas never fail
            }
        } else if (op % 4 == 2) {  // a snapshot of the log at T, in parts
            const std::uint64_t at = in.next() % (n + 1);
            const auto entries = replay(log, at).entries();
            const std::uint16_t parts = static_cast<std::uint16_t>(1 + (in.next() % 4));
            const auto mask = in.next();  // which parts arrive (all when it is 0)
            const auto rotate = in.next() % parts;
            ++snapshot_id;
            for (std::uint16_t k = 0; k < parts; ++k) {
                const auto part = static_cast<std::uint16_t>((k + rotate) % parts);
                if (mask != 0 && (mask & (1U << part)) == 0) {
                    continue;
                }
                auto s = frame(proto::EdgeMappingKind::snapshot);
                s.snapshot_id = snapshot_id;
                s.part = part;
                s.part_count = parts;
                s.to_sequence = at;
                for (std::size_t i = part; i < entries.size(); i += parts) {
                    s.entries.push_back(entries[i]);
                }
                if (!table.submit(s)) {
                    std::abort();  // consistent parts under capacity never fail
                }
            }
        } else {
            table.poll();
            check(table, log);
        }
    }
    for (int i = 0; i < 4; ++i) {
        table.poll();
    }
    check(table, log);
    // Drained: everything accepted is applied.
    if (table.applied_sequence() != table.accepted_sequence()) {
        std::abort();
    }
    return 0;
}
