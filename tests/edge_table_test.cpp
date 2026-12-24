// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 4 (Requirements 7.2, 11.1): the
// edge role's EdgeTable. EdgeState's indexes against a naive model, and
// EdgeTable's snapshot assembly, delta ordering, hold and per-poll budget.

#define BOOST_TEST_MODULE edge_table_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <random>
#include <string_view>
#include <vector>

#include "edge_table_model.hpp"
#include "oar/net/edge/edge_table.hpp"
#include "proto/edge_mapping.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using net::EdgeSubmit;
using net::EdgeSubmitError;
using proto::EdgeEntry;
using proto::EdgeEntryKind;
using proto::EdgeOp;

namespace {

auto a4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> proto::Ipv6Address {
    return {std::byte{a}, std::byte{b}, std::byte{c}, std::byte{d}};
}

auto v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> proto::Ipv4Address {
    return {std::byte{a}, std::byte{b}, std::byte{c}, std::byte{d}};
}

auto vtep(std::uint8_t tail) -> proto::VtepAddress {
    proto::VtepAddress v{};
    v[0] = std::byte{0xFD};
    v[15] = std::byte{tail};
    return v;
}

auto pub4(std::uint8_t d) -> net::EdgeAddress {
    return {.family = proto::edge_family_ipv4, .address = a4(203, 0, 113, d)};
}

auto pool(std::uint8_t family, proto::Ipv6Address prefix, std::uint8_t length) -> EdgeEntry {
    EdgeEntry e{};
    e.kind = EdgeEntryKind::pool;
    e.family = family;
    e.length = length;
    e.public_address = prefix;
    return e;
}

auto gateway(EdgeEntryKind kind, std::uint32_t vni, std::uint64_t id) -> EdgeEntry {
    EdgeEntry e{};
    e.kind = kind;
    e.family = proto::edge_family_none;
    e.vni = vni;
    e.id = id;
    return e;
}

// 203.0.113.d -> 10.0.1.p in `vni`, NIC `nic` on fd00::<owner>.
auto nic_address(std::uint8_t d, std::uint32_t vni, std::uint8_t p, std::uint64_t nic,
                 std::uint8_t owner) -> EdgeEntry {
    EdgeEntry e{};
    e.kind = EdgeEntryKind::address;
    e.family = proto::edge_family_ipv4;
    e.length = 32;
    e.vni = vni;
    e.public_address = a4(203, 0, 113, d);
    e.private_address = a4(10, 0, 1, p);
    e.id = nic;
    e.owner_vtep = vtep(owner);
    return e;
}

auto block(std::uint8_t d, std::uint16_t port, std::uint32_t vni, std::uint64_t natgw,
           std::uint8_t owner) -> EdgeEntry {
    EdgeEntry e{};
    e.kind = EdgeEntryKind::nat_block;
    e.family = proto::edge_family_ipv4;
    e.length = 32;
    e.vni = vni;
    e.public_address = a4(203, 0, 113, d);
    e.id = natgw;
    e.owner_vtep = vtep(owner);
    e.port = port;
    return e;
}

// Block `port` of 203.0.113.d forwarded to edge group `group` (task 20).
auto forward_block(std::uint8_t d, std::uint16_t port, std::uint32_t group) -> EdgeEntry {
    EdgeEntry e{};
    e.kind = EdgeEntryKind::forward_block;
    e.family = proto::edge_family_ipv4;
    e.length = 32;
    e.public_address = a4(203, 0, 113, d);
    e.id = group;
    e.port = port;
    return e;
}

auto removal(EdgeEntry e) -> EdgeEntry {
    EdgeEntry r{};
    r.op = EdgeOp::remove;
    r.kind = e.kind;
    switch (e.kind) {
        case EdgeEntryKind::pool:
            r.family = e.family;
            r.length = e.length;
            r.public_address = e.public_address;
            break;
        case EdgeEntryKind::internet_gateway:
        case EdgeEntryKind::egress_only_gateway:
            r.family = proto::edge_family_none;
            r.vni = e.vni;
            break;
        case EdgeEntryKind::address:
        case EdgeEntryKind::forward:
            r.family = e.family;
            r.length = e.length;
            r.public_address = e.public_address;
            break;
        case EdgeEntryKind::nat_block:
        case EdgeEntryKind::forward_block:
            r.family = e.family;
            r.length = e.length;
            r.public_address = e.public_address;
            r.port = e.port;
            break;
    }
    return r;
}

auto snapshot_part(std::uint64_t id, std::uint16_t part, std::uint16_t count,
                   std::uint64_t sequence, std::vector<EdgeEntry> entries) -> proto::EdgeMapping {
    proto::EdgeMapping m{};
    m.server_id = 7;
    m.key_id = 1;
    m.kind = proto::EdgeMappingKind::snapshot;
    m.part = part;
    m.part_count = count;
    m.snapshot_id = id;
    m.to_sequence = sequence;
    m.entries = std::move(entries);
    return m;
}

auto delta(std::uint64_t from, std::uint64_t to, std::vector<EdgeEntry> entries)
    -> proto::EdgeMapping {
    proto::EdgeMapping m{};
    m.server_id = 7;
    m.key_id = 1;
    m.kind = proto::EdgeMappingKind::delta;
    m.from_sequence = from;
    m.to_sequence = to;
    m.entries = std::move(entries);
    return m;
}

auto submitted(net::EdgeTable& t, const proto::EdgeMapping& m) -> EdgeSubmit {
    const auto r = t.submit(m);
    BOOST_REQUIRE_MESSAGE(r.has_value(), (r ? "" : net::to_string(r.error())));
    return *r;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(edge_table, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(state_lookups) {
    net::EdgeState s;
    BOOST_TEST(s.apply(pool(proto::edge_family_ipv4, a4(203, 0, 113, 0), 24)));
    proto::Ipv6Address p6{};
    p6[0] = std::byte{0x20};
    p6[1] = std::byte{0x01};
    p6[2] = std::byte{0x0D};
    p6[3] = std::byte{0xB8};
    BOOST_TEST(s.apply(pool(proto::edge_family_ipv6, p6, 32)));
    BOOST_TEST(s.apply(gateway(EdgeEntryKind::internet_gateway, 0xABCD, 0x6001)));
    BOOST_TEST(s.apply(nic_address(9, 0xABCD, 5, 0x11, 2)));
    BOOST_TEST(s.apply(block(10, 5120, 0xABCD, 0x6003, 2)));
    BOOST_TEST(s.size() == 5U);

    BOOST_TEST(s.in_pool(pub4(77)));
    BOOST_TEST(!s.in_pool({.family = proto::edge_family_ipv4, .address = a4(198, 51, 100, 1)}));
    BOOST_TEST(s.in_pool({.family = proto::edge_family_ipv6, .address = p6}));
    // An IPv4 pool never covers an IPv6 address with the same leading bytes.
    BOOST_TEST(!s.in_pool({.family = proto::edge_family_ipv6, .address = a4(203, 0, 113, 1)}));
    BOOST_TEST(!s.in_pool({.family = 0, .address = a4(203, 0, 113, 1)}));

    BOOST_TEST(s.gateway(0xABCD, EdgeEntryKind::internet_gateway).value() == 0x6001U);
    BOOST_TEST(!s.gateway(0xABCD, EdgeEntryKind::egress_only_gateway).has_value());
    BOOST_TEST(!s.gateway(0xABCE, EdgeEntryKind::internet_gateway).has_value());

    const auto* a = s.address(pub4(9));
    BOOST_REQUIRE(a != nullptr);
    BOOST_TEST(a->id == 0x11U);
    BOOST_TEST(s.address({.family = proto::edge_family_ipv6, .address = a4(203, 0, 113, 9)}) ==
               nullptr);
    BOOST_TEST(s.by_private(0xABCD, v4(10, 0, 1, 5)) == a);
    BOOST_TEST(s.by_private(0xABCE, v4(10, 0, 1, 5)) == nullptr);  // another VPC

    // Block 5120..6143.
    BOOST_TEST(s.block(v4(203, 0, 113, 10), 5119) == nullptr);
    BOOST_TEST(s.block(v4(203, 0, 113, 10), 5120)->id == 0x6003U);
    BOOST_TEST(s.block(v4(203, 0, 113, 10), 6143)->id == 0x6003U);
    BOOST_TEST(s.block(v4(203, 0, 113, 10), 6144) == nullptr);
    BOOST_TEST(s.block(v4(203, 0, 113, 10), 80) == nullptr);  // below the first block
    BOOST_TEST(s.block(v4(203, 0, 113, 9), 5120) == nullptr);

    // Removes by key; the private index goes with its address.
    BOOST_TEST(s.apply(removal(nic_address(9, 0, 0, 0, 0))));
    BOOST_TEST(s.address(pub4(9)) == nullptr);
    BOOST_TEST(s.by_private(0xABCD, v4(10, 0, 1, 5)) == nullptr);
    BOOST_TEST(s.apply(removal(nic_address(9, 0, 0, 0, 0))));
    BOOST_TEST(s.counters().removes_absent == 1U);
    BOOST_TEST(s.apply(removal(pool(proto::edge_family_ipv4, a4(203, 0, 113, 0), 24))));
    BOOST_TEST(!s.in_pool(pub4(77)));
    BOOST_TEST(s.apply(removal(block(10, 5120, 0, 0, 0))));
    BOOST_TEST(s.apply(removal(gateway(EdgeEntryKind::internet_gateway, 0xABCD, 0))));
    BOOST_TEST(s.size() == 1U);
}

// A NAT gateway address whose hosts span edge groups (task 20): each
// block is the group's own (nat_block) or forwarded (forward_block), and
// the two never answer for each other.
BOOST_AUTO_TEST_CASE(forward_blocks) {
    net::EdgeState s;
    BOOST_TEST(s.apply(block(10, 5120, 0xABCD, 0x6003, 2)));
    BOOST_TEST(s.apply(forward_block(10, 6144, 2)));
    BOOST_TEST(s.size() == 2U);
    BOOST_TEST(s.forward_block_count() == 1U);
    BOOST_TEST(s.block_count() == 1U);
    BOOST_TEST(s.forward_block(v4(203, 0, 113, 10), 6144).value() == 2U);
    BOOST_TEST(s.forward_block(v4(203, 0, 113, 10), 7167).value() == 2U);
    BOOST_TEST(!s.forward_block(v4(203, 0, 113, 10), 7168).has_value());
    BOOST_TEST(!s.forward_block(v4(203, 0, 113, 10), 5120).has_value());  // the group's own
    BOOST_TEST(!s.forward_block(v4(203, 0, 113, 10), 80).has_value());    // below the blocks
    BOOST_TEST(!s.forward_block(v4(203, 0, 113, 11), 6144).has_value());
    BOOST_TEST(s.block(v4(203, 0, 113, 10), 6144) == nullptr);
    // A put replaces the group; a remove takes it out by key.
    BOOST_TEST(s.apply(forward_block(10, 6144, 3)));
    BOOST_TEST(s.forward_block(v4(203, 0, 113, 10), 6144).value() == 3U);
    BOOST_TEST(s.apply(removal(forward_block(10, 6144, 0))));
    BOOST_TEST(!s.forward_block(v4(203, 0, 113, 10), 6144).has_value());
    BOOST_TEST(s.size() == 1U);
    // Forwarded blocks count against the capacity like any entry.
    net::EdgeState small{1};
    BOOST_TEST(small.apply(forward_block(10, 6144, 2)));
    BOOST_TEST(!small.apply(forward_block(10, 7168, 2)));
    BOOST_TEST(small.apply(forward_block(10, 6144, 4)));  // a replacement fits
}

BOOST_AUTO_TEST_CASE(one_public_per_private) {
    net::EdgeState s;
    BOOST_TEST(s.apply(nic_address(9, 0xABCD, 5, 0x11, 2)));
    // Re-put of the same public with a new private moves the index.
    BOOST_TEST(s.apply(nic_address(9, 0xABCD, 6, 0x11, 2)));
    BOOST_TEST(s.by_private(0xABCD, v4(10, 0, 1, 5)) == nullptr);
    BOOST_TEST(s.by_private(0xABCD, v4(10, 0, 1, 6))->public_address == a4(203, 0, 113, 9));
    // Another public taking the same private replaces the first entry.
    BOOST_TEST(s.apply(nic_address(20, 0xABCD, 6, 0x11, 3)));
    BOOST_TEST(s.address(pub4(9)) == nullptr);
    BOOST_TEST(s.by_private(0xABCD, v4(10, 0, 1, 6))->public_address == a4(203, 0, 113, 20));
    BOOST_TEST(s.counters().private_replaced == 1U);
    // The same private in another VPC is another key.
    BOOST_TEST(s.apply(nic_address(21, 0xABCE, 6, 0x12, 3)));
    BOOST_TEST(s.address_count() == 2U);
}

BOOST_AUTO_TEST_CASE(capacity_refuses_only_new_keys) {
    net::EdgeState s{3};
    BOOST_TEST(s.apply(nic_address(1, 1, 1, 1, 1)));
    BOOST_TEST(s.apply(nic_address(2, 1, 2, 2, 1)));
    BOOST_TEST(s.apply(block(3, 1024, 1, 9, 1)));
    BOOST_TEST(!s.apply(nic_address(4, 1, 4, 4, 1)));
    BOOST_TEST(!s.apply(gateway(EdgeEntryKind::internet_gateway, 1, 5)));
    BOOST_TEST(!s.apply(pool(proto::edge_family_ipv4, a4(203, 0, 113, 0), 24)));
    BOOST_TEST(!s.apply(block(3, 2048, 1, 9, 1)));
    BOOST_TEST(s.counters().full_refused == 4U);
    BOOST_TEST(s.apply(nic_address(2, 1, 7, 2, 2)));  // a replacement fits
    BOOST_TEST(s.apply(removal(block(3, 1024, 0, 0, 0))));
    BOOST_TEST(s.apply(gateway(EdgeEntryKind::internet_gateway, 1, 5)));
    BOOST_TEST(s.size() == 3U);
}

// Random puts and removes over a small key space, checked against the
// naive model after every change.
BOOST_AUTO_TEST_CASE(state_matches_naive_model) {
    std::mt19937 rng{20261130};
    const auto pick = [&](unsigned n) { return static_cast<std::uint8_t>(rng() % n); };
    net::EdgeState s{net::default_edge_capacity, {1, 2}};
    ak::test::NaiveEdgeTable model;
    std::vector<EdgeEntry> probes;
    for (int i = 0; i < 3000; ++i) {
        EdgeEntry e{};
        switch (pick(6)) {
            case 0:
                e = pool(proto::edge_family_ipv4,
                         a4(203, 0, static_cast<std::uint8_t>(pick(4) * 64), 0),
                         static_cast<std::uint8_t>(18 + pick(3) * 2));
                break;
            case 1:
                e = gateway(pick(2) == 0 ? EdgeEntryKind::internet_gateway
                                         : EdgeEntryKind::egress_only_gateway,
                            1 + pick(3), 0x6000 + pick(5));
                break;
            case 2:
            case 3:
                e = nic_address(pick(12), 1 + pick(2), pick(6), 0x10 + pick(4), pick(3));
                break;
            case 4:
                e = forward_block(pick(4), static_cast<std::uint16_t>(1024 * (1 + pick(5))),
                                  1 + pick(3));
                break;
            default:
                e = block(pick(4), static_cast<std::uint16_t>(1024 * (1 + pick(5))), 1 + pick(2),
                          0x6003, pick(3));
                break;
        }
        if (pick(3) == 0) {
            e = removal(e);
        }
        BOOST_REQUIRE(s.apply(e));
        model.apply(e);
        probes.push_back(e);
        if (probes.size() > 32) {
            probes.erase(probes.begin());
        }
        BOOST_REQUIRE_MESSAGE(model.matches(s, probes), "diverged at change " << i);
    }
}

BOOST_AUTO_TEST_CASE(snapshot_parts_in_any_order) {
    net::EdgeTable t;
    BOOST_TEST(t.applied_sequence() == 0U);
    const std::vector p0{nic_address(9, 0xABCD, 5, 0x11, 2)};
    const std::vector p1{gateway(EdgeEntryKind::internet_gateway, 0xABCD, 0x6001)};
    const std::vector p2{block(10, 5120, 0xABCD, 0x6003, 2)};
    BOOST_TEST((submitted(t, snapshot_part(0x5E01, 2, 3, 41, p2)) == EdgeSubmit::part_stored));
    BOOST_TEST((submitted(t, snapshot_part(0x5E01, 0, 3, 41, p0)) == EdgeSubmit::part_stored));
    BOOST_TEST((submitted(t, snapshot_part(0x5E01, 0, 3, 41, p0)) == EdgeSubmit::part_stored));
    BOOST_TEST(t.poll() == 0U);  // nothing until every part is in
    BOOST_TEST(t.state().size() == 0U);
    BOOST_TEST((submitted(t, snapshot_part(0x5E01, 1, 3, 41, p1)) == EdgeSubmit::snapshot_ready));
    BOOST_TEST(t.accepted_sequence() == 41U);
    BOOST_TEST(t.applied_sequence() == 0U);  // not before the data plane polls
    BOOST_TEST(t.poll() == 3U);
    BOOST_TEST(t.applied_sequence() == 41U);
    BOOST_TEST(t.state().size() == 3U);
    BOOST_TEST(t.state().address(pub4(9)) != nullptr);
    BOOST_TEST(t.counters().snapshots_installed == 1U);

    // A part disagreeing with its snapshot is refused; another snapshot ID
    // starts over.
    BOOST_TEST((submitted(t, snapshot_part(0x5E02, 0, 2, 50, p0)) == EdgeSubmit::part_stored));
    BOOST_TEST(
        (t.submit(snapshot_part(0x5E02, 1, 3, 50, p1)).error() == EdgeSubmitError::part_mismatch));
    BOOST_TEST(
        (t.submit(snapshot_part(0x5E02, 1, 2, 51, p1)).error() == EdgeSubmitError::part_mismatch));
    BOOST_TEST((submitted(t, snapshot_part(0x5E03, 0, 1, 52, {})) == EdgeSubmit::snapshot_ready));
    t.poll();
    BOOST_TEST(t.state().size() == 0U);  // an empty table at 52
    BOOST_TEST(t.applied_sequence() == 52U);
    // A snapshot older than what was accepted changes nothing.
    BOOST_TEST((submitted(t, snapshot_part(0x5E04, 0, 1, 51, p0)) == EdgeSubmit::snapshot_stale));
    BOOST_TEST(t.poll() == 0U);
    BOOST_TEST(t.applied_sequence() == 52U);
}

BOOST_AUTO_TEST_CASE(deltas_strictly_in_sequence) {
    net::EdgeTable t;
    BOOST_TEST((submitted(t, snapshot_part(1, 0, 1, 10, {nic_address(9, 1, 5, 0x11, 2)})) ==
                EdgeSubmit::snapshot_ready));
    BOOST_TEST((submitted(t, delta(11, 11, {nic_address(10, 1, 6, 0x12, 2)})) ==
                EdgeSubmit::delta_queued));
    BOOST_TEST((submitted(t, delta(5, 11, {removal(nic_address(9, 0, 0, 0, 0))})) ==
                EdgeSubmit::delta_replay));
    // 14..15 then 12..13: held, then released in order.
    BOOST_TEST((submitted(t, delta(14, 15, {removal(nic_address(10, 0, 0, 0, 0))})) ==
                EdgeSubmit::delta_held));
    BOOST_TEST(t.gap());
    BOOST_TEST(t.held_count() == 1U);
    BOOST_TEST(t.accepted_sequence() == 11U);
    t.poll();
    BOOST_TEST(t.applied_sequence() == 11U);
    BOOST_TEST(t.state().address(pub4(10)) != nullptr);
    BOOST_TEST((submitted(t, delta(12, 13, {nic_address(11, 1, 7, 0x13, 2)})) ==
                EdgeSubmit::delta_queued));
    BOOST_TEST(t.held_count() == 0U);
    BOOST_TEST(t.accepted_sequence() == 15U);
    BOOST_TEST(t.gap());  // stays until a snapshot
    t.poll();
    BOOST_TEST(t.applied_sequence() == 15U);
    BOOST_TEST(t.state().address(pub4(10)) == nullptr);  // 14..15 applied after 12..13
    BOOST_TEST(t.state().address(pub4(11)) != nullptr);
    BOOST_TEST(t.counters().deltas_applied == 3U);
    // A delta overlapping the accepted sequence can never apply whole.
    BOOST_TEST((submitted(t, delta(15, 16, {nic_address(12, 1, 8, 0x14, 2)})) ==
                EdgeSubmit::delta_dropped));
    BOOST_TEST(t.accepted_sequence() == 15U);
    // A snapshot clears the gap.
    BOOST_TEST((submitted(t, snapshot_part(2, 0, 1, 15, {})) == EdgeSubmit::snapshot_ready));
    BOOST_TEST(!t.gap());
}

BOOST_AUTO_TEST_CASE(hold_is_bounded) {
    net::EdgeTable t;
    for (std::uint64_t i = 0; i < net::max_held_deltas; ++i) {
        const auto from = 10 + (2 * i);
        BOOST_TEST((submitted(t, delta(from, from, {nic_address(1, 1, 1, 1, 1)})) ==
                    EdgeSubmit::delta_held));
    }
    BOOST_TEST(
        (submitted(t, delta(500, 500, {nic_address(1, 1, 1, 1, 1)})) == EdgeSubmit::delta_dropped));
    BOOST_TEST(t.held_count() == net::max_held_deltas);
    // A snapshot past some of them releases what follows it and discards
    // what it covers: at 11, 12 follows (held 12 is from=12), and so on
    // until the first missing sequence (13).
    BOOST_TEST((submitted(t, snapshot_part(1, 0, 1, 11, {})) == EdgeSubmit::snapshot_ready));
    BOOST_TEST(t.accepted_sequence() == 12U);
    BOOST_TEST(t.gap());  // 14, 16, ... are still held
    BOOST_TEST(t.held_count() == net::max_held_deltas - 2);
}

BOOST_AUTO_TEST_CASE(snapshot_replaces_queued_deltas) {
    net::EdgeTable t;
    BOOST_TEST(
        (submitted(t, delta(1, 1, {nic_address(1, 1, 1, 1, 1)})) == EdgeSubmit::delta_queued));
    t.poll();
    BOOST_TEST(
        (submitted(t, delta(2, 2, {nic_address(2, 1, 2, 2, 1)})) == EdgeSubmit::delta_queued));
    BOOST_TEST((submitted(t, snapshot_part(9, 0, 1, 5, {nic_address(3, 1, 3, 3, 1)})) ==
                EdgeSubmit::snapshot_ready));
    BOOST_TEST(
        (submitted(t, delta(6, 6, {nic_address(4, 1, 4, 4, 1)})) == EdgeSubmit::delta_queued));
    t.poll();
    BOOST_TEST(t.applied_sequence() == 6U);
    BOOST_TEST(t.state().address(pub4(1)) == nullptr);  // the snapshot replaced it
    BOOST_TEST(t.state().address(pub4(2)) == nullptr);  // covered, never applied
    BOOST_TEST(t.state().address(pub4(3)) != nullptr);
    BOOST_TEST(t.state().address(pub4(4)) != nullptr);
}

BOOST_AUTO_TEST_CASE(apply_budget_per_poll) {
    net::EdgeTable t;
    std::vector<EdgeEntry> big;
    for (std::size_t i = 0; i < proto::max_edge_entries; ++i) {
        big.push_back(
            gateway(EdgeEntryKind::internet_gateway, static_cast<std::uint32_t>(i + 1), 0x6000));
    }
    BOOST_TEST((submitted(t, delta(1, 1, big)) == EdgeSubmit::delta_queued));
    BOOST_TEST(
        (submitted(t, delta(2, 2, {nic_address(1, 1, 1, 1, 1)})) == EdgeSubmit::delta_queued));
    BOOST_TEST((submitted(t, delta(3, 3, big)) == EdgeSubmit::delta_queued));
    BOOST_TEST(t.poll() == proto::max_edge_entries);  // the first, whole
    BOOST_TEST(t.applied_sequence() == 1U);
    BOOST_TEST(t.poll() == 1U);  // 2 fits; 3 does not after it
    BOOST_TEST(t.applied_sequence() == 2U);
    BOOST_TEST(t.poll() == proto::max_edge_entries);
    BOOST_TEST(t.applied_sequence() == 3U);
    BOOST_TEST(t.poll() == 0U);
}

BOOST_AUTO_TEST_CASE(capacity_flags_overflow) {
    net::EdgeTable t{2};
    BOOST_TEST((t.submit(snapshot_part(1, 0, 1, 5,
                                       {nic_address(1, 1, 1, 1, 1), nic_address(2, 1, 2, 2, 1),
                                        nic_address(3, 1, 3, 3, 1)}))
                    .error() == EdgeSubmitError::over_capacity));
    BOOST_TEST(t.overflow());
    BOOST_TEST(t.accepted_sequence() == 0U);
    BOOST_TEST((submitted(t, snapshot_part(2, 0, 1, 5, {nic_address(1, 1, 1, 1, 1)})) ==
                EdgeSubmit::snapshot_ready));
    t.poll();
    BOOST_TEST(!t.overflow());  // a snapshot that fit
    BOOST_TEST(
        (submitted(t, delta(6, 6, {nic_address(2, 1, 2, 2, 1), nic_address(3, 1, 3, 3, 1)})) ==
         EdgeSubmit::delta_queued));
    t.poll();
    BOOST_TEST(t.overflow());
    BOOST_TEST(t.counters().full_refused == 1U);
    BOOST_TEST(t.applied_sequence() == 6U);  // still in sequence
    BOOST_TEST(t.state().size() == 2U);
}

BOOST_AUTO_TEST_CASE(names) {
    for (auto s : {EdgeSubmit::part_stored, EdgeSubmit::snapshot_ready, EdgeSubmit::snapshot_stale,
                   EdgeSubmit::delta_queued, EdgeSubmit::delta_replay, EdgeSubmit::delta_held,
                   EdgeSubmit::delta_dropped}) {
        BOOST_TEST(std::string_view{net::to_string(s)} != "unknown");
    }
    for (auto e : {EdgeSubmitError::part_mismatch, EdgeSubmitError::over_capacity}) {
        BOOST_TEST(std::string_view{net::to_string(e)} != "unknown");
    }
}

BOOST_AUTO_TEST_SUITE_END()
