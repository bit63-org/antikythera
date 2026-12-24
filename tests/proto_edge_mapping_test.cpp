// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ Requirement 7.1 and 13.1 (task 2): the
// signed EdgeMapping frame, its layout, its rules both ways, and signing.

#define BOOST_TEST_MODULE proto_edge_mapping_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/link.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;
using proto::EdgeEntry;
using proto::EdgeEntryKind;
using proto::EdgeMapping;
using proto::EdgeMappingKind;
using proto::EdgeOp;

namespace {

constexpr std::uint64_t sample_server = 0x0102'0304'0506'0708;
constexpr proto::KeyId sample_key = 1;
constexpr std::uint32_t vni = 0x00AB'CDEF;
constexpr std::size_t off_kind = 0x10;
constexpr std::size_t off_part = 0x12;
constexpr std::size_t off_part_count = 0x14;
constexpr std::size_t off_snapshot = 0x18;
constexpr std::size_t off_from = 0x20;
constexpr std::size_t off_to = 0x28;
constexpr std::size_t off_count = 0x30;
constexpr std::size_t off_entries = 0x38;

auto a4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> proto::Ipv6Address {
    return {std::byte{a}, std::byte{b}, std::byte{c}, std::byte{d}};
}

// 2001:db8:<x>::<last>
auto a6(std::uint8_t x, std::uint8_t last) -> proto::Ipv6Address {
    proto::Ipv6Address a{};
    a[0] = std::byte{0x20};
    a[1] = std::byte{0x01};
    a[2] = std::byte{0x0D};
    a[3] = std::byte{0xB8};
    a[5] = std::byte{x};
    a[15] = std::byte{last};
    return a;
}

auto vtep(std::uint8_t tail) -> proto::VtepAddress {
    proto::VtepAddress a{};
    a[0] = std::byte{0xFD};
    a[15] = std::byte{tail};
    return a;
}

auto pool4() -> EdgeEntry {
    return {.op = EdgeOp::put,
            .kind = EdgeEntryKind::pool,
            .family = proto::edge_family_ipv4,
            .length = 24,
            .vni = 0,
            .public_address = a4(203, 0, 113, 0),
            .private_address = {},
            .id = 0,
            .owner_vtep = {},
            .port = 0};
}

auto igw() -> EdgeEntry {
    return {.op = EdgeOp::put,
            .kind = EdgeEntryKind::internet_gateway,
            .family = proto::edge_family_none,
            .length = 0,
            .vni = vni,
            .public_address = {},
            .private_address = {},
            .id = 0x7001,
            .owner_vtep = {},
            .port = 0};
}

auto nic4() -> EdgeEntry {
    return {.op = EdgeOp::put,
            .kind = EdgeEntryKind::address,
            .family = proto::edge_family_ipv4,
            .length = 32,
            .vni = vni,
            .public_address = a4(203, 0, 113, 9),
            .private_address = a4(10, 0, 1, 5),
            .id = 0x11,
            .owner_vtep = vtep(2),
            .port = 0};
}

auto nat4() -> EdgeEntry {
    auto e = nic4();
    e.public_address = a4(203, 0, 113, 10);
    e.private_address = a4(10, 0, 1, 10);
    e.id = 0x7003;
    e.owner_vtep = {};
    return e;
}

auto nic6() -> EdgeEntry {
    auto e = nic4();
    e.family = proto::edge_family_ipv6;
    e.length = 128;
    e.public_address = a6(1, 5);
    e.private_address = a6(1, 5);
    return e;
}

auto block() -> EdgeEntry {
    return {.op = EdgeOp::put,
            .kind = EdgeEntryKind::nat_block,
            .family = proto::edge_family_ipv4,
            .length = 32,
            .vni = vni,
            .public_address = a4(203, 0, 113, 10),
            .private_address = {},
            .id = 0x7003,
            .owner_vtep = vtep(3),
            .port = proto::nat_block_first_port(62)};
}

// An Elastic IP forwarded to the group that owns it (task 15).
auto forward4() -> EdgeEntry {
    return {.op = EdgeOp::put,
            .kind = EdgeEntryKind::forward,
            .family = proto::edge_family_ipv4,
            .length = 32,
            .vni = 0,
            .public_address = a4(203, 0, 113, 10),
            .private_address = {},
            .id = 2,
            .owner_vtep = {},
            .port = 0};
}

// One NAT block forwarded to the group serving its owner (task 20).
auto forward_block() -> EdgeEntry {
    return {.op = EdgeOp::put,
            .kind = EdgeEntryKind::forward_block,
            .family = proto::edge_family_ipv4,
            .length = 32,
            .vni = 0,
            .public_address = a4(203, 0, 113, 10),
            .private_address = {},
            .id = 2,
            .owner_vtep = {},
            .port = proto::nat_block_first_port(61)};
}

auto removal(EdgeEntry e) -> EdgeEntry {
    return proto::detail::edge_remove_key(e);
}

// A snapshot part with one entry of every kind.
auto snapshot() -> EdgeMapping {
    EdgeMapping m{};
    m.server_id = sample_server;
    m.key_id = sample_key;
    m.kind = EdgeMappingKind::snapshot;
    m.part = 1;
    m.part_count = 3;
    m.snapshot_id = 0x5E01;
    m.from_sequence = 0;
    m.to_sequence = 41;
    auto eigw = igw();
    eigw.kind = EdgeEntryKind::egress_only_gateway;
    eigw.id = 0x7002;
    m.entries = {pool4(), igw(), eigw, nic4(), nat4(), nic6(), block(), forward_block()};
    return m;
}

// A delta: removes of every kind among puts.
auto delta() -> EdgeMapping {
    EdgeMapping m{};
    m.server_id = sample_server;
    m.key_id = sample_key;
    m.kind = EdgeMappingKind::delta;
    m.part = 0;
    m.part_count = 1;
    m.from_sequence = 42;
    m.to_sequence = 45;
    m.entries = {removal(nic4()),  nic4(),
                 removal(block()), removal(igw()),
                 removal(pool4()), removal(nic6()),
                 forward4(),       removal(forward4()),
                 forward_block(),  removal(forward_block())};
    return m;
}

auto encoded(const EdgeMapping& m) -> std::vector<std::byte> {
    auto b = proto::encode_edge_mapping(m);
    BOOST_REQUIRE_MESSAGE(b.has_value(), (b ? "" : proto::to_string(b.error())));
    return *b;
}

auto decode_error(std::span<const std::byte> b) -> DecodeError {
    auto r = proto::decode_edge_mapping(b);
    BOOST_REQUIRE(!r.has_value());
    return r.error();
}

auto encode_error(const EdgeMapping& m) -> DecodeError {
    auto r = proto::encode_edge_mapping(m);
    BOOST_REQUIRE(!r.has_value());
    return r.error();
}

auto le_at(std::span<const std::byte> b, std::size_t off, std::size_t n) -> std::uint64_t {
    std::uint64_t v = 0;
    for (std::size_t i = n; i-- > 0;) {
        v = (v << 8U) | std::to_integer<std::uint64_t>(b[off + i]);
    }
    return v;
}

struct Case {
    const char* what;
    void (*change)(EdgeMapping&);
    DecodeError want;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(edge_mapping, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips) {
    for (auto m : {snapshot(), delta()}) {
        m.signature.fill(std::byte{0x5A});
        const auto b = encoded(m);
        BOOST_TEST(b.size() == proto::edge_mapping_size(m.entries.size()));
        auto back = proto::decode_edge_mapping(b);
        BOOST_REQUIRE(back.has_value());
        BOOST_TEST((*back == m));
        BOOST_TEST((encoded(*back) == b));
    }
    // An empty snapshot part is legal: a region with no public addresses.
    auto empty = snapshot();
    empty.entries.clear();
    BOOST_TEST(encoded(empty).size() == proto::min_edge_mapping_size);
}

BOOST_AUTO_TEST_CASE(layout_is_little_endian) {
    const auto m = snapshot();
    const auto b = encoded(m);
    BOOST_TEST(std::to_integer<int>(b[0]) == 'A');
    BOOST_TEST(std::to_integer<int>(b[1]) == 'K');
    BOOST_TEST(std::to_integer<int>(b[2]) == 'E');
    BOOST_TEST(std::to_integer<int>(b[3]) == 'M');
    BOOST_TEST(le_at(b, 4, 2) == 1U);
    BOOST_TEST(le_at(b, 6, 2) == sample_key);
    BOOST_TEST(le_at(b, 8, 8) == sample_server);
    BOOST_TEST(std::to_integer<int>(b[off_kind]) == 1);
    BOOST_TEST(le_at(b, off_part, 2) == 1U);
    BOOST_TEST(le_at(b, off_part_count, 2) == 3U);
    BOOST_TEST(le_at(b, off_snapshot, 8) == 0x5E01U);
    BOOST_TEST(le_at(b, off_from, 8) == 0U);
    BOOST_TEST(le_at(b, off_to, 8) == 41U);
    BOOST_TEST(le_at(b, off_count, 4) == 8U);
    // Entry 3 is the NIC's address: op, kind, family, length, vni, public,
    // private, id, owner, port.
    const std::size_t e = off_entries + (3 * proto::edge_entry_size);
    BOOST_TEST(std::to_integer<int>(b[e]) == 1);
    BOOST_TEST(std::to_integer<int>(b[e + 1]) == 4);
    BOOST_TEST(std::to_integer<int>(b[e + 2]) == 4);
    BOOST_TEST(std::to_integer<int>(b[e + 3]) == 32);
    BOOST_TEST(le_at(b, e + 4, 4) == vni);
    BOOST_TEST(std::to_integer<int>(b[e + 8]) == 203);
    BOOST_TEST(std::to_integer<int>(b[e + 8 + 3]) == 9);
    BOOST_TEST(std::to_integer<int>(b[e + 0x18]) == 10);
    BOOST_TEST(std::to_integer<int>(b[e + 0x18 + 3]) == 5);
    BOOST_TEST(le_at(b, e + 0x28, 8) == 0x11U);
    BOOST_TEST(std::to_integer<int>(b[e + 0x30]) == 0xFD);
    BOOST_TEST(std::to_integer<int>(b[e + 0x3F]) == 2);
    // Entry 6 is the block, starting at port 64,512.
    const std::size_t blk = off_entries + (6 * proto::edge_entry_size);
    BOOST_TEST(std::to_integer<int>(b[blk + 1]) == 5);
    BOOST_TEST(le_at(b, blk + 0x40, 2) == 64'512U);
    // Entry 7 forwards the block before it to group 2 (task 20).
    const std::size_t fwd = off_entries + (7 * proto::edge_entry_size);
    BOOST_TEST(std::to_integer<int>(b[fwd + 1]) == 7);
    BOOST_TEST(le_at(b, fwd + 0x28, 8) == 2U);
    BOOST_TEST(le_at(b, fwd + 0x40, 2) == 63'488U);
    BOOST_TEST(proto::edge_mapping_signed_bytes(b).size() == b.size() - 64);
}

// A full part fits a link record, and the sideband carries it in chunks.
BOOST_AUTO_TEST_CASE(the_largest_part_fits_a_record) {
    static_assert(proto::max_edge_mapping_size == 295'032);
    static_assert(proto::max_edge_mapping_size <= proto::max_record_payload);
    auto m = snapshot();
    m.entries.assign(proto::max_edge_entries, nic4());
    BOOST_TEST(encoded(m).size() == proto::max_edge_mapping_size);
    m.entries.push_back(nic4());
    BOOST_TEST((encode_error(m) == DecodeError::too_many_entries));
}

BOOST_AUTO_TEST_CASE(frame_rules) {
    const Case cases[] = {
        {"key id 0", [](auto& m) { m.key_id = proto::no_key_id; }, DecodeError::bad_key_id},
        {"server 0", [](auto& m) { m.server_id = 0; }, DecodeError::bad_server_id},
        {"unknown kind", [](auto& m) { m.kind = static_cast<EdgeMappingKind>(3); },
         DecodeError::unknown_value},
        {"snapshot id 0", [](auto& m) { m.snapshot_id = 0; }, DecodeError::bad_edge_mapping},
        {"part count 0",
         [](auto& m) {
             m.part = 0;
             m.part_count = 0;
         },
         DecodeError::bad_edge_mapping},
        {"part count 4097", [](auto& m) { m.part_count = 4097; }, DecodeError::bad_edge_mapping},
        {"part past the count", [](auto& m) { m.part = 3; }, DecodeError::bad_edge_mapping},
        {"snapshot with a from sequence", [](auto& m) { m.from_sequence = 1; },
         DecodeError::bad_edge_mapping},
        {"snapshot removes", [](auto& m) { m.entries[0] = removal(m.entries[0]); },
         DecodeError::bad_edge_mapping},
    };
    for (const auto& k : cases) {
        auto m = snapshot();
        k.change(m);
        BOOST_TEST_CONTEXT(k.what) {
            BOOST_TEST((encode_error(m) == k.want));
        }
    }
    const Case deltas[] = {
        {"delta from 0", [](auto& m) { m.from_sequence = 0; }, DecodeError::bad_edge_mapping},
        {"delta ending before it starts", [](auto& m) { m.to_sequence = 41; },
         DecodeError::bad_edge_mapping},
        {"delta with a snapshot id", [](auto& m) { m.snapshot_id = 1; },
         DecodeError::bad_edge_mapping},
        {"delta in parts", [](auto& m) { m.part_count = 2; }, DecodeError::bad_edge_mapping},
        {"delta part 1", [](auto& m) { m.part = 1; }, DecodeError::bad_edge_mapping},
        {"empty delta", [](auto& m) { m.entries.clear(); }, DecodeError::bad_edge_mapping},
    };
    for (const auto& k : deltas) {
        auto m = delta();
        k.change(m);
        BOOST_TEST_CONTEXT(k.what) {
            BOOST_TEST((encode_error(m) == k.want));
        }
    }
    // A delta of one sequence is fine.
    auto one = delta();
    one.to_sequence = one.from_sequence;
    BOOST_TEST(proto::encode_edge_mapping(one).has_value());
}

// Design "EdgeMapping frame": what each kind of entry may carry.
BOOST_AUTO_TEST_CASE(entry_rules) {
    struct EntryCase {
        const char* what;
        EdgeEntry (*make)();
        DecodeError want;
    };
    const EntryCase cases[] = {
        {"unknown op",
         [] {
             auto e = nic4();
             e.op = static_cast<EdgeOp>(3);
             return e;
         },
         DecodeError::unknown_value},
        {"unknown kind",
         [] {
             auto e = nic4();
             e.kind = static_cast<EdgeEntryKind>(8);
             return e;
         },
         DecodeError::unknown_value},
        {"pool of family 5",
         [] {
             auto e = pool4();
             e.family = 5;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"pool /33",
         [] {
             auto e = pool4();
             e.length = 33;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"pool host bits",
         [] {
             auto e = pool4();
             e.public_address[3] = std::byte{1};
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"pool bytes past IPv4",
         [] {
             auto e = pool4();
             e.public_address[4] = std::byte{1};
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"pool with a VNI",
         [] {
             auto e = pool4();
             e.vni = 1;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"pool with an owner",
         [] {
             auto e = pool4();
             e.owner_vtep = vtep(1);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"gateway VNI 0",
         [] {
             auto e = igw();
             e.vni = 0;
             return e;
         },
         DecodeError::bad_vni},
        {"gateway VNI past 24 bits",
         [] {
             auto e = igw();
             e.vni = proto::max_vni + 1;
             return e;
         },
         DecodeError::bad_vni},
        {"gateway id 0",
         [] {
             auto e = igw();
             e.id = 0;
             return e;
         },
         DecodeError::bad_id},
        {"gateway with a family",
         [] {
             auto e = igw();
             e.family = 4;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"gateway with an address",
         [] {
             auto e = igw();
             e.public_address = a4(1, 2, 3, 4);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"address /31",
         [] {
             auto e = nic4();
             e.length = 31;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"address public 0.0.0.0",
         [] {
             auto e = nic4();
             e.public_address = {};
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"address public multicast",
         [] {
             auto e = nic4();
             e.public_address = a4(224, 0, 0, 1);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"address private multicast",
         [] {
             auto e = nic4();
             e.private_address = a4(239, 1, 1, 1);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"address bytes past IPv4",
         [] {
             auto e = nic4();
             e.private_address[8] = std::byte{1};
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"address VNI 0",
         [] {
             auto e = nic4();
             e.vni = 0;
             return e;
         },
         DecodeError::bad_vni},
        {"address id 0",
         [] {
             auto e = nic4();
             e.id = 0;
             return e;
         },
         DecodeError::bad_id},
        {"address with a port",
         [] {
             auto e = nic4();
             e.port = 1024;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"address owner multicast",
         [] {
             auto e = nic4();
             e.owner_vtep[0] = std::byte{0xFF};
             return e;
         },
         DecodeError::bad_vtep},
        {"IPv6 address translated",
         [] {
             auto e = nic6();
             e.private_address = a6(1, 6);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"IPv6 address without an owner",
         [] {
             auto e = nic6();
             e.owner_vtep = {};
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"block of IPv6",
         [] {
             auto e = block();
             e.family = proto::edge_family_ipv6;
             e.length = 128;
             e.public_address = a6(1, 1);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"block below 1024",
         [] {
             auto e = block();
             e.port = 1000;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"block not on a boundary",
         [] {
             auto e = block();
             e.port = 2049;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"block without an owner",
         [] {
             auto e = block();
             e.owner_vtep = {};
             return e;
         },
         DecodeError::bad_vtep},
        {"block with a private address",
         [] {
             auto e = block();
             e.private_address = a4(10, 0, 1, 10);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"block id 0",
         [] {
             auto e = block();
             e.id = 0;
             return e;
         },
         DecodeError::bad_id},
        {"remove carrying a target",
         [] {
             auto e = removal(nic4());
             e.id = 0x11;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"remove carrying a VNI",
         [] {
             auto e = removal(block());
             e.vni = vni;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"remove of a bad key",
         [] {
             auto e = removal(block());
             e.port = 1025;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"forward_block of IPv6",
         [] {
             auto e = forward_block();
             e.family = proto::edge_family_ipv6;
             e.length = 128;
             e.public_address = a6(1, 5);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"forward_block off a block boundary",
         [] {
             auto e = forward_block();
             e.port = 1025;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"forward_block below the first block",
         [] {
             auto e = forward_block();
             e.port = 0;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"forward_block with a VNI",
         [] {
             auto e = forward_block();
             e.vni = vni;
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"forward_block with an owner",
         [] {
             auto e = forward_block();
             e.owner_vtep = vtep(3);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"forward_block with a private address",
         [] {
             auto e = forward_block();
             e.private_address = a4(10, 0, 1, 10);
             return e;
         },
         DecodeError::bad_edge_mapping},
        {"forward_block group 0",
         [] {
             auto e = forward_block();
             e.id = 0;
             return e;
         },
         DecodeError::bad_id},
        {"forward_block group past 32 bits",
         [] {
             auto e = forward_block();
             e.id = 0x1'0000'0000U;
             return e;
         },
         DecodeError::bad_id},
        {"remove of a forward_block carrying its group",
         [] {
             auto e = removal(forward_block());
             e.id = 2;
             return e;
         },
         DecodeError::bad_edge_mapping},
    };
    for (const auto& k : cases) {
        auto m = delta();
        m.entries = {k.make()};
        BOOST_TEST_CONTEXT(k.what) {
            BOOST_TEST((encode_error(m) == k.want));
        }
    }
    // Pools may be any prefix, private ones included (a home LAN), and a
    // /0 or a full-length one.
    for (const std::uint8_t length : {std::uint8_t{0}, std::uint8_t{16}, std::uint8_t{32}}) {
        auto m = delta();
        auto p = pool4();
        p.public_address = length == 0 ? proto::Ipv6Address{} : a4(192, 168, 0, 0);
        p.length = length;
        m.entries = {p};
        BOOST_TEST(proto::encode_edge_mapping(m).has_value(), "length " << int{length});
    }
    // A NAT gateway's address has no owner; the last block starts at 64,512.
    auto m = delta();
    m.entries = {nat4(), block()};
    BOOST_TEST(proto::encode_edge_mapping(m).has_value());
}

BOOST_AUTO_TEST_CASE(strict_framing) {
    const auto good = encoded(snapshot());
    for (std::size_t n = 0; n < good.size(); ++n) {
        BOOST_TEST_CONTEXT("length " << n) {
            BOOST_TEST((decode_error(std::span{good}.first(n)) == DecodeError::truncated));
        }
    }
    auto longer = good;
    longer.push_back(std::byte{0});
    BOOST_TEST((decode_error(longer) == DecodeError::trailing_bytes));
    BOOST_TEST((decode_error(std::vector<std::byte>(proto::max_edge_mapping_size + 1)) ==
                DecodeError::trailing_bytes));
    auto b = good;
    b[0] = std::byte{0};
    BOOST_TEST((decode_error(b) == DecodeError::bad_magic));
    for (const int v : {0, 2}) {
        b = good;
        b[4] = std::byte(v);
        BOOST_TEST((decode_error(b) == DecodeError::bad_version));
    }
    const std::size_t e0 = off_entries;
    // 0x34 was reserved until fleet-scale-networking task 14 made it
    // edge_group_id.
    for (const std::size_t off :
         {std::size_t{0x11}, std::size_t{0x16}, std::size_t{0x17}, e0 + 0x42, e0 + 0x47}) {
        BOOST_TEST_CONTEXT("offset " << off) {
            b = good;
            b[off] = std::byte{1};
            BOOST_TEST((decode_error(b) == DecodeError::reserved_not_zero));
        }
    }
    b = good;
    b[0x34] = std::byte{7};
    b[0x37] = std::byte{1};
    const auto grouped = proto::decode_edge_mapping(b);
    BOOST_REQUIRE(grouped.has_value());
    BOOST_TEST(grouped->edge_group_id == 0x0100'0007U);
    BOOST_TEST((proto::encode_edge_mapping(*grouped).value() == b));
    b = good;
    b[off_kind] = std::byte{3};
    BOOST_TEST((decode_error(b) == DecodeError::unknown_value));
    // A hostile count is refused before anything is allocated.
    b = good;
    b[off_count] = std::byte{0x01};
    b[off_count + 1] = std::byte{0x10};  // 4097
    BOOST_TEST((decode_error(b) == DecodeError::too_many_entries));
    b = good;
    b[off_count] = std::byte{9};
    BOOST_TEST((decode_error(b) == DecodeError::truncated));
    b[off_count] = std::byte{7};
    BOOST_TEST((decode_error(b) == DecodeError::trailing_bytes));
}

// Signed like the controller signs it, verified like an edge role does.
BOOST_AUTO_TEST_CASE(signature_covers_the_mapping) {
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    const std::array keys{ak::test::controller_key(sample_key, ak::test::rfc_test1_public)};
    auto verifier = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(verifier.has_value());

    auto frame = encoded(delta());
    proto::set_edge_mapping_signature(frame, signer.sign(proto::edge_mapping_signed_bytes(frame)));
    const auto decoded = proto::decode_edge_mapping(frame);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(
        verifier
            ->verify(proto::edge_mapping_signed_bytes(frame), decoded->signature, decoded->key_id)
            .has_value());

    // Moving the NIC's put to another VTEP, or the delta's end, breaks it.
    const std::size_t put = off_entries + proto::edge_entry_size;
    for (const std::size_t off : {put + 0x3F, off_to}) {
        auto tampered = frame;
        tampered[off] ^= std::byte{0x01};
        const auto t = proto::decode_edge_mapping(tampered);
        BOOST_REQUIRE(t.has_value());
        BOOST_TEST(
            !verifier->verify(proto::edge_mapping_signed_bytes(tampered), t->signature, t->key_id)
                 .has_value());
    }
}

BOOST_AUTO_TEST_SUITE_END()
