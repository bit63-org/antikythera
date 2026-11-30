// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The edge table the edge forwarder's tests and fuzzer run against
// (vpc-internet-gateways task 5): VPC 100 with an internet gateway, an
// Elastic IP for NIC 0x11 on fd00::2, a NAT gateway address with one
// block owned by fd00::2, another NIC's address on fd00::3, IPv6 NICs,
// and VPC 200 with only an egress-only gateway.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <tuple>
#include <vector>

#include "edge_packets.hpp"
#include "oar/net/vtep_policy.hpp"
#include "proto/edge_mapping.hpp"

namespace ak::test::edge_fixture {

namespace net = ak::oar::net;
namespace proto = ak::proto;
namespace ep = ak::test::edge;
using proto::EdgeEntry;
using proto::EdgeEntryKind;

inline constexpr std::uint32_t vpc = 100;       // internet gateway 0x6001
inline constexpr std::uint32_t vpc_eigw = 200;  // egress-only gateway 0x6002, no internet gateway
inline constexpr std::uint64_t igw = 0x6001;
inline constexpr std::uint64_t eigw = 0x6002;
inline constexpr std::uint64_t natgw = 0x6003;

inline auto vtep(std::uint8_t tail) -> net::Ipv6Address {
    net::Ipv6Address v{};
    v[0] = std::byte{0xFD};
    v[15] = std::byte{tail};
    return v;
}

inline auto pad(const ep::Ip4& a) -> proto::Ipv6Address {
    proto::Ipv6Address out{};
    std::ranges::copy(a, out.begin());
    return out;
}

inline auto v6(std::uint8_t subnet, std::uint8_t host) -> net::Ipv6Address {
    // 2001:db8:ff00:<subnet>::<host>
    net::Ipv6Address a{std::byte{0x20}, std::byte{0x01}, std::byte{0x0D}, std::byte{0xB8},
                       std::byte{0xFF}, std::byte{0x00}, std::byte{0x00}, std::byte{subnet}};
    a[15] = std::byte{host};
    return a;
}

inline auto far6() -> net::Ipv6Address {  // 2400::1, outside every pool
    net::Ipv6Address a{std::byte{0x24}, std::byte{0x00}};
    a[15] = std::byte{1};
    return a;
}

inline const auto remote = ep::ip4(198, 51, 100, 20);
inline const auto nic_priv = ep::ip4(10, 0, 1, 5);
inline const auto nic_pub = ep::ip4(203, 0, 113, 9);
inline const auto nat_priv = ep::ip4(10, 0, 1, 10);
inline const auto nat_pub = ep::ip4(203, 0, 113, 10);
inline const auto other_priv = ep::ip4(10, 0, 1, 6);
inline const auto other_pub = ep::ip4(203, 0, 113, 11);
inline const auto outside4 = ep::ip4(192, 0, 2, 7);

inline auto entries() -> std::vector<EdgeEntry> {
    std::vector<EdgeEntry> out;
    EdgeEntry pool4{};
    pool4.kind = EdgeEntryKind::pool;
    pool4.family = proto::edge_family_ipv4;
    pool4.length = 24;
    pool4.public_address = pad(ep::ip4(203, 0, 113, 0));
    out.push_back(pool4);
    EdgeEntry pool6{};
    pool6.kind = EdgeEntryKind::pool;
    pool6.family = proto::edge_family_ipv6;
    pool6.length = 40;
    pool6.public_address = v6(0, 0);
    out.push_back(pool6);
    for (const auto& [kind, vni, id] :
         {std::tuple{EdgeEntryKind::internet_gateway, vpc, igw},
          std::tuple{EdgeEntryKind::egress_only_gateway, vpc_eigw, eigw}}) {
        EdgeEntry g{};
        g.kind = kind;
        g.family = proto::edge_family_none;
        g.vni = vni;
        g.id = id;
        out.push_back(g);
    }
    const auto addr4 = [](const ep::Ip4& pub, const ep::Ip4& priv, std::uint64_t id,
                          const net::Ipv6Address& owner) {
        EdgeEntry e{};
        e.kind = EdgeEntryKind::address;
        e.family = proto::edge_family_ipv4;
        e.length = 32;
        e.vni = vpc;
        e.public_address = pad(pub);
        e.private_address = pad(priv);
        e.id = id;
        e.owner_vtep = owner;
        return e;
    };
    out.push_back(addr4(nic_pub, nic_priv, 0x11, vtep(2)));
    out.push_back(addr4(nat_pub, nat_priv, natgw, {}));
    out.push_back(addr4(other_pub, other_priv, 0x14, vtep(3)));
    EdgeEntry block{};
    block.kind = EdgeEntryKind::nat_block;
    block.family = proto::edge_family_ipv4;
    block.length = 32;
    block.vni = vpc;
    block.public_address = pad(nat_pub);
    block.id = natgw;
    block.owner_vtep = vtep(2);
    block.port = 5120;
    out.push_back(block);
    const auto addr6 = [](const net::Ipv6Address& a, std::uint32_t vni, std::uint64_t id,
                          const net::Ipv6Address& owner) {
        EdgeEntry e{};
        e.kind = EdgeEntryKind::address;
        e.family = proto::edge_family_ipv6;
        e.length = 128;
        e.vni = vni;
        e.public_address = a;
        e.private_address = a;
        e.id = id;
        e.owner_vtep = owner;
        return e;
    };
    out.push_back(addr6(v6(2, 5), vpc, 0x13, vtep(2)));
    out.push_back(addr6(v6(1, 5), vpc_eigw, 0x12, vtep(3)));
    return out;
}

}  // namespace ak::test::edge_fixture
