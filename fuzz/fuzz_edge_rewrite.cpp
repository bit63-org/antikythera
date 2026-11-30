// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the edge's packet rewriting (.kiro/specs/vpc-internet-gateways/
// Requirement 13.2, task 5) on hostile frames.
//
// The first five bytes pick the side, the new address and an MTU; the rest
// is an Ethernet frame. For every frame:
// - translate_ipv4() either refuses and leaves the frame alone, or sets
//   exactly the chosen address, keeps the size, and keeps every checksum
//   that verified before verifying after (computed whole, not
//   incrementally); translating back keeps them verifying too;
// - decrement_hop_limit() lowers the TTL by one keeping the header
//   checksum, or refuses and changes nothing;
// - fragment_ipv4() pieces fit the MTU, verify, and carry the original
//   payload in order;
// - the ICMP error builders stay within their RFC sizes and parse back,
//   with valid checksums whenever the packet they quote had them.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "../tests/edge_packets.hpp"
#include "oar/net/edge/edge_rewrite.hpp"
#include "oar/net/packet.hpp"

namespace {

namespace edge = ak::oar::net::edge;
namespace pk = ak::oar::net::packet;
namespace ep = ak::test::edge;

auto address_at(std::span<const std::byte> f, edge::Side side) -> ep::Ip4 {
    const auto p = pk::parse(f);
    return side == edge::Side::source ? p->src4 : p->dst4;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 5) {
        return 0;
    }
    const auto side = (data[0] & 1U) != 0 ? edge::Side::source : edge::Side::destination;
    const ep::Ip4 to{std::byte{data[1]}, std::byte{data[2]}, std::byte{data[3]},
                     std::byte{data[0]}};
    const std::size_t mtu = 68 + (std::size_t{data[4]} * 8);
    const std::span input{reinterpret_cast<const std::byte*>(data + 5), size - 5};
    const std::vector<std::byte> original{input.begin(), input.end()};

    // Translation.
    auto f = original;
    const bool was_ok = ep::checksums_ok(f);
    if (!edge::translate_ipv4(f, side, to)) {
        if (f != original) {
            std::abort();
        }
    } else {
        const auto old = address_at(original, side);
        if (f.size() != original.size() || address_at(f, side) != to ||
            (was_ok && !ep::checksums_ok(f))) {
            std::abort();
        }
        auto back = f;
        if (!edge::translate_ipv4(back, side, old) || address_at(back, side) != old ||
            (was_ok && !ep::checksums_ok(back))) {
            std::abort();
        }
    }

    // Hop limit.
    auto h = original;
    const auto parsed = pk::parse(original);
    if (edge::decrement_hop_limit(h)) {
        const auto after = pk::parse(h);
        if (!parsed || !after || after->hop_limit + 1 != parsed->hop_limit ||
            (was_ok && !ep::checksums_ok(h))) {
            std::abort();
        }
    } else if (h != original) {
        std::abort();
    }

    // Fragmentation.
    const auto parts = edge::fragment_ipv4(original, mtu);
    if (!parts.empty()) {
        std::vector<std::byte> joined;
        for (const auto& part : parts) {
            const auto p = pk::parse(part);
            if (!p || edge::ip_size(part) > mtu) {
                std::abort();
            }
            const std::size_t ihl = (std::to_integer<std::size_t>(p->ip[0]) & 0x0FU) * 4;
            if (ep::header_checksum(p->ip.first(ihl)) != ep::get16(p->ip, 10)) {
                std::abort();
            }
            const auto payload = p->ip.subspan(ihl);
            joined.insert(joined.end(), payload.begin(), payload.end());
        }
        const std::size_t ihl = (std::to_integer<std::size_t>(parsed->ip[0]) & 0x0FU) * 4;
        if (!std::ranges::equal(joined, parsed->ip.subspan(ihl))) {
            std::abort();
        }
    }

    // Replies.
    const edge::ReplyAddresses macs{};
    const auto e4 = edge::icmp4_error(macs, to, original, 3, 4, static_cast<std::uint32_t>(mtu));
    if (!e4.empty() && (e4.size() > 14 + edge::max_icmp4_error_size || !pk::parse(e4) ||
                        (was_ok && !ep::checksums_ok(e4)))) {
        std::abort();
    }
    const ak::oar::net::Ipv6Address edge6{std::byte{0x20}, std::byte{0x01}};
    const auto e6 = edge::icmp6_error(macs, edge6, original, pk::icmpv6_packet_too_big, 0, 1280);
    if (!e6.empty() && (e6.size() > 14 + edge::max_icmp6_error_size || !pk::parse(e6))) {
        std::abort();
    }
    if (const auto r = edge::echo_reply(original); r && !pk::parse(*r)) {
        std::abort();
    }
    return 0;
}
