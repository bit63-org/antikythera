// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Frame builders and a from-scratch checksum verifier for the edge path's
// tests and fuzzers (vpc-internet-gateways task 5). Everything here
// computes checksums whole, never incrementally, so it checks
// edge_rewrite's RFC 1624 updates independently.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "oar/net/packet.hpp"

namespace ak::test::edge {

using Ip4 = std::array<std::byte, 4>;

inline auto ip4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> Ip4 {
    return {std::byte{a}, std::byte{b}, std::byte{c}, std::byte{d}};
}

inline auto get16(std::span<const std::byte> p, std::size_t at) -> std::uint16_t {
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(p[at]) << 8U) |
                                      std::to_integer<unsigned>(p[at + 1]));
}

inline auto put16(std::span<std::byte> p, std::size_t at, std::uint16_t v) -> void {
    p[at] = static_cast<std::byte>(v >> 8U);
    p[at + 1] = static_cast<std::byte>(v & 0xFFU);
}

inline auto sum16(std::span<const std::byte> data, std::uint32_t sum = 0) -> std::uint32_t {
    std::size_t i = 0;
    for (; i + 1 < data.size(); i += 2) {
        sum += get16(data, i);
    }
    if (i < data.size()) {
        sum += std::to_integer<std::uint32_t>(data[i]) << 8U;
    }
    return sum;
}

inline auto fold(std::uint32_t sum) -> std::uint16_t {
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

inline auto pseudo4(const Ip4& src, const Ip4& dst, std::uint8_t protocol, std::size_t length)
    -> std::uint32_t {
    return sum16(dst, sum16(src)) + protocol + static_cast<std::uint32_t>(length);
}

// The L4 checksum `l4` (TCP, UDP or ICMP) should carry between `src` and
// `dst`; a UDP result of zero is 0xFFFF.
inline auto l4_checksum(const Ip4& src, const Ip4& dst, std::uint8_t protocol,
                        std::span<const std::byte> l4) -> std::uint16_t {
    std::vector<std::byte> copy{l4.begin(), l4.end()};
    const std::size_t at = protocol == oar::net::packet::ipproto_tcp   ? 16
                           : protocol == oar::net::packet::ipproto_udp ? 6
                                                                       : 2;
    put16(copy, at, 0);
    const std::uint32_t base =
        protocol == oar::net::packet::ipproto_icmp ? 0 : pseudo4(src, dst, protocol, l4.size());
    const auto c = fold(sum16(copy, base));
    return (protocol == oar::net::packet::ipproto_udp && c == 0) ? 0xFFFF : c;
}

inline auto header_checksum(std::span<const std::byte> header) -> std::uint16_t {
    std::vector<std::byte> copy{header.begin(), header.end()};
    put16(copy, 10, 0);
    return fold(sum16(copy));
}

// An IPv4 packet (header without options unless `options` is set) with
// both checksums filled.
inline auto ipv4_packet(const Ip4& src, const Ip4& dst, std::uint8_t protocol,
                        std::vector<std::byte> l4, std::uint8_t ttl = 64,
                        std::uint16_t flags_offset = 0, std::span<const std::byte> options = {},
                        bool fill_l4 = true) -> std::vector<std::byte> {
    const std::size_t ihl = 20 + options.size();
    std::vector<std::byte> ip(ihl);
    ip[0] = static_cast<std::byte>(0x40U | (ihl / 4));
    put16(ip, 2, static_cast<std::uint16_t>(ihl + l4.size()));
    put16(ip, 4, 0x1234);
    put16(ip, 6, flags_offset);
    ip[8] = std::byte{ttl};
    ip[9] = std::byte{protocol};
    std::ranges::copy(src, ip.begin() + 12);
    std::ranges::copy(dst, ip.begin() + 16);
    std::ranges::copy(options, ip.begin() + 20);
    put16(ip, 10, header_checksum(ip));
    if (fill_l4) {
        const std::size_t at = protocol == oar::net::packet::ipproto_tcp   ? 16
                               : protocol == oar::net::packet::ipproto_udp ? 6
                                                                           : 2;
        put16(l4, at, l4_checksum(src, dst, protocol, l4));
    }
    ip.insert(ip.end(), l4.begin(), l4.end());
    return ip;
}

inline auto ethernet(std::span<const std::byte> ip_packet, std::uint16_t type = 0x0800)
    -> std::vector<std::byte> {
    std::vector<std::byte> f(14);
    for (std::size_t i = 0; i < 6; ++i) {
        f[i] = std::byte{0x02};
        f[6 + i] = std::byte{0x04};
    }
    put16(f, 12, type);
    f.insert(f.end(), ip_packet.begin(), ip_packet.end());
    return f;
}

inline auto tcp(std::uint16_t sport, std::uint16_t dport, std::size_t payload = 0)
    -> std::vector<std::byte> {
    std::vector<std::byte> s(20 + payload);
    put16(s, 0, sport);
    put16(s, 2, dport);
    s[12] = std::byte{0x50};
    s[13] = std::byte{0x12};  // SYN ACK
    for (std::size_t i = 0; i < payload; ++i) {
        s[20 + i] = static_cast<std::byte>(i * 7);
    }
    return s;
}

inline auto udp(std::uint16_t sport, std::uint16_t dport, std::size_t payload = 0)
    -> std::vector<std::byte> {
    std::vector<std::byte> u(8 + payload);
    put16(u, 0, sport);
    put16(u, 2, dport);
    put16(u, 4, static_cast<std::uint16_t>(u.size()));
    for (std::size_t i = 0; i < payload; ++i) {
        u[8 + i] = static_cast<std::byte>(i * 13);
    }
    return u;
}

inline auto icmp(std::uint8_t type, std::uint8_t code, std::span<const std::byte> rest)
    -> std::vector<std::byte> {
    std::vector<std::byte> m(4);
    m[0] = std::byte{type};
    m[1] = std::byte{code};
    m.insert(m.end(), rest.begin(), rest.end());
    return m;
}

// An ICMP error message quoting the first `quote` bytes of `quoted` (an IP
// packet), with four zero bytes after the checksum.
inline auto icmp_error(std::uint8_t type, std::uint8_t code, std::span<const std::byte> quoted,
                       std::size_t quote) -> std::vector<std::byte> {
    std::vector<std::byte> rest(4);
    const auto q = quoted.first(std::min(quote, quoted.size()));
    rest.insert(rest.end(), q.begin(), q.end());
    return icmp(type, code, rest);
}

// Whether every checksum the frame carries verifies, computed whole: the
// IPv4 header; TCP, UDP (unless zero) and ICMP when unfragmented; and for
// an ICMP error the quoted header, when quoted whole.
inline auto checksums_ok(std::span<const std::byte> frame) -> bool {
    namespace pk = oar::net::packet;
    const auto p = pk::parse(frame);
    if (!p || p->family != pk::IpFamily::ipv4) {
        return false;
    }
    const std::size_t ihl = (std::to_integer<std::size_t>(p->ip[0]) & 0x0FU) * 4;
    if (header_checksum(p->ip.first(ihl)) != get16(p->ip, 10)) {
        return false;
    }
    if (p->fragment || !p->l4) {
        return true;
    }
    const auto l4 = p->l4_data;
    const std::size_t at = p->protocol == pk::ipproto_tcp   ? 16
                           : p->protocol == pk::ipproto_udp ? 6
                                                            : 2;
    if (p->protocol == pk::ipproto_udp && get16(l4, at) == 0) {
        return true;
    }
    if (p->protocol != pk::ipproto_tcp && p->protocol != pk::ipproto_udp &&
        p->protocol != pk::ipproto_icmp) {
        return true;
    }
    const auto want = l4_checksum(p->src4, p->dst4, p->protocol, l4);
    const auto have = get16(l4, at);
    // 0x0000 and 0xFFFF are both one's-complement zero.
    const bool both_zero = (want == 0xFFFF || want == 0) && (have == 0xFFFF || have == 0);
    if (have != want && !both_zero) {
        return false;
    }
    if (p->protocol == pk::ipproto_icmp && pk::is_icmp_error(*p)) {
        const auto q = pk::parse_quoted(*p);
        if (q && q->family == pk::IpFamily::ipv4) {
            const std::size_t qihl = (std::to_integer<std::size_t>(q->ip[0]) & 0x0FU) * 4;
            if (q->ip.size() >= qihl && header_checksum(q->ip.first(qihl)) != get16(q->ip, 10)) {
                return false;
            }
        }
    }
    return true;
}

}  // namespace ak::test::edge
