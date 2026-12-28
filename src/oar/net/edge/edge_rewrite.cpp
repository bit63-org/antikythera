// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/edge_rewrite.hpp"

#include <algorithm>
#include <array>

#include "oar/net/neighbor.hpp"

namespace ak::oar::net::edge {

namespace {

constexpr std::size_t eth_size = 14;
constexpr std::size_t ipv4_ttl = 8;
constexpr std::size_t ipv4_protocol = 9;
constexpr std::size_t ipv4_checksum = 10;
constexpr std::size_t ipv4_src = 12;
constexpr std::size_t ipv4_dst = 16;
constexpr std::size_t ipv4_flags = 6;
constexpr std::size_t ipv6_hop_limit = 7;
constexpr std::size_t tcp_checksum = 16;
constexpr std::size_t udp_checksum = 6;
constexpr std::size_t icmp_checksum = 2;
constexpr std::uint16_t flag_df = 0x4000;
constexpr std::uint16_t flag_mf = 0x2000;
constexpr std::uint16_t offset_mask = 0x1FFF;
constexpr std::size_t max_datagram_size = 0xFFFF;
constexpr std::uint8_t reply_ttl = 64;

auto be16(std::span<const std::byte> p, std::size_t at) -> std::uint16_t {
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(p[at]) << 8U) |
                                      std::to_integer<unsigned>(p[at + 1]));
}

auto put16(std::span<std::byte> p, std::size_t at, std::uint16_t v) -> void {
    p[at] = static_cast<std::byte>(v >> 8U);
    p[at + 1] = static_cast<std::byte>(v & 0xFFU);
}

auto offset_of(std::span<const std::byte> outer, std::span<const std::byte> inner) -> std::size_t {
    return static_cast<std::size_t>(inner.data() - outer.data());
}

// RFC 1624 eqn. 3 over the whole 16-bit words of `old` and `now`, which
// sit at the same even offset from the checksummed data's start.
auto adjust(std::span<std::byte> p, std::size_t checksum, std::span<const std::byte> old,
            std::span<const std::byte> now) -> void {
    std::uint32_t sum = ~std::uint32_t{be16(p, checksum)} & 0xFFFFU;
    for (std::size_t i = 0; i + 1 < old.size(); i += 2) {
        sum += (~std::uint32_t{be16(old, i)} & 0xFFFFU) + be16(now, i);
    }
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    put16(p, checksum, static_cast<std::uint16_t>(~sum & 0xFFFFU));
}

// The UDP flavour: zero means "no checksum" and stays; a result of zero
// goes out as 0xFFFF.
auto adjust_udp(std::span<std::byte> p, std::size_t checksum, std::span<const std::byte> old,
                std::span<const std::byte> now) -> void {
    if (be16(p, checksum) == 0) {
        return;
    }
    adjust(p, checksum, old, now);
    if (be16(p, checksum) == 0) {
        put16(p, checksum, 0xFFFF);
    }
}

auto checksum_of(std::span<const std::byte> data) -> std::uint16_t {
    std::uint32_t sum = 0;
    std::size_t i = 0;
    for (; i + 1 < data.size(); i += 2) {
        sum += be16(data, i);
    }
    if (i < data.size()) {
        sum += std::to_integer<std::uint32_t>(data[i]) << 8U;
    }
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

// Fixes the L4 checksum at `l4` (protocol `protocol`) for an address that
// changed from `old` to `now`, when the checksum lies inside `limit` bytes
// from `l4`.
auto adjust_l4(std::span<std::byte> p, std::size_t l4, std::size_t limit, std::uint8_t protocol,
               std::span<const std::byte> old, std::span<const std::byte> now) -> void {
    if (protocol == packet::ipproto_tcp && limit >= tcp_checksum + 2) {
        adjust(p, l4 + tcp_checksum, old, now);
    } else if (protocol == packet::ipproto_udp && limit >= udp_checksum + 2) {
        adjust_udp(p, l4 + udp_checksum, old, now);
    }
}

// The quoted packet's part of translate_ipv4(): the address on the other
// side, its header checksum, its L4 checksum, then the ICMP checksum over
// the changed bytes.
auto translate_quote(std::span<std::byte> frame, const packet::ParsedPacket& error, Side outer_side,
                     const Ipv4Address& old_outer, const Ipv4Address& to) -> void {
    const auto quoted = packet::parse_quoted(error);
    if (!quoted || quoted->family != packet::IpFamily::ipv4) {
        return;
    }
    const std::size_t icmp_at = offset_of(frame, error.l4_data);
    const std::size_t q = offset_of(frame, quoted->ip);
    const std::size_t qlen = quoted->ip.size();
    const std::size_t ihl = (std::to_integer<std::size_t>(frame[q]) & 0x0FU) * 4;
    // The quoted packet travelled the other way: an outer source is its
    // destination.
    const std::size_t addr = q + (outer_side == Side::source ? ipv4_dst : ipv4_src);
    if (ihl < packet::ipv4_min_header_size || qlen < ihl ||
        !std::ranges::equal(std::span{frame}.subspan(addr, 4), old_outer)) {
        return;  // a quote that does not name the translated address is left alone
    }
    // The ICMP checksum covers the quote: remember its bytes (rounded to
    // whole words from the even quote start) and adjust once at the end.
    const std::size_t span_len = qlen & ~std::size_t{1};
    std::vector<std::byte> before(frame.begin() + static_cast<std::ptrdiff_t>(q),
                                  frame.begin() + static_cast<std::ptrdiff_t>(q + span_len));

    adjust(frame, q + ipv4_checksum, old_outer, to);
    if (quoted->l4 && !quoted->l4_data.empty()) {
        const std::size_t l4 = offset_of(frame, quoted->l4_data);
        adjust_l4(frame, l4, quoted->l4_data.size(), quoted->protocol, old_outer, to);
    }
    std::ranges::copy(to, frame.begin() + static_cast<std::ptrdiff_t>(addr));
    adjust(frame, icmp_at + icmp_checksum, before, std::span{frame}.subspan(q, span_len));
}

}  // namespace

auto translate_ipv4(std::span<std::byte> frame, Side side, const Ipv4Address& to) -> bool {
    const auto p = packet::parse(frame);
    if (!p || p->family != packet::IpFamily::ipv4) {
        return false;
    }
    const std::size_t ip = offset_of(frame, p->ip);
    const std::size_t addr = ip + (side == Side::source ? ipv4_src : ipv4_dst);
    Ipv4Address old{};
    std::ranges::copy(frame.subspan(addr, 4), old.begin());
    if (old == to) {
        return true;
    }
    adjust(frame, ip + ipv4_checksum, old, to);
    if (p->l4 && !p->l4_data.empty()) {
        const std::size_t l4 = offset_of(frame, p->l4_data);
        if (p->protocol == packet::ipproto_icmp) {
            if (packet::is_icmp_error(*p)) {
                translate_quote(frame, *p, side, old, to);
            }
        } else {
            adjust_l4(frame, l4, p->l4_data.size(), p->protocol, old, to);
        }
    }
    std::ranges::copy(to, frame.begin() + static_cast<std::ptrdiff_t>(addr));
    return true;
}

namespace {

constexpr std::size_t icmp_id = 4;

auto is_echo(const packet::L4Header& h) -> bool {
    return h.icmp_type == packet::icmp_echo_request || h.icmp_type == packet::icmp_echo_reply;
}

// Rewrites the 16 bits at `at` (a port or echo identifier inside the L4
// header at `l4`, `limit` bytes of it present) and the checksum that
// covers them: TCP and UDP through their header, ICMP its own.
auto rewrite_port(std::span<std::byte> frame, std::size_t l4, std::size_t limit,
                  std::uint8_t protocol, std::size_t at, std::uint16_t port) -> void {
    std::array<std::byte, 2> old{frame[at], frame[at + 1]};
    std::array<std::byte, 2> now{std::byte(port >> 8U), std::byte(port & 0xFFU)};
    if (old == now) {
        return;
    }
    if (protocol == packet::ipproto_icmp) {
        if (limit >= icmp_checksum + 2) {
            adjust(frame, l4 + icmp_checksum, old, now);
        }
    } else {
        adjust_l4(frame, l4, limit, protocol, old, now);
    }
    std::ranges::copy(now, frame.begin() + static_cast<std::ptrdiff_t>(at));
}

// The quoted packet's port for translate_ipv4_endpoint(): the quote's
// side opposite `outer_side`, then the ICMP checksum over the change.
auto translate_quote_port(std::span<std::byte> frame, const packet::ParsedPacket& error,
                          Side outer_side, std::uint16_t port) -> void {
    const auto quoted = packet::parse_quoted(error);
    if (!quoted || quoted->family != packet::IpFamily::ipv4 || !quoted->l4 ||
        quoted->l4_data.empty()) {
        return;
    }
    const std::size_t l4 = offset_of(frame, quoted->l4_data);
    const std::size_t limit = quoted->l4_data.size();
    std::size_t at = 0;
    if (quoted->protocol == packet::ipproto_tcp || quoted->protocol == packet::ipproto_udp) {
        at = l4 + (outer_side == Side::source ? 2 : 0);
    } else if (quoted->protocol == packet::ipproto_icmp && is_echo(*quoted->l4) &&
               limit >= icmp_id + 2) {
        at = l4 + icmp_id;
    } else {
        return;
    }
    if (at + 2 > l4 + limit) {
        return;
    }
    const std::size_t icmp_at = offset_of(frame, error.l4_data);
    const std::size_t q = offset_of(frame, quoted->ip);
    // Whole words from the even quote start, as translate_quote().
    const std::size_t span_len = quoted->ip.size() & ~std::size_t{1};
    std::vector<std::byte> before(frame.begin() + static_cast<std::ptrdiff_t>(q),
                                  frame.begin() + static_cast<std::ptrdiff_t>(q + span_len));
    rewrite_port(frame, l4, limit, quoted->protocol, at, port);
    adjust(frame, icmp_at + icmp_checksum, before, std::span{frame}.subspan(q, span_len));
}

}  // namespace

auto translate_ipv4_endpoint(std::span<std::byte> frame, Side side, const Ipv4Address& to,
                             std::uint16_t port) -> bool {
    if (!translate_ipv4(frame, side, to)) {
        return false;
    }
    const auto p = packet::parse(frame);
    if (!p || !p->l4 || p->l4_data.empty()) {
        return true;  // a non-first fragment: the address alone
    }
    const std::size_t l4 = offset_of(frame, p->l4_data);
    const std::size_t limit = p->l4_data.size();
    if (p->protocol == packet::ipproto_tcp || p->protocol == packet::ipproto_udp) {
        rewrite_port(frame, l4, limit, p->protocol, l4 + (side == Side::source ? 0 : 2), port);
    } else if (p->protocol == packet::ipproto_icmp) {
        if (packet::is_icmp_error(*p)) {
            translate_quote_port(frame, *p, side, port);
        } else if (is_echo(*p->l4) && limit >= icmp_id + 2) {
            rewrite_port(frame, l4, limit, p->protocol, l4 + icmp_id, port);
        }
    }
    return true;
}

auto decrement_hop_limit(std::span<std::byte> frame) -> bool {
    const auto p = packet::parse(frame);
    if (!p || p->hop_limit <= 1) {
        return false;
    }
    const std::size_t ip = offset_of(frame, p->ip);
    const auto lowered = static_cast<std::uint8_t>(p->hop_limit - 1);
    if (p->family == packet::IpFamily::ipv6) {
        frame[ip + ipv6_hop_limit] = std::byte{lowered};
        return true;
    }
    // TTL is the high byte of the word it shares with the protocol.
    const std::array old{frame[ip + ipv4_ttl], frame[ip + ipv4_protocol]};
    const std::array now{std::byte{lowered}, frame[ip + ipv4_protocol]};
    adjust(frame, ip + ipv4_checksum, old, now);
    frame[ip + ipv4_ttl] = std::byte{lowered};
    return true;
}

auto ip_size(std::span<const std::byte> frame) -> std::size_t {
    const auto p = packet::parse(frame);
    return p ? p->ip.size() : 0;
}

auto ipv4_dont_fragment(std::span<const std::byte> frame) -> bool {
    const auto p = packet::parse(frame);
    if (!p || p->family != packet::IpFamily::ipv4) {
        return false;
    }
    return (be16(p->ip, ipv4_flags) & flag_df) != 0;
}

auto fragment_ipv4(std::span<const std::byte> frame, std::size_t mtu)
    -> std::vector<std::vector<std::byte>> {
    const auto p = packet::parse(frame);
    if (!p || p->family != packet::IpFamily::ipv4 || p->ip.size() <= mtu) {
        return {};
    }
    const auto ip = p->ip;
    const std::uint16_t flags = be16(ip, ipv4_flags);
    const std::size_t ihl = (std::to_integer<std::size_t>(ip[0]) & 0x0FU) * 4;
    if ((flags & flag_df) != 0) {
        return {};
    }
    // Options for later fragments: those with the copied flag (RFC 791).
    std::vector<std::byte> copied;
    for (std::size_t i = packet::ipv4_min_header_size; i < ihl;) {
        const auto type = std::to_integer<std::uint8_t>(ip[i]);
        if (type == 0) {
            break;  // end of options
        }
        if (type == 1) {
            ++i;  // no-op
            continue;
        }
        if (i + 1 >= ihl) {
            return {};
        }
        const auto len = std::to_integer<std::size_t>(ip[i + 1]);
        if (len < 2 || i + len > ihl) {
            return {};
        }
        if ((type & 0x80U) != 0) {
            copied.insert(copied.end(), ip.begin() + static_cast<std::ptrdiff_t>(i),
                          ip.begin() + static_cast<std::ptrdiff_t>(i + len));
        }
        i += len;
    }
    while (copied.size() % 4 != 0) {
        copied.push_back(std::byte{0});  // end-of-options padding
    }
    const std::size_t later_ihl = packet::ipv4_min_header_size + copied.size();
    const std::size_t largest_ihl = std::max(ihl, later_ihl);
    if (mtu < largest_ihl + 8) {
        return {};
    }
    const auto payload = ip.subspan(ihl);
    // The first fragment must hold the whole L4 header: a shorter one is a
    // tiny fragment (RFC 1858) that the parser, and many firewalls, refuse.
    std::size_t l4_header = 0;
    if (p->first_fragment && p->l4 && !p->l4_data.empty()) {
        if (p->protocol == packet::ipproto_tcp) {
            l4_header = (std::to_integer<std::size_t>(p->l4_data[12]) >> 4U) * 4;
        } else if (p->protocol == packet::ipproto_udp) {
            l4_header = packet::udp_header_size;
        } else {
            l4_header = packet::icmp_header_size;
        }
    }
    if (ihl + ((l4_header + 7) & ~std::size_t{7}) > mtu) {
        return {};
    }
    const std::size_t base_offset = flags & offset_mask;
    const bool last_had_more = (flags & flag_mf) != 0;
    // A fragment whose data would end past byte 65,535 of its datagram
    // cannot be legal (RFC 791), and its later pieces' offsets would not
    // fit 13 bits: they would spill into the flags, and an offset that
    // wrapped to zero with MF set reads as a first fragment.
    if ((base_offset * 8) + payload.size() > max_datagram_size) {
        return {};
    }

    std::vector<std::vector<std::byte>> out;
    std::size_t done = 0;
    while (done < payload.size()) {
        const bool first = done == 0;
        const std::size_t header = first ? ihl : later_ihl;
        std::size_t take = std::min(payload.size() - done, (mtu - header) & ~std::size_t{7});
        const bool more = done + take < payload.size() || last_had_more;
        std::vector<std::byte> f;
        f.reserve(eth_size + header + take);
        f.insert(f.end(), frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(eth_size));
        if (first) {
            f.insert(f.end(), ip.begin(), ip.begin() + static_cast<std::ptrdiff_t>(ihl));
        } else {
            f.insert(f.end(), ip.begin(),
                     ip.begin() + static_cast<std::ptrdiff_t>(packet::ipv4_min_header_size));
            f.insert(f.end(), copied.begin(), copied.end());
            f[eth_size] = static_cast<std::byte>(0x40U | (later_ihl / 4));
        }
        f.insert(f.end(), payload.begin() + static_cast<std::ptrdiff_t>(done),
                 payload.begin() + static_cast<std::ptrdiff_t>(done + take));
        const std::span h{f.data() + eth_size, header};
        put16(h, 2, static_cast<std::uint16_t>(header + take));
        const auto offset = static_cast<std::uint16_t>(base_offset + (done / 8));
        put16(h, ipv4_flags,
              static_cast<std::uint16_t>((flags & ~(flag_mf | offset_mask)) | (more ? flag_mf : 0) |
                                         offset));
        put16(h, ipv4_checksum, 0);
        put16(h, ipv4_checksum, checksum_of(h));
        out.push_back(std::move(f));
        done += take;
    }
    return out;
}

auto icmp4_error(const ReplyAddresses& macs, const Ipv4Address& src,
                 std::span<const std::byte> original, std::uint8_t type, std::uint8_t code,
                 std::uint32_t rest) -> std::vector<std::byte> {
    const auto p = packet::parse(original);
    if (!p || p->family != packet::IpFamily::ipv4 || packet::is_icmp_error(*p)) {
        return {};
    }
    constexpr std::size_t head = packet::ipv4_min_header_size + packet::icmp_error_header_size;
    const auto quote = p->ip.first(std::min(p->ip.size(), max_icmp4_error_size - head));
    std::vector<std::byte> f(eth_size + head + quote.size());
    std::ranges::copy(macs.dst_mac, f.begin());
    std::ranges::copy(macs.src_mac, f.begin() + 6);
    put16(f, 12, neighbor::ethertype_ipv4);
    const std::span ipv4{f.data() + eth_size, f.size() - eth_size};
    ipv4[0] = std::byte{0x45};
    put16(ipv4, 2, static_cast<std::uint16_t>(ipv4.size()));
    ipv4[ipv4_ttl] = std::byte{reply_ttl};
    ipv4[ipv4_protocol] = std::byte{packet::ipproto_icmp};
    std::ranges::copy(src, ipv4.begin() + ipv4_src);
    std::ranges::copy(p->src4, ipv4.begin() + ipv4_dst);
    put16(ipv4, ipv4_checksum, checksum_of(ipv4.first(packet::ipv4_min_header_size)));
    const auto icmp = ipv4.subspan(packet::ipv4_min_header_size);
    icmp[0] = std::byte{type};
    icmp[1] = std::byte{code};
    put16(icmp, 4, static_cast<std::uint16_t>(rest >> 16U));
    put16(icmp, 6, static_cast<std::uint16_t>(rest & 0xFFFFU));
    std::ranges::copy(quote, icmp.begin() + packet::icmp_error_header_size);
    put16(icmp, icmp_checksum, checksum_of(icmp));
    return f;
}

auto icmp6_error(const ReplyAddresses& macs, const Ipv6Address& src,
                 std::span<const std::byte> original, std::uint8_t type, std::uint8_t code,
                 std::uint32_t rest) -> std::vector<std::byte> {
    const auto p = packet::parse(original);
    if (!p || p->family != packet::IpFamily::ipv6 || packet::is_icmp_error(*p)) {
        return {};
    }
    constexpr std::size_t head = packet::ipv6_header_size + packet::icmp_error_header_size;
    const auto quote = p->ip.first(std::min(p->ip.size(), max_icmp6_error_size - head));
    std::vector<std::byte> body(4 + quote.size());
    put16(body, 0, static_cast<std::uint16_t>(rest >> 16U));
    put16(body, 2, static_cast<std::uint16_t>(rest & 0xFFFFU));
    std::ranges::copy(quote, body.begin() + 4);
    return packet::build_icmpv6(macs.dst_mac, macs.src_mac, src, p->src6, type, code, body,
                                reply_ttl);
}

auto echo_reply(std::span<const std::byte> request) -> std::optional<std::vector<std::byte>> {
    const auto p = packet::parse(request);
    if (!p || p->fragment || !p->l4 || p->l4_data.size() < packet::icmp_header_size) {
        return std::nullopt;
    }
    MacAddress dst_mac{};
    MacAddress src_mac{};
    std::ranges::copy(request.first(6), src_mac.begin());  // reply from the request's destination
    std::ranges::copy(request.subspan(6, 6), dst_mac.begin());
    if (p->family == packet::IpFamily::ipv6) {
        if (p->protocol != packet::ipproto_icmpv6 ||
            p->l4->icmp_type != packet::icmpv6_echo_request) {
            return std::nullopt;
        }
        return packet::build_icmpv6(dst_mac, src_mac, p->dst6, p->src6, packet::icmpv6_echo_reply,
                                    0, p->l4_data.subspan(packet::icmp_header_size), reply_ttl);
    }
    if (p->protocol != packet::ipproto_icmp || p->l4->icmp_type != packet::icmp_echo_request) {
        return std::nullopt;
    }
    // A fresh IPv4 header without options, then the echo message with only
    // its type changed.
    const auto icmp = p->l4_data;
    std::vector<std::byte> f(eth_size + packet::ipv4_min_header_size + icmp.size());
    std::ranges::copy(dst_mac, f.begin());
    std::ranges::copy(src_mac, f.begin() + 6);
    put16(f, 12, neighbor::ethertype_ipv4);
    const std::span ipv4{f.data() + eth_size, f.size() - eth_size};
    ipv4[0] = std::byte{0x45};
    put16(ipv4, 2, static_cast<std::uint16_t>(ipv4.size()));
    ipv4[ipv4_ttl] = std::byte{reply_ttl};
    ipv4[ipv4_protocol] = std::byte{packet::ipproto_icmp};
    std::ranges::copy(p->dst4, ipv4.begin() + ipv4_src);
    std::ranges::copy(p->src4, ipv4.begin() + ipv4_dst);
    put16(ipv4, ipv4_checksum, checksum_of(ipv4.first(packet::ipv4_min_header_size)));
    const auto out = ipv4.subspan(packet::ipv4_min_header_size);
    std::ranges::copy(icmp, out.begin());
    const std::array old{out[0], out[1]};
    out[0] = std::byte{packet::icmp_echo_reply};
    adjust(out, icmp_checksum, old, std::array{out[0], out[1]});
    return f;
}

}  // namespace ak::oar::net::edge
