// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 5 (Requirements 4.3-4.5, 9):
// the edge's packet rewriting. Each translation is compared with the same
// packet built from scratch at the new address, so every incremental
// checksum update is checked against a whole computation.

#define BOOST_TEST_MODULE edge_rewrite_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "edge_packets.hpp"
#include "oar/net/edge/edge_rewrite.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/packet.hpp"
#include "test_support.hpp"

namespace edge = ak::oar::net::edge;
namespace pk = ak::oar::net::packet;
namespace ep = ak::test::edge;
using ak::test::unit_timeout_seconds;
using edge::Side;

namespace {

const auto priv = ep::ip4(10, 0, 1, 5);
const auto pub = ep::ip4(203, 0, 113, 9);
const auto remote = ep::ip4(198, 51, 100, 20);
const auto router = ep::ip4(192, 0, 2, 1);

auto frame(const ep::Ip4& src, const ep::Ip4& dst, std::uint8_t protocol, std::vector<std::byte> l4)
    -> std::vector<std::byte> {
    return ep::ethernet(ep::ipv4_packet(src, dst, protocol, std::move(l4)));
}

auto translated(std::vector<std::byte> f, Side side, const ep::Ip4& to) -> std::vector<std::byte> {
    BOOST_REQUIRE(edge::translate_ipv4(f, side, to));
    return f;
}

auto ip_of(const std::vector<std::byte>& f) -> std::span<const std::byte> {
    return std::span{f}.subspan(14);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(edge_rewrite, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(tcp_udp_icmp_echo_both_ways) {
    for (const auto proto : {pk::ipproto_tcp, pk::ipproto_udp, pk::ipproto_icmp}) {
        const auto l4 = proto == pk::ipproto_tcp   ? ep::tcp(40000, 443, 37)
                        : proto == pk::ipproto_udp ? ep::udp(40000, 53, 21)
                                                   : ep::icmp(8, 0, ep::udp(1, 2, 9));
        const auto out = frame(priv, remote, proto, l4);
        BOOST_TEST(ep::checksums_ok(out));
        // Outbound: source private -> public, exactly the packet sent from
        // the public address.
        BOOST_TEST((translated(out, Side::source, pub) == frame(pub, remote, proto, l4)));
        // Inbound: destination public -> private.
        BOOST_TEST((translated(frame(remote, pub, proto, l4), Side::destination, priv) ==
                    frame(remote, priv, proto, l4)));
    }
}

BOOST_AUTO_TEST_CASE(udp_zero_checksums) {
    // No checksum (zero) stays none.
    auto none = frame(priv, remote, pk::ipproto_udp, ep::udp(1000, 2000, 4));
    ep::put16(none, 14 + 20 + 6, 0);
    const auto t = translated(none, Side::source, pub);
    BOOST_TEST(ep::get16(t, 14 + 20 + 6) == 0U);
    BOOST_TEST(ep::checksums_ok(t));
    // A checksum that computes to zero at the new address goes out as
    // 0xFFFF: find a payload word that makes it so.
    for (unsigned w = 0; w <= 0xFFFFU; ++w) {
        auto u = ep::udp(1000, 2000, 2);
        ep::put16(u, 8, static_cast<std::uint16_t>(w));
        const auto at_pub = frame(pub, remote, pk::ipproto_udp, u);
        if (ep::get16(at_pub, 14 + 20 + 6) != 0xFFFF) {
            continue;
        }
        const auto r = translated(frame(priv, remote, pk::ipproto_udp, u), Side::source, pub);
        BOOST_TEST(ep::get16(r, 14 + 20 + 6) == 0xFFFFU);
        BOOST_TEST(ep::checksums_ok(r));
        return;
    }
    BOOST_FAIL("no payload word found");
}

BOOST_AUTO_TEST_CASE(bad_checksums_stay_bad) {
    auto f = frame(priv, remote, pk::ipproto_tcp, ep::tcp(1, 2, 10));
    auto good = frame(pub, remote, pk::ipproto_tcp, ep::tcp(1, 2, 10));
    const std::size_t c = 14 + 20 + 16;
    ep::put16(f, c, static_cast<std::uint16_t>(ep::get16(f, c) + 1));
    const auto t = translated(f, Side::source, pub);
    BOOST_TEST(!ep::checksums_ok(t));
    BOOST_TEST(ep::get16(t, c) != ep::get16(good, c));
}

// A guest's ICMP error about a packet that came in from outside quotes
// that packet as the guest saw it (destination private). Outbound, the
// edge must make it quote the packet as the sender sent it.
BOOST_AUTO_TEST_CASE(outbound_icmp_error_quotes) {
    for (const auto quoted_proto : {pk::ipproto_udp, pk::ipproto_tcp}) {
        const auto l4 =
            quoted_proto == pk::ipproto_udp ? ep::udp(5353, 40000, 30) : ep::tcp(443, 40000, 30);
        const auto as_sent = ep::ipv4_packet(remote, pub, quoted_proto, l4);
        const auto as_seen = ep::ipv4_packet(remote, priv, quoted_proto, l4);
        for (const std::size_t quote : {28UL, 40UL, as_sent.size()}) {
            const auto guest_error =
                frame(priv, remote, pk::ipproto_icmp, ep::icmp_error(3, 3, as_seen, quote));
            BOOST_TEST(ep::checksums_ok(guest_error));
            const auto expected =
                frame(pub, remote, pk::ipproto_icmp, ep::icmp_error(3, 3, as_sent, quote));
            BOOST_TEST_INFO("quote " << quote);
            BOOST_TEST((translated(guest_error, Side::source, pub) == expected));
        }
    }
}

// A router's "fragmentation needed" about a packet a guest sent through
// the edge quotes it with the public source; inbound the guest must see
// its own private source.
BOOST_AUTO_TEST_CASE(inbound_icmp_error_quotes) {
    const auto as_sent = ep::ipv4_packet(pub, remote, pk::ipproto_tcp, ep::tcp(40000, 443, 1400));
    const auto as_guest = ep::ipv4_packet(priv, remote, pk::ipproto_tcp, ep::tcp(40000, 443, 1400));
    const auto from_router =
        frame(router, pub, pk::ipproto_icmp, ep::icmp_error(3, 4, as_sent, 548));
    const auto expected =
        frame(router, priv, pk::ipproto_icmp, ep::icmp_error(3, 4, as_guest, 548));
    BOOST_TEST((translated(from_router, Side::destination, priv) == expected));
    // Time exceeded (traceroute) quoting UDP.
    const auto probe = ep::ipv4_packet(pub, remote, pk::ipproto_udp, ep::udp(40000, 33434, 12), 1);
    const auto probe_guest =
        ep::ipv4_packet(priv, remote, pk::ipproto_udp, ep::udp(40000, 33434, 12), 1);
    BOOST_TEST((translated(frame(router, pub, pk::ipproto_icmp, ep::icmp_error(11, 0, probe, 28)),
                           Side::destination, priv) ==
                frame(router, priv, pk::ipproto_icmp, ep::icmp_error(11, 0, probe_guest, 28))));
}

BOOST_AUTO_TEST_CASE(quote_not_naming_the_address_is_left) {
    const auto other =
        ep::ipv4_packet(remote, ep::ip4(10, 0, 9, 9), pk::ipproto_udp, ep::udp(1, 2, 4));
    const auto f = frame(priv, remote, pk::ipproto_icmp, ep::icmp_error(3, 3, other, 28));
    const auto t = translated(f, Side::source, pub);
    BOOST_TEST(ep::checksums_ok(t));
    BOOST_TEST(
        std::ranges::equal(std::span{t}.subspan(14 + 20 + 8), std::span{f}.subspan(14 + 20 + 8)));
}

BOOST_AUTO_TEST_CASE(fragments) {
    // A first fragment carries the datagram's L4 checksum: same delta.
    const auto l4 = ep::udp(1, 2, 100);
    auto first = ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4, 64, 0x2000));
    auto first_pub = ep::ethernet(ep::ipv4_packet(pub, remote, pk::ipproto_udp, l4, 64, 0x2000));
    BOOST_TEST((translated(first, Side::source, pub) == first_pub));
    // A later fragment has no L4 header: only the IP header changes.
    const auto later =
        ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4, 64, 0x0010, {}, false));
    const auto later_pub =
        ep::ethernet(ep::ipv4_packet(pub, remote, pk::ipproto_udp, l4, 64, 0x0010, {}, false));
    BOOST_TEST((translated(later, Side::source, pub) == later_pub));
}

BOOST_AUTO_TEST_CASE(refuses_what_is_not_ipv4) {
    std::vector<std::byte> junk(30, std::byte{0});
    BOOST_TEST(!edge::translate_ipv4(junk, Side::source, pub));
    auto truncated = frame(priv, remote, pk::ipproto_tcp, ep::tcp(1, 2));
    truncated.resize(30);
    const auto before = truncated;
    BOOST_TEST(!edge::translate_ipv4(truncated, Side::source, pub));
    BOOST_TEST((truncated == before));
}

BOOST_AUTO_TEST_CASE(hop_limits) {
    auto f = frame(remote, priv, pk::ipproto_tcp, ep::tcp(1, 2));
    BOOST_TEST(edge::decrement_hop_limit(f));
    BOOST_TEST(
        (f == ep::ethernet(ep::ipv4_packet(remote, priv, pk::ipproto_tcp, ep::tcp(1, 2), 63))));
    auto last = ep::ethernet(ep::ipv4_packet(remote, priv, pk::ipproto_tcp, ep::tcp(1, 2), 1));
    const auto before = last;
    BOOST_TEST(!edge::decrement_hop_limit(last));
    BOOST_TEST((last == before));
    // IPv6: no checksum to fix.
    const ak::oar::net::Ipv6Address a{std::byte{0x20}, std::byte{0x01}, std::byte{0x0d},
                                      std::byte{0xb8}};
    auto v6 = pk::build_ipv6_udp({}, {}, a, a, 1, 2, {});
    const auto hop = std::to_integer<int>(v6[14 + 7]);
    BOOST_TEST(edge::decrement_hop_limit(v6));
    BOOST_TEST(std::to_integer<int>(v6[14 + 7]) == hop - 1);
}

BOOST_AUTO_TEST_CASE(fragmentation) {
    const auto l4 = ep::udp(1, 2, 3000);
    const auto big = ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4));
    BOOST_TEST(edge::ip_size(big) == 3028U);
    BOOST_TEST(!edge::ipv4_dont_fragment(big));
    const auto parts = edge::fragment_ipv4(big, 1500);
    BOOST_REQUIRE(parts.size() == 3U);
    std::vector<std::byte> joined;
    std::size_t expect_offset = 0;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        const auto& f = parts[i];
        BOOST_TEST(ep::checksums_ok(f));
        BOOST_TEST(edge::ip_size(f) <= 1500U);
        const auto ip = ip_of(f);
        const auto flags = ep::get16(ip, 6);
        BOOST_TEST(((flags & 0x2000U) != 0) == (i + 1 < parts.size()));
        BOOST_TEST((flags & 0x1FFFU) * 8U == expect_offset);
        const auto payload = ip.subspan(20);
        if (i + 1 < parts.size()) {
            BOOST_TEST(payload.size() % 8 == 0U);
        }
        expect_offset += payload.size();
        joined.insert(joined.end(), payload.begin(), payload.end());
    }
    BOOST_TEST(std::ranges::equal(joined, std::span{big}.subspan(14 + 20)));

    // DF set, or already fitting: nothing.
    const auto df = ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4, 64, 0x4000));
    BOOST_TEST(edge::ipv4_dont_fragment(df));
    BOOST_TEST(edge::fragment_ipv4(df, 1500).empty());
    BOOST_TEST(edge::fragment_ipv4(big, 3028).empty());
    BOOST_TEST(edge::fragment_ipv4(big, 27).empty());  // no room for eight bytes

    // A fragment of a larger datagram stays "more fragments" throughout,
    // offsets continuing from its own.
    const auto middle = ep::ethernet(
        ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4, 64, 0x2000 | 100, {}, false));
    const auto pieces = edge::fragment_ipv4(middle, 1500);
    BOOST_REQUIRE(pieces.size() == 3U);
    BOOST_TEST((ep::get16(ip_of(pieces[2]), 6) & 0x2000U) != 0);
    BOOST_TEST((ep::get16(ip_of(pieces[0]), 6) & 0x1FFFU) == 100U);

    // Options: all in the first fragment, only copied ones later.
    const auto options = ak::test::bytes_of(0x01,                    // NOP
                                            0x07, 7, 4, 0, 0, 0, 0,  // record route (not copied)
                                            0x94, 4, 0, 0,           // router alert (copied)
                                            0x00, 0, 0, 0);          // end, padding
    const auto opt =
        ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4, 64, 0, options));
    const auto with = edge::fragment_ipv4(opt, 1500);
    BOOST_REQUIRE(with.size() == 3U);
    BOOST_TEST((std::to_integer<int>(ip_of(with[0])[0]) & 0x0F) == 9);
    BOOST_TEST((std::to_integer<int>(ip_of(with[1])[0]) & 0x0F) == 6);
    BOOST_TEST(std::to_integer<int>(ip_of(with[1])[20]) == 0x94);
    for (const auto& f : with) {
        BOOST_TEST(ep::checksums_ok(f));
    }
    // A first fragment never splits the L4 header (RFC 1858): a TCP header
    // with 32 bytes of options needs 56 bytes after a 20-byte IP header.
    auto long_tcp = ep::tcp(1, 2, 100);
    long_tcp[12] = std::byte{0xD0};  // 13 words
    const auto lt = ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_tcp, long_tcp));
    BOOST_TEST(edge::fragment_ipv4(lt, 68).empty());
    const auto lt_parts = edge::fragment_ipv4(lt, 76);
    BOOST_REQUIRE(!lt_parts.empty());
    BOOST_TEST(pk::parse(lt_parts[0]).has_value());
    // Malformed options: refused.
    const auto bad_options = ak::test::bytes_of(0x07, 40, 0, 0);
    const auto bad =
        ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4, 64, 0, bad_options));
    BOOST_TEST(edge::fragment_ipv4(bad, 1500).empty());

    // A fragment whose data would run past byte 65,535 of its datagram:
    // refused. At offset 8186 (65,488 bytes) the second 48-byte piece's
    // offset would be 8192, which wraps the 13-bit field to zero and sets
    // MF, so the piece read as a first fragment whose zero bytes are a bad
    // TCP header (found by fuzz_edge_rewrite).
    const auto tail = ep::ethernet(ep::ipv4_packet(
        priv, remote, pk::ipproto_tcp, std::vector<std::byte>(100), 64, 8186, {}, false));
    BOOST_TEST(edge::fragment_ipv4(tail, 68).empty());
    // The last offsets that still fit: data ending at byte 65,535 splits.
    const auto last = ep::ethernet(ep::ipv4_packet(
        priv, remote, pk::ipproto_tcp, std::vector<std::byte>(95), 64, 8180, {}, false));
    const auto last_parts = edge::fragment_ipv4(last, 68);
    BOOST_REQUIRE(last_parts.size() == 2U);
    for (const auto& f : last_parts) {
        BOOST_TEST(pk::parse(f).has_value());
    }
    BOOST_TEST(ep::get16(ip_of(last_parts[0]), 6) == (0x2000U | 8180U));
    BOOST_TEST(ep::get16(ip_of(last_parts[1]), 6) == 8186U);  // last: no MF
}

BOOST_AUTO_TEST_CASE(icmp_errors_built) {
    const auto big = ep::ethernet(
        ep::ipv4_packet(priv, remote, pk::ipproto_tcp, ep::tcp(1, 2, 3000), 64, 0x4000));
    const edge::ReplyAddresses macs{};
    const auto e =
        edge::icmp4_error(macs, router, big, 3, edge::icmp_code_fragmentation_needed, 1500);
    BOOST_REQUIRE(!e.empty());
    BOOST_TEST(ep::checksums_ok(e));
    BOOST_TEST(e.size() == 14 + edge::max_icmp4_error_size);
    const auto p = pk::parse(e);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST((p->src4 == router));
    BOOST_TEST((p->dst4 == priv));
    BOOST_TEST(ep::get16(p->l4_data, 6) == 1500U);  // next-hop MTU
    const auto q = pk::parse_quoted(*p);
    BOOST_REQUIRE(q.has_value());
    BOOST_TEST((q->src4 == priv));
    // Never about another ICMP error.
    BOOST_TEST(edge::icmp4_error(macs, router, e, 11, 0, 0).empty());
    // A short packet is quoted whole.
    const auto small = frame(priv, remote, pk::ipproto_udp, ep::udp(1, 2, 4));
    BOOST_TEST(edge::icmp4_error(macs, router, small, 11, 0, 0).size() == 14 + 28 + 32U);

    // IPv6 packet too big.
    ak::oar::net::Ipv6Address s6{};
    s6[0] = std::byte{0x20};
    s6[15] = std::byte{5};
    ak::oar::net::Ipv6Address d6{};
    d6[0] = std::byte{0x20};
    d6[15] = std::byte{6};
    ak::oar::net::Ipv6Address edge6{};
    edge6[0] = std::byte{0x20};
    edge6[15] = std::byte{1};
    const std::vector<std::byte> payload(2000, std::byte{7});
    const auto v6 = pk::build_ipv6_udp({}, {}, s6, d6, 1, 2, payload);
    const auto ptb = edge::icmp6_error(macs, edge6, v6, pk::icmpv6_packet_too_big, 0, 1500);
    BOOST_REQUIRE(!ptb.empty());
    BOOST_TEST(ptb.size() == 14 + edge::max_icmp6_error_size);
    const auto pp = pk::parse(ptb);
    BOOST_REQUIRE(pp.has_value());
    BOOST_TEST((pp->dst6 == s6));
    BOOST_TEST(ak::oar::net::neighbor::icmpv6_checksum(pp->src6, pp->dst6, pp->l4_data) == 0U);
    BOOST_TEST(ep::get16(pp->l4_data, 6) == 1500U);
}

BOOST_AUTO_TEST_CASE(echo_replies) {
    const auto req = frame(remote, pub, pk::ipproto_icmp,
                           ep::icmp(8, 0, ak::test::bytes_of(0, 7, 0, 1, 'h', 'i')));
    const auto reply = edge::echo_reply(req);
    BOOST_REQUIRE(reply.has_value());
    BOOST_TEST(ep::checksums_ok(*reply));
    // From the request's destination back to its source, MACs swapped, the
    // echo body unchanged with only the type turned to a reply.
    const auto rp = pk::parse(*reply);
    BOOST_REQUIRE(rp.has_value());
    BOOST_TEST((rp->src4 == pub));
    BOOST_TEST((rp->dst4 == remote));
    BOOST_TEST(std::ranges::equal(std::span{*reply}.first(6), std::span{req}.subspan(6, 6)));
    BOOST_TEST(std::ranges::equal(std::span{*reply}.subspan(6, 6), std::span{req}.first(6)));
    auto body = ep::icmp(0, 0, ak::test::bytes_of(0, 7, 0, 1, 'h', 'i'));
    ep::put16(body, 2, ep::l4_checksum(pub, remote, pk::ipproto_icmp, body));
    BOOST_TEST(std::ranges::equal(rp->l4_data, body));
    BOOST_TEST(!edge::echo_reply(*reply).has_value());  // not a request
    BOOST_TEST(!edge::echo_reply(frame(remote, pub, pk::ipproto_udp, ep::udp(1, 2))).has_value());

    ak::oar::net::Ipv6Address a{};
    a[0] = std::byte{0x20};
    a[15] = std::byte{1};
    ak::oar::net::Ipv6Address b{};
    b[0] = std::byte{0x20};
    b[15] = std::byte{2};
    const auto req6 = pk::build_icmpv6({}, {}, a, b, pk::icmpv6_echo_request, 0,
                                       ak::test::bytes_of(0, 9, 0, 2), 64);
    const auto reply6 = edge::echo_reply(req6);
    BOOST_REQUIRE(reply6.has_value());
    const auto r6 = pk::parse(*reply6);
    BOOST_REQUIRE(r6.has_value());
    BOOST_TEST((r6->src6 == b));
    BOOST_TEST((r6->dst6 == a));
    BOOST_TEST(r6->l4->icmp_type == pk::icmpv6_echo_reply);
    BOOST_TEST(ak::oar::net::neighbor::icmpv6_checksum(r6->src6, r6->dst6, r6->l4_data) == 0U);
}

// translate_ipv4_endpoint() (vpc-internet-gateways task 8): the NAT's
// address and port together, against packets built at the new endpoint.
namespace {

auto echo(std::uint8_t type, std::uint16_t id) -> std::vector<std::byte> {
    std::vector<std::byte> rest(4 + 11);
    ep::put16(rest, 0, id);
    ep::put16(rest, 2, 7);  // sequence
    for (std::size_t i = 4; i < rest.size(); ++i) {
        rest[i] = static_cast<std::byte>(i * 3);
    }
    return ep::icmp(type, 0, rest);
}

auto endpoint(std::vector<std::byte> f, Side side, const ep::Ip4& to, std::uint16_t port)
    -> std::vector<std::byte> {
    BOOST_REQUIRE(edge::translate_ipv4_endpoint(f, side, to, port));
    return f;
}

}  // namespace

BOOST_AUTO_TEST_CASE(endpoint_tcp_udp_echo_both_ways) {
    // Outbound: private source and port -> NAT address and port.
    BOOST_TEST(
        (endpoint(frame(priv, remote, pk::ipproto_tcp, ep::tcp(40000, 443, 37)), Side::source, pub,
                  5000) == frame(pub, remote, pk::ipproto_tcp, ep::tcp(5000, 443, 37))));
    BOOST_TEST((endpoint(frame(priv, remote, pk::ipproto_udp, ep::udp(40000, 53, 21)), Side::source,
                         pub, 1024) == frame(pub, remote, pk::ipproto_udp, ep::udp(1024, 53, 21))));
    BOOST_TEST((endpoint(frame(priv, remote, pk::ipproto_icmp, echo(8, 0x4242)), Side::source, pub,
                         2048) == frame(pub, remote, pk::ipproto_icmp, echo(8, 2048))));
    // Inbound: NAT address and port -> private.
    BOOST_TEST(
        (endpoint(frame(remote, pub, pk::ipproto_tcp, ep::tcp(443, 5000, 37)), Side::destination,
                  priv, 40000) == frame(remote, priv, pk::ipproto_tcp, ep::tcp(443, 40000, 37))));
    BOOST_TEST(
        (endpoint(frame(remote, pub, pk::ipproto_udp, ep::udp(53, 1024, 21)), Side::destination,
                  priv, 40000) == frame(remote, priv, pk::ipproto_udp, ep::udp(53, 40000, 21))));
    BOOST_TEST((endpoint(frame(remote, pub, pk::ipproto_icmp, echo(0, 2048)), Side::destination,
                         priv, 0x4242) == frame(remote, priv, pk::ipproto_icmp, echo(0, 0x4242))));
    // A UDP datagram without a checksum keeps none.
    auto none = frame(priv, remote, pk::ipproto_udp, ep::udp(40000, 53, 4));
    ep::put16(none, 14 + 20 + 6, 0);
    const auto t = endpoint(none, Side::source, pub, 3000);
    BOOST_TEST(ep::get16(t, 14 + 20 + 6) == 0U);
    BOOST_TEST(ep::get16(t, 14 + 20) == 3000U);
    BOOST_TEST(ep::checksums_ok(t));
}

BOOST_AUTO_TEST_CASE(endpoint_icmp_error_quotes) {
    // A router's error about a packet the NAT sent: the quote's source
    // address and port go back to the guest's.
    for (const auto proto : {pk::ipproto_udp, pk::ipproto_tcp}) {
        const auto l4_sent =
            proto == pk::ipproto_udp ? ep::udp(5000, 53, 30) : ep::tcp(5000, 443, 30);
        const auto l4_guest =
            proto == pk::ipproto_udp ? ep::udp(40000, 53, 30) : ep::tcp(40000, 443, 30);
        const auto as_sent = ep::ipv4_packet(pub, remote, proto, l4_sent);
        const auto as_guest = ep::ipv4_packet(priv, remote, proto, l4_guest);
        for (const std::size_t quote : {28UL, 48UL, as_sent.size()}) {
            BOOST_TEST_INFO("protocol " << int{proto} << " quote " << quote);
            BOOST_TEST((
                endpoint(frame(router, pub, pk::ipproto_icmp, ep::icmp_error(3, 4, as_sent, quote)),
                         Side::destination, priv, 40000) ==
                frame(router, priv, pk::ipproto_icmp, ep::icmp_error(3, 4, as_guest, quote))));
        }
    }
    // Quoting an echo request: its identifier.
    const auto ping_sent = ep::ipv4_packet(pub, remote, pk::ipproto_icmp, echo(8, 2048), 1);
    const auto ping_guest = ep::ipv4_packet(priv, remote, pk::ipproto_icmp, echo(8, 0x4242), 1);
    BOOST_TEST((endpoint(frame(router, pub, pk::ipproto_icmp, ep::icmp_error(11, 0, ping_sent, 28)),
                         Side::destination, priv, 0x4242) ==
                frame(router, priv, pk::ipproto_icmp, ep::icmp_error(11, 0, ping_guest, 28))));
    // A guest's error about a reply it received: the quote's destination.
    const auto reply_seen = ep::ipv4_packet(remote, priv, pk::ipproto_udp, ep::udp(53, 40000, 9));
    const auto reply_sent = ep::ipv4_packet(remote, pub, pk::ipproto_udp, ep::udp(53, 5000, 9));
    BOOST_TEST(
        (endpoint(frame(priv, remote, pk::ipproto_icmp, ep::icmp_error(3, 3, reply_seen, 28)),
                  Side::source, pub, 5000) ==
         frame(pub, remote, pk::ipproto_icmp, ep::icmp_error(3, 3, reply_sent, 28))));
}

BOOST_AUTO_TEST_CASE(endpoint_fragments) {
    const auto l4 = ep::udp(40000, 53, 100);
    const auto l4_nat = ep::udp(5000, 53, 100);
    // The first fragment carries the ports and the datagram's checksum.
    BOOST_TEST(
        (endpoint(ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4, 64, 0x2000)),
                  Side::source, pub, 5000) ==
         ep::ethernet(ep::ipv4_packet(pub, remote, pk::ipproto_udp, l4_nat, 64, 0x2000))));
    // A later fragment: the address alone.
    BOOST_TEST((
        endpoint(
            ep::ethernet(ep::ipv4_packet(priv, remote, pk::ipproto_udp, l4, 64, 0x0010, {}, false)),
            Side::source, pub, 5000) ==
        ep::ethernet(ep::ipv4_packet(pub, remote, pk::ipproto_udp, l4, 64, 0x0010, {}, false))));
    std::vector<std::byte> junk(30, std::byte{0});
    BOOST_TEST(!edge::translate_ipv4_endpoint(junk, Side::source, pub, 1));
}

BOOST_AUTO_TEST_SUITE_END()
