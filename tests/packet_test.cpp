// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/oar-net-data-plane/ Requirement 11.2 (task 15): the L3/L4
// parser every guest IP frame goes through.

#define BOOST_TEST_MODULE packet_test
#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <deque>
#include <span>
#include <vector>

#include "common/wire.hpp"
#include "net_frames.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/packet.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace pk = ak::oar::net::packet;
namespace fr = ak::test::frames;
using ak::test::unit_timeout_seconds;
using pk::PacketError;

namespace {

constexpr std::size_t ethernet_header_size = 14;
constexpr std::size_t ip_version_index = ethernet_header_size;
constexpr std::size_t ipv4_total_length_index = ethernet_header_size + 2;
constexpr std::uint16_t more_fragments = 0x2000;
constexpr std::uint16_t dns_port = 53;
constexpr std::uint16_t client_port = 40000;
constexpr std::uint16_t https_port = 443;
constexpr std::uint8_t icmp_echo_request = 8;
constexpr std::uint8_t icmpv6_echo_request = 128;
constexpr std::uint16_t ethertype_vlan = 0x8100;

const net::MacAddress mac_a{std::byte{2}, std::byte{0}, std::byte{0},
                            std::byte{0}, std::byte{0}, std::byte{1}};
const net::MacAddress mac_b{std::byte{2}, std::byte{0}, std::byte{0},
                            std::byte{0}, std::byte{0}, std::byte{2}};
const pk::Ipv4Address ip4_a{std::byte{10}, std::byte{0}, std::byte{0}, std::byte{1}};
const pk::Ipv4Address ip4_b{std::byte{10}, std::byte{0}, std::byte{0}, std::byte{2}};

auto ip6(std::uint8_t last) -> net::Ipv6Address {
    net::Ipv6Address a{};
    a[0] = std::byte{0xfd};
    a[15] = std::byte{last};
    return a;
}

auto bytes(std::size_t n, std::uint8_t fill = 0x5a) -> std::vector<std::byte> {
    return std::vector<std::byte>(n, std::byte{fill});
}

// An IPv6 extension header of `units` 8-byte units (hop-by-hop, routing,
// destination options) followed by `next`.
auto extension(std::uint8_t next, std::uint8_t units = 0) -> std::vector<std::byte> {
    std::vector<std::byte> h((std::size_t{units} + 1) * 8, std::byte{0});
    h[0] = std::byte{next};
    h[1] = std::byte{units};
    return h;
}

auto fragment_header(std::uint8_t next, std::uint16_t offset_units, bool more)
    -> std::vector<std::byte> {
    std::vector<std::byte> h;
    ak::wire::Writer w{h};
    w.u8(next);
    w.u8(0);
    w.be16(static_cast<std::uint16_t>((unsigned{offset_units} << 3U) | (more ? 1U : 0U)));
    w.be32(0x1234);
    return h;
}

auto concat(std::initializer_list<std::vector<std::byte>> parts) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (const auto& p : parts) {
        out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(ipv4)

BOOST_AUTO_TEST_CASE(udp_fields, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto f = fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp,
                            fr::udp(client_port, dns_port, bytes(12)));
    const auto p = pk::parse(f);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST((p->family == pk::IpFamily::ipv4));
    BOOST_TEST((p->src4 == ip4_a));
    BOOST_TEST((p->dst4 == ip4_b));
    BOOST_TEST(p->protocol == pk::ipproto_udp);
    BOOST_TEST(p->hop_limit == fr::default_ttl);
    BOOST_TEST(!p->fragment);
    BOOST_TEST(p->first_fragment);
    BOOST_REQUIRE(p->l4.has_value());
    BOOST_TEST(p->l4->src_port == client_port);
    BOOST_TEST(p->l4->dst_port == dns_port);
    BOOST_TEST(p->payload.size() == 12);
    BOOST_TEST(p->l4_data.size() == pk::udp_header_size + 12);
    BOOST_TEST(p->ip.size() == f.size() - ethernet_header_size);
}

BOOST_AUTO_TEST_CASE(tcp_and_icmp, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto t = pk::parse(
        fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_tcp, fr::tcp(client_port, https_port)));
    BOOST_REQUIRE(t.has_value());
    BOOST_REQUIRE(t->l4.has_value());
    BOOST_TEST(t->l4->dst_port == https_port);
    BOOST_TEST(t->l4->tcp_flags == pk::tcp_syn);
    BOOST_TEST(t->payload.empty());

    const auto fin =
        pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_tcp,
                           fr::tcp(client_port, https_port, {}, pk::tcp_fin | pk::tcp_ack)));
    BOOST_REQUIRE(fin.has_value());
    BOOST_REQUIRE(fin->l4.has_value());
    BOOST_TEST(fin->l4->tcp_flags == (pk::tcp_fin | pk::tcp_ack));

    std::vector<std::byte> echo{std::byte{icmp_echo_request},
                                std::byte{0},
                                std::byte{0},
                                std::byte{0},
                                std::byte{0},
                                std::byte{1}};
    const auto i = pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp, echo));
    BOOST_REQUIRE(i.has_value());
    BOOST_REQUIRE(i->l4.has_value());
    BOOST_TEST(i->l4->icmp_type == icmp_echo_request);
    BOOST_TEST(i->l4->icmp_id == 1U);  // bytes 4-5
    BOOST_TEST(i->payload.size() == 2);
    const auto bare = pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                                         std::span{echo}.first(pk::icmp_header_size)));
    BOOST_REQUIRE(bare.has_value());
    BOOST_REQUIRE(bare->l4.has_value());
    BOOST_TEST(bare->l4->icmp_id == 0U);  // too short for an identifier

    const std::vector<std::byte> full_echo{std::byte{icmp_echo_request},
                                           std::byte{0},
                                           std::byte{0},
                                           std::byte{0},
                                           std::byte{0x12},
                                           std::byte{0x34},
                                           std::byte{0},
                                           std::byte{1}};
    const auto e = pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp, full_echo));
    BOOST_REQUIRE(e.has_value());
    BOOST_REQUIRE(e->l4.has_value());
    BOOST_TEST(e->l4->icmp_id == 0x1234U);
}

BOOST_AUTO_TEST_CASE(padding_ignored, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto f = fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp,
                      fr::udp(client_port, dns_port, bytes(0)));
    const std::size_t ip_size = f.size() - ethernet_header_size;
    f.resize(60, std::byte{0});  // minimum Ethernet frame
    const auto p = pk::parse(f);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST(p->ip.size() == ip_size);
    BOOST_TEST(p->payload.empty());
}

BOOST_AUTO_TEST_CASE(unknown_protocol_has_no_l4, *boost::unit_test::timeout(unit_timeout_seconds)) {
    constexpr std::uint8_t ipproto_sctp = 132;
    const auto p = pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, ipproto_sctp, bytes(3)));
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST(p->protocol == ipproto_sctp);
    BOOST_TEST(!p->l4.has_value());
}

BOOST_AUTO_TEST_CASE(header_errors, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto good = fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp,
                               fr::udp(client_port, dns_port, bytes(4)));

    BOOST_TEST((pk::parse(std::span{good}.first(ethernet_header_size + 19)).error() ==
                PacketError::truncated));

    auto f = good;
    f[ip_version_index] = std::byte{0x65};
    BOOST_TEST((pk::parse(f).error() == PacketError::bad_version));

    f = good;
    f[ip_version_index] = std::byte{0x44};  // IHL 4
    BOOST_TEST((pk::parse(f).error() == PacketError::bad_header_length));

    f = good;
    f[ip_version_index] = std::byte{0x4f};  // IHL 15 = 60 bytes > total length 32
    BOOST_TEST((pk::parse(f).error() == PacketError::bad_header_length));

    f = good;
    f[ipv4_total_length_index + 1] = static_cast<std::byte>(f.size());  // past the frame
    BOOST_TEST((pk::parse(f).error() == PacketError::bad_total_length));
}

BOOST_AUTO_TEST_CASE(l4_errors, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto u = fr::udp(client_port, dns_port, bytes(4));
    u[5] = std::byte{13};  // UDP length past the IP payload
    BOOST_TEST((pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp, u)).error() ==
                PacketError::bad_l4_header));
    u[5] = std::byte{7};  // shorter than its own header
    BOOST_TEST((pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp, u)).error() ==
                PacketError::bad_l4_header));
    u[5] = std::byte{10};  // shorter than the IP payload: the rest is ignored
    const auto p = pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp, u));
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST(p->payload.size() == 2);

    auto t = fr::tcp(client_port, https_port);
    t[12] = std::byte{0x40};  // data offset 4
    BOOST_TEST((pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_tcp, t)).error() ==
                PacketError::bad_l4_header));
    t[12] = std::byte{0x60};  // 24 bytes, only 20 present
    BOOST_TEST((pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_tcp, t)).error() ==
                PacketError::bad_l4_header));

    BOOST_TEST(
        (pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp, bytes(7))).error() ==
         PacketError::truncated));
}

BOOST_AUTO_TEST_CASE(fragments, *boost::unit_test::timeout(unit_timeout_seconds)) {
    // First fragment: L4 present; the UDP length may exceed this fragment.
    auto u = fr::udp(client_port, dns_port, bytes(8));
    u[5] = std::byte{200};
    const auto first =
        pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp, u, more_fragments, 0xBEEF));
    BOOST_REQUIRE(first.has_value());
    BOOST_TEST(first->fragment);
    BOOST_TEST(first->first_fragment);
    BOOST_TEST(first->fragment_id == 0xBEEFU);
    BOOST_TEST(first->fragment_offset == 0U);
    BOOST_REQUIRE(first->l4.has_value());
    BOOST_TEST(first->l4->dst_port == dns_port);

    // A later fragment carries no L4 header, whatever its bytes say.
    const auto later = pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_tcp, bytes(3),
                                          static_cast<std::uint16_t>(185), 0xBEEF));
    BOOST_REQUIRE(later.has_value());
    BOOST_TEST(later->fragment);
    BOOST_TEST(!later->first_fragment);
    BOOST_TEST(later->fragment_id == 0xBEEFU);
    BOOST_TEST(later->fragment_offset == 185U);
    BOOST_TEST(!later->l4.has_value());

    // An unfragmented packet reports no identification, whatever it holds.
    const auto whole = pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_udp,
                                          fr::udp(client_port, dns_port, {}), 0x4000, 0xBEEF));
    BOOST_REQUIRE(whole.has_value());
    BOOST_TEST(whole->fragment_id == 0U);

    // A first fragment too short for its TCP header (RFC 1858).
    BOOST_TEST(
        (pk::parse(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_tcp, bytes(8), more_fragments))
             .error() == PacketError::tiny_fragment));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(ipv6)

BOOST_AUTO_TEST_CASE(udp_fields, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto f = fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_udp,
                            fr::udp(client_port, dns_port, bytes(5)), 1);
    const auto p = pk::parse(f);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST((p->family == pk::IpFamily::ipv6));
    BOOST_TEST((p->src6 == ip6(1)));
    BOOST_TEST((p->dst6 == ip6(2)));
    BOOST_TEST(p->hop_limit == 1);
    BOOST_TEST(p->protocol == pk::ipproto_udp);
    BOOST_REQUIRE(p->l4.has_value());
    BOOST_TEST(p->l4->dst_port == dns_port);
    BOOST_TEST(p->payload.size() == 5);
    BOOST_TEST(!p->fragment);
}

BOOST_AUTO_TEST_CASE(icmpv6, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto m = fr::icmpv6(ip6(1), ip6(2), icmpv6_echo_request, 0, bytes(4));
    const auto p = pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_icmpv6, m));
    BOOST_REQUIRE(p.has_value());
    BOOST_REQUIRE(p->l4.has_value());
    BOOST_TEST(p->l4->icmp_type == icmpv6_echo_request);
    // ICMP (v4) inside IPv6 is just a protocol number.
    const auto v4 = pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_icmp, m));
    BOOST_REQUIRE(v4.has_value());
    BOOST_TEST(!v4->l4.has_value());
}

BOOST_AUTO_TEST_CASE(extension_headers, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto payload =
        concat({extension(pk::ipproto_destination_options), extension(pk::ipproto_routing, 1),
                extension(pk::ipproto_udp), fr::udp(client_port, dns_port, bytes(2))});
    const auto p =
        pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_hop_by_hop, payload));
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST(p->protocol == pk::ipproto_udp);
    BOOST_REQUIRE(p->l4.has_value());
    BOOST_TEST(p->l4->dst_port == dns_port);
    BOOST_TEST(p->payload.size() == 2);

    // AH: length in 4-byte units, plus 2.
    std::vector<std::byte> ah(12, std::byte{0});
    ah[0] = std::byte{pk::ipproto_tcp};
    ah[1] = std::byte{1};
    const auto a = pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_ah,
                                      concat({ah, fr::tcp(client_port, https_port)})));
    BOOST_REQUIRE(a.has_value());
    BOOST_TEST(a->protocol == pk::ipproto_tcp);
    BOOST_REQUIRE(a->l4.has_value());

    // ESP and "no next header" end the walk.
    const auto esp = pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_esp, bytes(16)));
    BOOST_REQUIRE(esp.has_value());
    BOOST_TEST(esp->protocol == pk::ipproto_esp);
    BOOST_TEST(!esp->l4.has_value());
}

BOOST_AUTO_TEST_CASE(extension_errors, *boost::unit_test::timeout(unit_timeout_seconds)) {
    // Hop-by-hop after another header.
    const auto late_hbh = concat({extension(pk::ipproto_hop_by_hop), extension(pk::ipproto_udp),
                                  fr::udp(client_port, dns_port, bytes(0))});
    BOOST_TEST((
        pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_destination_options, late_hbh))
            .error() == PacketError::bad_extension_order));

    // Nine destination-options headers.
    std::vector<std::byte> chain;
    for (std::size_t i = 0; i < pk::max_extension_headers; ++i) {
        const auto h = extension(pk::ipproto_destination_options);
        chain.insert(chain.end(), h.begin(), h.end());
    }
    const auto last = extension(pk::ipproto_udp);
    chain.insert(chain.end(), last.begin(), last.end());
    const auto u = fr::udp(client_port, dns_port, bytes(0));
    chain.insert(chain.end(), u.begin(), u.end());
    BOOST_TEST(
        (pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_destination_options, chain))
             .error() == PacketError::too_many_extensions));

    // An extension header longer than the packet.
    // (a routing header claiming 32 bytes in a 16-byte payload)
    auto short_ext = extension(pk::ipproto_udp, 3);
    short_ext.resize(16);
    BOOST_TEST((
        pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_routing, short_ext)).error() ==
        PacketError::truncated));
    const auto f = fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_routing,
                            std::vector<std::byte>{std::byte{pk::ipproto_udp}, std::byte{3}});
    BOOST_TEST((pk::parse(f).error() == PacketError::truncated));
}

BOOST_AUTO_TEST_CASE(fragments, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto first = pk::parse(fr::ipv6(
        mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_fragment,
        concat({fragment_header(pk::ipproto_udp, 0, true), fr::udp(client_port, dns_port, {})})));
    BOOST_REQUIRE(first.has_value());
    BOOST_TEST(first->fragment);
    BOOST_TEST(first->first_fragment);
    BOOST_TEST(first->fragment_id == 0x1234U);
    BOOST_TEST(first->fragment_offset == 0U);
    BOOST_REQUIRE(first->l4.has_value());

    const auto later =
        pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_fragment,
                           concat({fragment_header(pk::ipproto_tcp, 100, false), bytes(3)})));
    BOOST_REQUIRE(later.has_value());
    BOOST_TEST(later->fragment);
    BOOST_TEST(!later->first_fragment);
    BOOST_TEST(later->fragment_id == 0x1234U);
    BOOST_TEST(later->fragment_offset == 100U);
    BOOST_TEST(later->protocol == pk::ipproto_tcp);
    BOOST_TEST(!later->l4.has_value());

    BOOST_TEST((pk::parse(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_fragment,
                                   concat({fragment_header(pk::ipproto_tcp, 0, true), bytes(8)})))
                    .error() == PacketError::tiny_fragment));
}

BOOST_AUTO_TEST_CASE(header_errors, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto good = fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_udp,
                               fr::udp(client_port, dns_port, bytes(4)));
    BOOST_TEST((pk::parse(std::span{good}.first(ethernet_header_size + 39)).error() ==
                PacketError::truncated));
    auto f = good;
    f[ip_version_index] = std::byte{0x40};
    BOOST_TEST((pk::parse(f).error() == PacketError::bad_version));
    // Payload length past the frame.
    BOOST_TEST(
        (pk::parse(std::span{good}.first(good.size() - 1)).error() == PacketError::truncated));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(other)

BOOST_AUTO_TEST_CASE(not_ip, *boost::unit_test::timeout(unit_timeout_seconds)) {
    for (const std::uint16_t type :
         {net::neighbor::ethertype_arp, ethertype_vlan, std::uint16_t{0x88B5}}) {
        std::vector<std::byte> f;
        ak::wire::Writer w{f};
        fr::ethernet(w, mac_b, mac_a, type);
        f.resize(64, std::byte{0x45});
        BOOST_TEST((pk::parse(f).error() == PacketError::not_ip));
        BOOST_TEST(pk::ethertype(f) == type);
    }
    BOOST_TEST((pk::parse(bytes(13)).error() == PacketError::truncated));
    BOOST_TEST(pk::ethertype(bytes(13)) == 0);
}

BOOST_AUTO_TEST_CASE(address_classes, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(pk::is_ipv4_multicast({std::byte{224}, std::byte{0}, std::byte{0}, std::byte{1}}));
    BOOST_TEST(pk::is_ipv4_multicast({std::byte{239}, std::byte{255}, std::byte{0}, std::byte{1}}));
    BOOST_TEST(!pk::is_ipv4_multicast({std::byte{240}, std::byte{0}, std::byte{0}, std::byte{1}}));
    BOOST_TEST(!pk::is_ipv4_multicast(ip4_a));
    net::Ipv6Address a{};
    BOOST_TEST(pk::is_unspecified(a));
    a[0] = std::byte{0xfe};
    a[1] = std::byte{0x80};
    BOOST_TEST(pk::is_ipv6_link_local(a));
    a[1] = std::byte{0xbf};
    BOOST_TEST(pk::is_ipv6_link_local(a));
    a[1] = std::byte{0xc0};  // fec0::/10, old site-local
    BOOST_TEST(!pk::is_ipv6_link_local(a));
    a[0] = std::byte{0xff};
    BOOST_TEST(pk::is_ipv6_multicast(a));
    BOOST_TEST(!pk::is_unspecified(a));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(quoted)

namespace {

// An ICMP error message body: type, code, zero checksum, four bytes of
// `rest` (unused, MTU, pointer), then the quoted bytes.
auto icmp_error(std::uint8_t type, std::uint8_t code, std::span<const std::byte> quoted,
                std::uint32_t rest = 0) -> std::vector<std::byte> {
    std::vector<std::byte> m;
    ak::wire::Writer w{m};
    w.u8(type);
    w.u8(code);
    w.be16(0);
    w.be32(rest);
    w.bytes(quoted);
    return m;
}

// Keeps a frame alive to the end of the test run: a parsed packet and its
// quote are views into it.
auto kept(std::vector<std::byte> frame) -> std::span<const std::byte> {
    static std::deque<std::vector<std::byte>> frames;
    return frames.emplace_back(std::move(frame));
}

// The IP packet inside an Ethernet frame (what an error quotes).
auto ip_of(const std::vector<std::byte>& frame) -> std::vector<std::byte> {
    return {frame.begin() + static_cast<std::ptrdiff_t>(ethernet_header_size), frame.end()};
}

}  // namespace

BOOST_AUTO_TEST_CASE(ipv4_unreachable_quotes_udp,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    // b sent a UDP datagram to a; a router answers b with port unreachable.
    const auto sent = ip_of(fr::ipv4(mac_a, mac_b, ip4_b, ip4_a, pk::ipproto_udp,
                                     fr::udp(client_port, dns_port, bytes(100))));
    const auto quote = std::span{sent}.first(pk::ipv4_min_header_size + pk::quoted_l4_size);
    const auto err =
        pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                                icmp_error(pk::icmp_destination_unreachable, 3, quote))));
    BOOST_REQUIRE(err.has_value());
    BOOST_TEST(pk::is_icmp_error(*err));
    const auto q = pk::parse_quoted(*err);
    BOOST_REQUIRE(q.has_value());
    BOOST_TEST((q->family == pk::IpFamily::ipv4));
    BOOST_TEST((q->src4 == ip4_b));
    BOOST_TEST((q->dst4 == ip4_a));
    BOOST_TEST(q->protocol == pk::ipproto_udp);
    BOOST_REQUIRE(q->l4.has_value());
    BOOST_TEST(q->l4->src_port == client_port);
    BOOST_TEST(q->l4->dst_port == dns_port);
    // The quote stops where the error does, not where the datagram did.
    BOOST_TEST(q->ip.size() == quote.size());
    BOOST_TEST(q->ip.data() + q->ip.size() == err->ip.data() + err->ip.size());
}

BOOST_AUTO_TEST_CASE(ipv4_quotes_tcp_and_echo, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto sent = ip_of(
        fr::ipv4(mac_a, mac_b, ip4_b, ip4_a, pk::ipproto_tcp, fr::tcp(client_port, https_port)));
    const auto err = pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                                             icmp_error(pk::icmp_time_exceeded, 0, sent))));
    BOOST_REQUIRE(err.has_value());
    const auto q = pk::parse_quoted(*err);
    BOOST_REQUIRE(q.has_value());
    BOOST_REQUIRE(q->l4.has_value());
    BOOST_TEST(q->l4->dst_port == https_port);
    BOOST_TEST(q->l4->tcp_flags == 0);  // quoted headers never report flags
    BOOST_TEST(q->payload.empty());

    const std::vector<std::byte> echo{std::byte{pk::icmp_echo_request},
                                      std::byte{0},
                                      std::byte{0},
                                      std::byte{0},
                                      std::byte{0xAB},
                                      std::byte{0xCD},
                                      std::byte{0},
                                      std::byte{7}};
    const auto ping = ip_of(fr::ipv4(mac_a, mac_b, ip4_b, ip4_a, pk::ipproto_icmp, echo));
    const auto err2 =
        pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                                icmp_error(pk::icmp_destination_unreachable, 1, ping))));
    BOOST_REQUIRE(err2.has_value());
    const auto q2 = pk::parse_quoted(*err2);
    BOOST_REQUIRE(q2.has_value());
    BOOST_REQUIRE(q2->l4.has_value());
    BOOST_TEST(q2->l4->icmp_type == pk::icmp_echo_request);
    BOOST_TEST(q2->l4->icmp_id == 0xABCDU);
}

BOOST_AUTO_TEST_CASE(ipv6_packet_too_big, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto sent = ip_of(fr::ipv6(mac_a, mac_b, ip6(2), ip6(1), pk::ipproto_tcp,
                                     fr::tcp(client_port, https_port, bytes(1400))));
    const auto quote = std::span{sent}.first(1232);
    const auto err =
        pk::parse(kept(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_icmpv6,
                                icmp_error(pk::icmpv6_packet_too_big, 0, quote, 1280))));
    BOOST_REQUIRE(err.has_value());
    BOOST_TEST(pk::is_icmp_error(*err));
    const auto q = pk::parse_quoted(*err);
    BOOST_REQUIRE(q.has_value());
    BOOST_TEST((q->family == pk::IpFamily::ipv6));
    BOOST_TEST((q->src6 == ip6(2)));
    BOOST_TEST((q->dst6 == ip6(1)));
    BOOST_REQUIRE(q->l4.has_value());
    BOOST_TEST(q->l4->src_port == client_port);
    BOOST_TEST(q->ip.size() == quote.size());

    // A quoted fragment past the first has no L4 header, as parse() says.
    const auto frag = concat({fragment_header(pk::ipproto_udp, 3, false), bytes(8)});
    const auto sent2 = ip_of(fr::ipv6(mac_a, mac_b, ip6(2), ip6(1), pk::ipproto_fragment, frag));
    const auto err2 = pk::parse(kept(fr::ipv6(mac_b, mac_a, ip6(1), ip6(2), pk::ipproto_icmpv6,
                                              icmp_error(pk::icmpv6_time_exceeded, 1, sent2))));
    BOOST_REQUIRE(err2.has_value());
    const auto q2 = pk::parse_quoted(*err2);
    BOOST_REQUIRE(q2.has_value());
    BOOST_TEST(!q2->first_fragment);
    BOOST_TEST(q2->fragment_id == 0x1234U);
    BOOST_TEST(!q2->l4.has_value());
}

BOOST_AUTO_TEST_CASE(refusals, *boost::unit_test::timeout(unit_timeout_seconds)) {
    // Not an error: echo requests, TCP.
    const std::vector<std::byte> echo(8, std::byte{0});
    const auto ping = pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                                              icmp_error(pk::icmp_echo_request, 0, echo))));
    BOOST_REQUIRE(ping.has_value());
    BOOST_TEST(!pk::is_icmp_error(*ping));
    BOOST_TEST((pk::parse_quoted(*ping).error() == PacketError::not_icmp_error));
    const auto tcp =
        pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_tcp, fr::tcp(1, 2))));
    BOOST_REQUIRE(tcp.has_value());
    BOOST_TEST((pk::parse_quoted(*tcp).error() == PacketError::not_icmp_error));

    // ICMPv4 types are not ICMPv6 errors, and the reverse.
    const auto sent = ip_of(
        fr::ipv4(mac_a, mac_b, ip4_b, ip4_a, pk::ipproto_udp, fr::udp(client_port, dns_port, {})));
    const auto v6_type = pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                                                 icmp_error(pk::icmpv6_packet_too_big, 0, sent))));
    BOOST_REQUIRE(v6_type.has_value());
    BOOST_TEST(!pk::is_icmp_error(*v6_type));

    // An IPv4 error quoting IPv6 is refused.
    const auto six = ip_of(fr::ipv6(mac_a, mac_b, ip6(2), ip6(1), pk::ipproto_udp,
                                    fr::udp(client_port, dns_port, {})));
    const auto mixed =
        pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                                icmp_error(pk::icmp_destination_unreachable, 0, six))));
    BOOST_REQUIRE(mixed.has_value());
    BOOST_TEST((pk::parse_quoted(*mixed).error() == PacketError::bad_version));

    // Fewer than eight quoted L4 bytes.
    const auto short_quote = std::span{sent}.first(pk::ipv4_min_header_size + 4);
    const auto cut =
        pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                                icmp_error(pk::icmp_destination_unreachable, 0, short_quote))));
    BOOST_REQUIRE(cut.has_value());
    BOOST_TEST((pk::parse_quoted(*cut).error() == PacketError::truncated));

    // A quoted IP header cut inside itself.
    const auto header_cut = pk::parse(
        kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp,
                      icmp_error(pk::icmp_destination_unreachable, 0, std::span{sent}.first(12)))));
    BOOST_REQUIRE(header_cut.has_value());
    BOOST_TEST((pk::parse_quoted(*header_cut).error() == PacketError::truncated));

    // The error's own header cut short (four bytes of ICMP only).
    const std::vector<std::byte> four{std::byte{pk::icmp_destination_unreachable}, std::byte{0},
                                      std::byte{0}, std::byte{0}};
    const auto bare = pk::parse(kept(fr::ipv4(mac_b, mac_a, ip4_a, ip4_b, pk::ipproto_icmp, four)));
    BOOST_REQUIRE(bare.has_value());
    BOOST_TEST((pk::parse_quoted(*bare).error() == PacketError::truncated));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(builders)

namespace {

// The one's-complement sum over `data` plus `seed`, folded; 0xFFFF (i.e. a
// sum of zero after inversion) means a correct checksum is inside.
auto ones_sum(std::uint32_t seed, std::span<const std::byte> data) -> std::uint16_t {
    std::uint32_t sum = seed;
    for (std::size_t i = 0; i + 1 < data.size(); i += 2) {
        sum += (std::to_integer<std::uint32_t>(data[i]) << 8U) |
               std::to_integer<std::uint32_t>(data[i + 1]);
    }
    if (data.size() % 2 != 0) {
        sum += std::to_integer<std::uint32_t>(data.back()) << 8U;
    }
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(sum);
}

auto pseudo(std::span<const std::byte> src, std::span<const std::byte> dst, std::uint8_t protocol,
            std::size_t length) -> std::uint32_t {
    std::uint32_t s = ones_sum(0, src);
    s += ones_sum(0, dst);
    s += protocol;
    s += static_cast<std::uint32_t>(length & 0xFFFFU) + static_cast<std::uint32_t>(length >> 16U);
    return s;
}

}  // namespace

BOOST_AUTO_TEST_CASE(ipv4_udp, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto f = pk::build_ipv4_udp(mac_b, mac_a, ip4_a, ip4_b, 67, 68, bytes(301));
    const auto p = pk::parse(f);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST((p->src4 == ip4_a));
    BOOST_TEST(p->l4->dst_port == 68);
    BOOST_TEST(p->payload.size() == 301);
    BOOST_TEST(ones_sum(0, p->ip.first(pk::ipv4_min_header_size)) == 0xFFFF);
    BOOST_TEST(ones_sum(pseudo(ip4_a, ip4_b, pk::ipproto_udp, p->l4_data.size()), p->l4_data) ==
               0xFFFF);
}

BOOST_AUTO_TEST_CASE(ipv6_udp_and_icmpv6, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto u = pk::build_ipv6_udp(mac_b, mac_a, ip6(1), ip6(2), 547, 546, bytes(7));
    const auto p = pk::parse(u);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST(p->hop_limit == pk::reply_hop_limit);
    BOOST_TEST(ones_sum(pseudo(ip6(1), ip6(2), pk::ipproto_udp, p->l4_data.size()), p->l4_data) ==
               0xFFFF);
    const auto i = pk::build_icmpv6(mac_b, mac_a, ip6(1), ip6(2), 134, 0, bytes(12), 255);
    const auto q = pk::parse(i);
    BOOST_REQUIRE(q.has_value());
    BOOST_TEST(q->hop_limit == 255);
    BOOST_TEST(q->l4->icmp_type == 134);
    BOOST_TEST(net::neighbor::icmpv6_checksum(ip6(1), ip6(2), q->l4_data) == 0);

    const auto e = pk::build_ethernet(mac_b, mac_a, q->ip);
    BOOST_TEST(pk::ethertype(e) == net::neighbor::ethertype_ipv6);
    BOOST_TEST(pk::parse(e).has_value());
}

// A checksum the "NIC" was to finish holds the folded pseudo-header sum;
// finishing it gives what a full computation gives, and a frame with a
// finished checksum, or one of any other value, is left alone.
BOOST_AUTO_TEST_CASE(partial_transport_checksums_are_finished) {
    for (auto f : {pk::build_ipv4_udp(mac_b, mac_a, ip4_a, ip4_b, 1000, 2000, bytes(301)),
                   pk::build_ipv6_udp(mac_b, mac_a, ip6(1), ip6(2), 1000, 2000, bytes(7))}) {
        const auto good = f;
        // Already right: filling changes nothing; finishing leaves it.
        BOOST_TEST(pk::fill_transport_checksum(f));
        BOOST_TEST(f == good);
        BOOST_TEST(!pk::finish_partial_checksum(f));

        // The partial value: the uncomplemented pseudo-header sum.
        const auto p = pk::parse(f);
        BOOST_TEST_REQUIRE(p.has_value());
        const auto at = static_cast<std::size_t>(p->l4_data.data() - f.data()) + 6;
        std::uint32_t sum = 0;
        const auto add = [&](std::span<const std::byte> d) {
            for (std::size_t i = 0; i + 1 < d.size(); i += 2) {
                sum += (std::to_integer<std::uint32_t>(d[i]) << 8U) |
                       std::to_integer<std::uint32_t>(d[i + 1]);
            }
        };
        if (p->family == pk::IpFamily::ipv4) {
            add(p->src4);
            add(p->dst4);
        } else {
            add(p->src6);
            add(p->dst6);
        }
        sum += pk::ipproto_udp + static_cast<std::uint32_t>(p->l4_data.size());
        while ((sum >> 16U) != 0) {
            sum = (sum & 0xFFFFU) + (sum >> 16U);
        }
        f[at] = static_cast<std::byte>(sum >> 8U);
        f[at + 1] = static_cast<std::byte>(sum & 0xFFU);
        BOOST_TEST(pk::finish_partial_checksum(f));
        BOOST_TEST(f == good);

        // Any other wrong value stays wrong.
        f[at] ^= std::byte{0x5A};
        const auto bad = f;
        BOOST_TEST(!pk::finish_partial_checksum(f));
        BOOST_TEST(f == bad);
    }
    // Not TCP or UDP: refused.
    auto e = pk::build_icmpv6(mac_b, mac_a, ip6(1), ip6(2), 128, 0, bytes(8), 64);
    BOOST_TEST(!pk::fill_transport_checksum(e));
}

BOOST_AUTO_TEST_SUITE_END()
