// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 16b: the AF_XDP underlay
// endpoint over a veth pair in a private network namespace, with a
// PacketSocketPort on the other end as the wire.
//
// Needs a build with libbpf (AK_HAS_XDP) and root; otherwise the cases
// pass with a message. CI's kernel-interop job runs it under sudo. The
// next hop is configured statically, so the cases run without IPv6 in
// the kernel; the rtnetlink path is exercised only as "no answer".

#define BOOST_TEST_MODULE xdp_endpoint_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

#include <poll.h>

#include "edge_packets.hpp"
#include "oar/net/edge/packet_socket_port.hpp"
#include "oar/net/xdp_endpoint.hpp"
#include "test_support.hpp"
#include "xdp_veth.hpp"

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace ep = ak::test::edge;
using ak::test::unit_timeout_seconds;
using ak::test::xdp::peer_if;
using ak::test::xdp::port_if;
using ak::test::xdp::veth;

namespace {

constexpr std::uint16_t geneve = 6081;

auto addr(std::uint8_t tail) -> net::Ipv6Address {  // fd5a:7700::<tail>
    net::Ipv6Address a{std::byte{0xFD}, std::byte{0x5A}, std::byte{0x77}, std::byte{0x00}};
    a[15] = std::byte{tail};
    return a;
}

const auto self = addr(1);
const auto peer = addr(2);
const auto stranger = addr(9);
const net::MacAddress peer_mac{std::byte{0x02}, std::byte{0xAB}, std::byte{0},
                               std::byte{0},    std::byte{0},    std::byte{2}};

auto config() -> net::XdpEndpointConfig {
    net::XdpEndpointConfig c;
    c.interface = port_if;
    c.frames = 256;
    c.vtep = self;
    c.source_port_base = 50000;
    c.source_ports = 16;
    c.static_neighbors = {{peer, peer_mac}};
    return c;
}

auto open_peer() -> std::unique_ptr<edge::PacketSocketPort> {
    edge::PacketSocketConfig c;
    c.interface = peer_if;
    c.block_size = 1U << 16U;
    c.block_count = 4;
    c.tx_frames = 64;
    auto p = edge::PacketSocketPort::create(c);
    BOOST_TEST_REQUIRE(p.has_value());
    return std::move(*p);
}

auto sum16(std::span<const std::byte> d, std::uint32_t sum) -> std::uint32_t {
    for (std::size_t i = 0; i + 1 < d.size(); i += 2) {
        sum += ep::get16(d, i);
    }
    if (d.size() % 2 != 0) {
        sum += std::to_integer<std::uint32_t>(d.back()) << 8U;
    }
    return sum;
}

// The UDP checksum a sender puts in, over the pseudo-header.
auto udp_checksum(std::span<const std::byte> ip, std::span<const std::byte> udp) -> std::uint16_t {
    std::uint32_t s = sum16(ip.subspan(8, 32), 0);
    s += static_cast<std::uint32_t>(udp.size()) + 17;
    s = sum16(udp, s);
    while ((s >> 16U) != 0) {
        s = (s & 0xFFFFU) + (s >> 16U);
    }
    const auto c = static_cast<std::uint16_t>(~s & 0xFFFFU);
    return c == 0 ? 0xFFFF : c;
}

// An IPv6/UDP frame from `src` to `dst`, checksum right unless `bad`.
auto datagram(const net::Ipv6Address& src, const net::Ipv6Address& dst, std::uint16_t dport,
              std::vector<std::byte> payload, bool bad = false) -> std::vector<std::byte> {
    std::vector<std::byte> ip(40);
    ip[0] = std::byte{0x60};
    ep::put16(ip, 4, static_cast<std::uint16_t>(8 + payload.size()));
    ip[6] = std::byte{17};
    ip[7] = std::byte{64};
    std::ranges::copy(src, ip.begin() + 8);
    std::ranges::copy(dst, ip.begin() + 24);
    auto udp = ep::udp(40001, dport, 0);
    udp.insert(udp.end(), payload.begin(), payload.end());
    ep::put16(udp, 4, static_cast<std::uint16_t>(udp.size()));
    ep::put16(udp, 6, static_cast<std::uint16_t>(udp_checksum(ip, udp) ^ (bad ? 1U : 0U)));
    ip.insert(ip.end(), udp.begin(), udp.end());
    return ep::ethernet(ip, 0x86DD);
}

auto receive_one(net::XdpEndpoint& e, std::span<std::byte> buffer, std::chrono::milliseconds wait)
    -> std::optional<net::Datagram> {
    const auto deadline = std::chrono::steady_clock::now() + wait;
    while (std::chrono::steady_clock::now() < deadline) {
        pollfd p{.fd = e.poll_fd(), .events = POLLIN, .revents = 0};
        static_cast<void>(::poll(&p, 1, 20));
        if (auto d = e.receive(buffer)) {
            return d;
        }
    }
    return std::nullopt;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(xdp_endpoint, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(bad_configuration_is_refused) {
    auto c = config();
    c.source_port_base = 0;
    BOOST_TEST(!net::XdpEndpoint::create(c, nullptr).has_value());
    c = config();
    c.interface = "ak-no-such-if";
    BOOST_TEST(!net::XdpEndpoint::create(c, nullptr).has_value());
}

BOOST_AUTO_TEST_CASE(datagrams_go_out_framed) {
    if (!veth()) {
        return;
    }
    auto e = net::XdpEndpoint::create(config(), nullptr);
    BOOST_TEST_REQUIRE(e.has_value(), (e ? "" : e.error()));
    auto wire = open_peer();
    const std::vector<std::byte> payload(301, std::byte{0x5C});
    BOOST_TEST((*e)->send_to(peer, geneve, 35, payload));
    (*e)->flush();

    std::optional<std::vector<std::byte>> got;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{3};
    while (!got && std::chrono::steady_clock::now() < deadline) {
        pollfd p{.fd = wire->poll_fd(), .events = POLLIN, .revents = 0};
        static_cast<void>(::poll(&p, 1, 20));
        wire->receive(16, [&](std::span<std::byte> f) {
            if (f.size() > 14 && ep::get16(f, 12) == 0x86DD) {
                got.emplace(f.begin(), f.end());
            }
        });
    }
    BOOST_TEST_REQUIRE(got.has_value());
    const auto& f = *got;
    BOOST_TEST_REQUIRE(f.size() == 14 + 40 + 8 + payload.size());
    BOOST_TEST((std::equal(peer_mac.begin(), peer_mac.end(), f.begin())));
    const auto& own = (*e)->socket().mac();
    BOOST_TEST((std::equal(own.begin(), own.end(), f.begin() + 6)));
    const auto ip = std::span{f}.subspan(14);
    BOOST_TEST((std::to_integer<int>(ip[0]) >> 4) == 6);
    BOOST_TEST(ep::get16(ip, 2) == 35);  // the flow's label
    BOOST_TEST(std::to_integer<int>(ip[6]) == 17);
    BOOST_TEST((std::equal(self.begin(), self.end(), ip.begin() + 8)));
    BOOST_TEST((std::equal(peer.begin(), peer.end(), ip.begin() + 24)));
    const auto udp = ip.subspan(40);
    BOOST_TEST(ep::get16(udp, 0) == 50000 + (35 % 16));  // the flow's source port
    BOOST_TEST(ep::get16(udp, 2) == geneve);
    BOOST_TEST(ep::get16(udp, 4) == 8 + payload.size());
    std::vector<std::byte> zeroed{udp.begin(), udp.end()};
    ep::put16(zeroed, 6, 0);
    BOOST_TEST(ep::get16(udp, 6) == udp_checksum(ip, zeroed));
    BOOST_TEST((std::equal(payload.begin(), payload.end(), udp.begin() + 8)));
    BOOST_TEST((*e)->counters().tx_xdp == 1U);

    // Over the MTU: refused, as IPV6_DONTFRAG would.
    BOOST_TEST(!(*e)->send_to(peer, geneve, 1, std::vector<std::byte>(1500)));
    BOOST_TEST((*e)->counters().tx_too_big == 1U);
    // No neighbor and no fallback: dropped, counted. The kernel was asked.
    BOOST_TEST(!(*e)->send_to(stranger, geneve, 1, payload));
    BOOST_TEST((*e)->counters().tx_failed == 1U);
    BOOST_TEST((*e)->counters().neighbor_lookups == 1U);
    // Asked again only after the TTL.
    BOOST_TEST(!(*e)->send_to(stranger, geneve, 1, payload));
    BOOST_TEST((*e)->counters().neighbor_lookups == 1U);
}

BOOST_AUTO_TEST_CASE(only_good_datagrams_for_the_vtep_come_in) {
    if (!veth()) {
        return;
    }
    auto e = net::XdpEndpoint::create(config(), nullptr);
    BOOST_TEST_REQUIRE(e.has_value(), (e ? "" : e.error()));
    auto wire = open_peer();
    std::vector<std::byte> buffer(2048);

    // Not ours: another port, another address. The kernel keeps them.
    BOOST_TEST(wire->send(datagram(peer, self, 4789, {std::byte{1}})));
    BOOST_TEST(wire->send(datagram(peer, stranger, geneve, {std::byte{2}})));
    // Ours but broken: a wrong checksum.
    BOOST_TEST(wire->send(datagram(peer, self, geneve, {std::byte{3}}, true)));
    // Ours and good.
    const std::vector<std::byte> payload(77, std::byte{0x42});
    BOOST_TEST(wire->send(datagram(peer, self, geneve, payload)));
    wire->flush();

    const auto d = receive_one(**e, buffer, std::chrono::seconds{3});
    BOOST_TEST_REQUIRE(d.has_value());
    BOOST_TEST(d->size == payload.size());
    BOOST_TEST(!d->truncated);
    BOOST_TEST((d->source == peer));
    BOOST_TEST(d->source_port == 40001);
    BOOST_TEST((std::equal(payload.begin(), payload.end(), buffer.begin())));
    BOOST_TEST(!receive_one(**e, buffer, std::chrono::milliseconds{200}).has_value());
    BOOST_TEST((*e)->counters().rx_xdp == 1U);
    BOOST_TEST((*e)->counters().rx_checksum == 1U);

    // A datagram larger than the caller's buffer is marked truncated.
    BOOST_TEST(wire->send(datagram(peer, self, geneve, std::vector<std::byte>(600))));
    wire->flush();
    const auto big = receive_one(**e, std::span{buffer}.first(100), std::chrono::seconds{3});
    BOOST_TEST_REQUIRE(big.has_value());
    BOOST_TEST(big->truncated);
}

BOOST_AUTO_TEST_SUITE_END()
