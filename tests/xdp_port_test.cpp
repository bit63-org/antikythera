// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 16: the AF_XDP outside port and
// its XDP program, over a veth pair in a private network namespace.
//
// Needs a build with libbpf (AK_HAS_XDP) and root (CAP_NET_ADMIN, CAP_BPF,
// CAP_SYS_ADMIN for the namespace); otherwise the cases pass with a
// message. CI's kernel-interop job runs it under sudo.

#define BOOST_TEST_MODULE xdp_port_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "edge_packets.hpp"
#include "oar/net/edge/packet_socket_port.hpp"
#include "oar/net/edge/xdp_port.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/xdp.hpp"
#include "test_support.hpp"
#include "xdp_veth.hpp"

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace ep = ak::test::edge;
using ak::test::unit_timeout_seconds;

namespace {

using ak::test::xdp::peer_if;
using ak::test::xdp::port_if;
using ak::test::xdp::veth;
const auto kernel4 = ep::ip4(10, 9, 0, 1);   // the netdev's own: passed
const auto role4 = ep::ip4(203, 0, 113, 5);  // anything else: redirected
const auto remote4 = ep::ip4(198, 51, 100, 20);

auto kernel6() -> net::Ipv6Address {  // fe80::1
    net::Ipv6Address a{std::byte{0xFE}, std::byte{0x80}};
    a[15] = std::byte{1};
    return a;
}

auto role6() -> net::Ipv6Address {  // 2001:db8::5
    net::Ipv6Address a{std::byte{0x20}, std::byte{0x01}, std::byte{0x0D}, std::byte{0xB8}};
    a[15] = std::byte{5};
    return a;
}

auto pass_list() -> net::XdpPassList {
    return {.ipv4 = {kernel4}, .ipv6 = {kernel6()}};
}

auto open_port(net::XdpMode mode = net::XdpMode::automatic, bool take_tagged = false)
    -> std::unique_ptr<edge::XdpPort> {
    edge::XdpPortConfig c;
    c.interface = port_if;
    c.mode = mode;
    c.take_tagged = take_tagged;
    c.frames = 256;
    c.pass = pass_list();
    auto p = edge::XdpPort::create(c);
    if (!p) {
        BOOST_TEST_MESSAGE("XdpPort: " << p.error());
        return nullptr;
    }
    return std::move(*p);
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

auto udp4(const ep::Ip4& dst, std::uint16_t tag) -> std::vector<std::byte> {
    return ep::ethernet(ep::ipv4_packet(remote4, dst, 17, ep::udp(tag, 9, 16)));
}

auto arp(const ep::Ip4& target) -> std::vector<std::byte> {
    std::vector<std::byte> a(28);
    ep::put16(a, 0, 1);
    ep::put16(a, 2, 0x0800);
    a[4] = std::byte{6};
    a[5] = std::byte{4};
    ep::put16(a, 6, 1);  // request
    std::ranges::copy(remote4, a.begin() + 14);
    std::ranges::copy(target, a.begin() + 24);
    auto f = ep::ethernet(a, 0x0806);
    std::fill_n(f.begin(), 6, std::byte{0xFF});
    return f;
}

auto ipv6(const net::Ipv6Address& dst, std::uint8_t next, std::vector<std::byte> payload)
    -> std::vector<std::byte> {
    std::vector<std::byte> ip(40);
    ip[0] = std::byte{0x60};
    ep::put16(ip, 4, static_cast<std::uint16_t>(payload.size()));
    ip[6] = std::byte{next};
    ip[7] = std::byte{255};
    ip[8] = std::byte{0xFE};
    ip[9] = std::byte{0x80};
    ip[23] = std::byte{9};
    std::ranges::copy(dst, ip.begin() + 24);
    ip.insert(ip.end(), payload.begin(), payload.end());
    return ep::ethernet(ip, 0x86DD);
}

// A neighbor solicitation for `target`, to its solicited-node group.
auto solicit(const net::Ipv6Address& target) -> std::vector<std::byte> {
    std::vector<std::byte> ns(24);
    ns[0] = std::byte{135};
    std::ranges::copy(target, ns.begin() + 8);
    net::Ipv6Address group{std::byte{0xFF}, std::byte{0x02}};
    group[11] = std::byte{1};
    group[12] = std::byte{0xFF};
    group[13] = target[13];
    group[14] = target[14];
    group[15] = target[15];
    return ipv6(group, 58, ns);
}

// Everything the port receives within `wait`.
auto drain(edge::XdpPort& port, std::chrono::milliseconds wait, std::size_t want = 0)
    -> std::vector<std::vector<std::byte>> {
    std::vector<std::vector<std::byte>> got;
    const auto deadline = std::chrono::steady_clock::now() + wait;
    while (std::chrono::steady_clock::now() < deadline && (want == 0 || got.size() < want)) {
        pollfd p{.fd = port.poll_fd(), .events = POLLIN, .revents = 0};
        static_cast<void>(::poll(&p, 1, 20));
        port.receive(64, [&](std::span<std::byte> f) { got.emplace_back(f.begin(), f.end()); });
    }
    return got;
}

auto send_all(edge::PacketSocketPort& peer, const std::vector<std::vector<std::byte>>& frames)
    -> void {
    for (const auto& f : frames) {
        BOOST_TEST(peer.send(f));
    }
    peer.flush();
}

auto xdp_attached() -> bool {
    const std::string cmd = std::string{"ip -d link show "} + port_if + " | grep -q 'prog/xdp'";
    return std::system(cmd.c_str()) == 0;  // NOLINT(concurrency-mt-unsafe,cert-env33-c)
}

}  // namespace

BOOST_AUTO_TEST_SUITE(xdp_port, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(bad_configuration_is_refused) {
    edge::XdpPortConfig c;
    c.interface = "";
    BOOST_TEST(!edge::XdpPort::create(c).has_value());
    c.interface = "ak-no-such-if";
    BOOST_TEST(!edge::XdpPort::create(c).has_value());
    if (!veth()) {
        return;
    }
    c.interface = port_if;
    c.frame_size = 3000;
    BOOST_TEST(!edge::XdpPort::create(c).has_value());
    c.frame_size = 4096;
    c.frames = 100;
    BOOST_TEST(!edge::XdpPort::create(c).has_value());
    // veth has no zero-copy.
    c.frames = 256;
    c.mode = net::XdpMode::zero_copy;
    BOOST_TEST(!edge::XdpPort::create(c).has_value());
}

BOOST_AUTO_TEST_CASE(the_role_gets_its_frames_and_the_kernel_keeps_its_own) {
    if (!veth()) {
        return;
    }
    auto port = open_port();
    BOOST_TEST_REQUIRE(port != nullptr);
    BOOST_TEST(!port->zero_copy());  // veth: copy mode
    auto peer = open_peer();

    // For the kernel: its own IPv4 address, ARP for it, IPv6 to it and a
    // solicitation for it. Nothing reaches the role.
    send_all(*peer, {udp4(kernel4, 1), arp(kernel4), ipv6(kernel6(), 17, ep::udp(1, 9, 8)),
                     solicit(kernel6())});
    BOOST_TEST(drain(*port, std::chrono::milliseconds{300}).empty());

    // For the role: everything else of IPv4, ARP and IPv6.
    const std::vector<std::vector<std::byte>> mine{
        udp4(role4, 2), arp(role4), ipv6(role6(), 17, ep::udp(2, 9, 8)), solicit(role6())};
    send_all(*peer, mine);
    const auto got = drain(*port, std::chrono::seconds{3}, mine.size());
    BOOST_TEST_REQUIRE(got.size() == mine.size());
    for (std::size_t i = 0; i < mine.size(); ++i) {
        BOOST_TEST(got[i] == mine[i]);
    }

    // Another ethertype stays with the kernel.
    auto other = udp4(role4, 3);
    other[12] = std::byte{0x88};
    other[13] = std::byte{0xB5};
    send_all(*peer, {other});
    BOOST_TEST(drain(*port, std::chrono::milliseconds{300}).empty());
    BOOST_TEST(port->counters().rx_frames == mine.size());
}

// A frame tagged for one of the role's VLAN ports (the storage VLAN's
// ARP, as harbor's switch sends it): the kernel's by default, as any
// EtherType the program doesn't know, and the role's with take_tagged.
BOOST_AUTO_TEST_CASE(tagged_frames_reach_the_role_when_it_takes_them) {
    if (!veth()) {
        return;
    }
    auto tagged = arp(role4);
    const std::array<std::byte, 4> tag{std::byte{0x81}, std::byte{0x00}, std::byte{0x00},
                                       std::byte{30}};
    tagged.insert(tagged.begin() + 12, tag.begin(), tag.end());
    {
        auto port = open_port();
        BOOST_TEST_REQUIRE(port != nullptr);
        auto peer = open_peer();
        send_all(*peer, {tagged});
        BOOST_TEST(drain(*port, std::chrono::milliseconds{300}).empty());
    }
    auto port = open_port(net::XdpMode::automatic, true);
    BOOST_TEST_REQUIRE(port != nullptr);
    auto peer = open_peer();
    // The kernel still keeps its own, untagged.
    send_all(*peer, {arp(kernel4), tagged});
    const auto got = drain(*port, std::chrono::seconds{3}, 1);
    BOOST_TEST_REQUIRE(got.size() == 1U);
    BOOST_TEST(got[0] == tagged);
}

BOOST_AUTO_TEST_CASE(frames_go_out_and_transmit_frames_come_back) {
    if (!veth()) {
        return;
    }
    auto port = open_port(net::XdpMode::copy);
    BOOST_TEST_REQUIRE(port != nullptr);
    auto peer = open_peer();
    // Four times the transmit half of the UMEM (128 frames): completions
    // must be reclaimed for the later ones to go.
    constexpr std::uint16_t total = 512;
    std::vector<std::uint16_t> seen;
    const auto collect = [&] {
        peer->receive(256, [&](std::span<std::byte> f) {
            if (f.size() >= 40 && f[12] == std::byte{0x08}) {
                seen.push_back(ep::get16(f, 14 + 20));
            }
        });
    };
    for (std::uint16_t i = 0; i < total; ++i) {
        while (!port->send(udp4(remote4, i))) {
            port->flush();
            collect();
        }
        if (i % 32 == 31) {
            port->flush();
            collect();
        }
    }
    port->flush();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{3};
    while (seen.size() < total && std::chrono::steady_clock::now() < deadline) {
        pollfd p{.fd = peer->poll_fd(), .events = POLLIN, .revents = 0};
        static_cast<void>(::poll(&p, 1, 20));
        collect();
    }
    BOOST_TEST_REQUIRE(seen.size() == total);
    for (std::uint16_t i = 0; i < total; ++i) {
        BOOST_TEST(seen[i] == i);
    }
    BOOST_TEST(port->counters().tx_frames == total);
    BOOST_TEST(!port->send(std::vector<std::byte>(8192)));
    BOOST_TEST(port->counters().tx_too_big == 1U);
}

BOOST_AUTO_TEST_CASE(closing_the_port_hands_the_netdev_back) {
    if (!veth()) {
        return;
    }
    {
        auto port = open_port();
        BOOST_TEST_REQUIRE(port != nullptr);
        BOOST_TEST(xdp_attached());
        // A second port on the same netdev is refused, not stacked.
        BOOST_TEST(open_port() == nullptr);
    }
    BOOST_TEST(!xdp_attached());
    auto again = open_port();
    BOOST_TEST(again != nullptr);
}

BOOST_AUTO_TEST_CASE(a_crashed_roles_program_is_replaced) {
    if (!veth()) {
        return;
    }
    // A child opens a port and dies without closing it: the program stays
    // attached with nothing on the queue.
    const pid_t child = ::fork();
    BOOST_TEST_REQUIRE(child >= 0);
    if (child == 0) {
        auto port = open_port();
        ::_exit(port != nullptr ? 0 : 1);
    }
    int status = 0;
    BOOST_TEST_REQUIRE(::waitpid(child, &status, 0) == child);
    BOOST_TEST_REQUIRE(WIFEXITED(status));
    BOOST_TEST_REQUIRE(WEXITSTATUS(status) == 0);
    BOOST_TEST(xdp_attached());
    auto port = open_port();
    BOOST_TEST_REQUIRE(port != nullptr);
    auto peer = open_peer();
    send_all(*peer, {udp4(role4, 7)});
    BOOST_TEST(drain(*port, std::chrono::seconds{3}, 1).size() == 1U);
}

// A datagram from a local socket on the peer reaches the port with a
// checksum that verifies (the kernel finishes the "NIC's" part before
// XDP), so the edge's incremental rewrites stay right on AF_XDP too.
BOOST_AUTO_TEST_CASE(a_local_senders_checksum_arrives_finished) {
    if (!veth()) {
        return;
    }
    auto port = open_port();
    BOOST_TEST_REQUIRE(port != nullptr);
    const auto& mac = port->mac();
    char text[18];
    std::snprintf(text, sizeof text, "%02x:%02x:%02x:%02x:%02x:%02x",
                  std::to_integer<unsigned>(mac[0]), std::to_integer<unsigned>(mac[1]),
                  std::to_integer<unsigned>(mac[2]), std::to_integer<unsigned>(mac[3]),
                  std::to_integer<unsigned>(mac[4]), std::to_integer<unsigned>(mac[5]));
    const std::string cmd = std::string{"ip addr replace 10.9.1.9/24 dev "} + peer_if +
                            " && ip route replace 203.0.113.0/24 dev " + peer_if +
                            " && ip neigh replace 203.0.113.5 lladdr " + text + " dev " + peer_if;
    BOOST_TEST_REQUIRE(std::system(cmd.c_str()) ==
                       0);  // NOLINT(concurrency-mt-unsafe,cert-env33-c)

    const int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    BOOST_TEST_REQUIRE(s >= 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(4789);
    BOOST_TEST_REQUIRE(::inet_pton(AF_INET, "203.0.113.5", &to.sin_addr) == 1);
    const std::string marker = "ak-checksum-marker";
    BOOST_TEST_REQUIRE(::sendto(s, marker.data(), marker.size(), 0,
                                reinterpret_cast<const sockaddr*>(&to),
                                sizeof to) == static_cast<ssize_t>(marker.size()));
    ::close(s);

    bool found = false;
    for (auto& f : drain(*port, std::chrono::seconds{3})) {
        const auto parsed = net::packet::parse(f);
        if (!parsed || parsed->protocol != net::packet::ipproto_udp ||
            parsed->payload.size() != marker.size()) {
            continue;
        }
        found = true;
        // Filling it from scratch must not change it.
        auto copy = f;
        BOOST_TEST_REQUIRE(net::packet::fill_transport_checksum(copy));
        BOOST_TEST(copy == f);
    }
    BOOST_TEST(found);
}

BOOST_AUTO_TEST_SUITE_END()
