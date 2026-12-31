// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 6: the AF_PACKET outside port.
// Needs CAP_NET_RAW; without it (an unprivileged CI runner) the cases that
// open a socket pass with a message instead of failing.

#define BOOST_TEST_MODULE packet_socket_port_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "oar/net/edge/packet_socket_port.hpp"
#include "oar/net/packet.hpp"
#include "test_support.hpp"

namespace edge = ak::oar::net::edge;
namespace packet = ak::oar::net::packet;
using ak::test::unit_timeout_seconds;

namespace {

auto cfg(std::string interface) -> edge::PacketSocketConfig {
    edge::PacketSocketConfig c;
    c.interface = std::move(interface);
    return c;
}

auto open_lo() -> std::unique_ptr<edge::PacketSocketPort> {
    auto c = cfg("lo");
    c.block_size = 1U << 16U;
    c.block_count = 4;
    c.tx_frames = 16;
    auto p = edge::PacketSocketPort::create(c);
    if (!p) {
        BOOST_TEST_MESSAGE("no AF_PACKET here: " << p.error());
        return nullptr;
    }
    return std::move(*p);
}

// Whether the UDP checksum of an IPv4 datagram verifies.
auto udp4_checksum_verifies(const packet::ParsedPacket& p) -> bool {
    std::uint32_t sum = 0;
    const auto add = [&](std::span<const std::byte> d) {
        for (std::size_t i = 0; i + 1 < d.size(); i += 2) {
            sum += (std::to_integer<std::uint32_t>(d[i]) << 8U) |
                   std::to_integer<std::uint32_t>(d[i + 1]);
        }
        if (d.size() % 2 != 0) {
            sum += std::to_integer<std::uint32_t>(d.back()) << 8U;
        }
    };
    add(p.src4);
    add(p.dst4);
    sum += packet::ipproto_udp + static_cast<std::uint32_t>(p.l4_data.size());
    add(p.l4_data);
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return sum == 0xFFFFU;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(packet_socket_port, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(bad_configuration_is_refused) {
    BOOST_TEST(!edge::PacketSocketPort::create(cfg("")).has_value());
    BOOST_TEST(!edge::PacketSocketPort::create(cfg("a-name-far-too-long")).has_value());
    auto c = cfg("lo");
    c.block_size = 1000;
    BOOST_TEST(!edge::PacketSocketPort::create(c).has_value());
    c = cfg("lo");
    c.tx_frame_size = 100;
    BOOST_TEST(!edge::PacketSocketPort::create(c).has_value());
    auto none = edge::PacketSocketPort::create(cfg("ak-no-such-if"));
    BOOST_TEST(!none.has_value());
}

BOOST_AUTO_TEST_CASE(frames_cross_the_rings) {
    auto tx = open_lo();
    auto rx = open_lo();
    if (!tx || !rx) {
        return;
    }
    // A local experimental EtherType nobody else sends on lo.
    std::vector<std::byte> frame(64, std::byte{0x5A});
    std::fill_n(frame.begin(), 12, std::byte{0});
    frame[12] = std::byte{0x88};
    frame[13] = std::byte{0xB5};
    for (int i = 0; i < 5; ++i) {
        frame[14] = std::byte(i);
        BOOST_TEST(tx->send(frame));
    }
    tx->flush();
    BOOST_TEST(tx->counters().tx_frames == 5U);

    std::vector<int> seen;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (seen.size() < 5 && std::chrono::steady_clock::now() < deadline) {
        pollfd p{.fd = rx->poll_fd(), .events = POLLIN, .revents = 0};
        static_cast<void>(::poll(&p, 1, 100));
        rx->receive(64, [&](std::span<std::byte> f) {
            if (f.size() >= 15 && f[12] == std::byte{0x88} && f[13] == std::byte{0xB5}) {
                seen.push_back(std::to_integer<int>(f[14]));
            }
        });
    }
    BOOST_TEST(seen == (std::vector<int>{0, 1, 2, 3, 4}));
    // Too large for a slot is refused, not truncated.
    BOOST_TEST(!tx->send(std::vector<std::byte>(1U << 15U)));
    BOOST_TEST(tx->counters().tx_too_big == 1U);
}

// An 802.1Q frame reaches the role with its tag (storage-vm-nvme task 19f):
// the kernel takes a VLAN tag out of the frame into the skb before packet
// sockets see it (in software on any device, in hardware on a NIC with
// VLAN stripping), and TPACKET_V3 hands it over beside the frame. A
// storage or control VLAN on an AF_PACKET uplink (control_port.hpp) reads
// the tag in the frame, so the port puts it back.
BOOST_AUTO_TEST_CASE(a_vlan_tag_reaches_the_role) {
    auto tx = open_lo();
    auto rx = open_lo();
    if (!tx || !rx) {
        return;
    }
    // VLAN 30, priority 5, around the experimental EtherType.
    std::vector<std::byte> frame(64, std::byte{0x5A});
    std::fill_n(frame.begin(), 12, std::byte{0});
    frame[12] = std::byte{0x81};
    frame[13] = std::byte{0x00};
    frame[14] = std::byte{0xA0};
    frame[15] = std::byte{30};
    frame[16] = std::byte{0x88};
    frame[17] = std::byte{0xB5};
    frame[18] = std::byte{0x19};
    BOOST_TEST(tx->send(frame));
    tx->flush();

    std::vector<std::byte> got;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (got.empty() && std::chrono::steady_clock::now() < deadline) {
        pollfd p{.fd = rx->poll_fd(), .events = POLLIN, .revents = 0};
        static_cast<void>(::poll(&p, 1, 100));
        rx->receive(64, [&](std::span<std::byte> f) {
            const bool tagged = f.size() >= 19 && f[16] == std::byte{0x88} &&
                                f[17] == std::byte{0xB5} && f[18] == std::byte{0x19};
            const bool stripped = f.size() >= 15 && f[12] == std::byte{0x88} &&
                                  f[13] == std::byte{0xB5} && f[14] == std::byte{0x19};
            if (tagged || stripped) {
                got.assign(f.begin(), f.end());
            }
        });
    }
    BOOST_TEST_REQUIRE(!got.empty());
    BOOST_TEST(got == frame, "the frame arrives as sent, 802.1Q tag and all");
}

// A local socket's datagram on lo carries only the pseudo-header sum (the
// "NIC" was to finish it); the port finishes it, so rewrites that update
// the checksum incrementally (the edge's NAT) produce one that verifies.
BOOST_AUTO_TEST_CASE(a_local_senders_checksum_is_finished) {
    auto rx = open_lo();
    if (!rx) {
        return;
    }
    const int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    BOOST_TEST_REQUIRE(s >= 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof to;
    BOOST_TEST_REQUIRE(::bind(s, reinterpret_cast<const sockaddr*>(&to), len) == 0);
    BOOST_TEST_REQUIRE(::getsockname(s, reinterpret_cast<sockaddr*>(&to), &len) == 0);
    const std::string marker = "ak-checksum-marker";
    BOOST_TEST_REQUIRE(::sendto(s, marker.data(), marker.size(), 0,
                                reinterpret_cast<const sockaddr*>(&to),
                                len) == static_cast<ssize_t>(marker.size()));
    ::close(s);

    bool found = false;
    bool verifies = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    while (!found && std::chrono::steady_clock::now() < deadline) {
        pollfd p{.fd = rx->poll_fd(), .events = POLLIN, .revents = 0};
        static_cast<void>(::poll(&p, 1, 100));
        rx->receive(64, [&](std::span<std::byte> f) {
            const auto parsed = packet::parse(f);
            if (found || !parsed || parsed->protocol != packet::ipproto_udp ||
                parsed->payload.size() != marker.size() ||
                !std::equal(marker.begin(), marker.end(), parsed->payload.begin(),
                            [](char c, std::byte b) { return std::byte(c) == b; })) {
                return;
            }
            found = true;
            verifies = udp4_checksum_verifies(*parsed);
        });
    }
    BOOST_TEST_REQUIRE(found);
    BOOST_TEST(verifies);
    BOOST_TEST_MESSAGE("checksums finished: " << rx->counters().rx_checksum_filled);
}

BOOST_AUTO_TEST_SUITE_END()
