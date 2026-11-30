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

#include <poll.h>

#include "oar/net/edge/packet_socket_port.hpp"
#include "test_support.hpp"

namespace edge = ak::oar::net::edge;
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

BOOST_AUTO_TEST_SUITE_END()
