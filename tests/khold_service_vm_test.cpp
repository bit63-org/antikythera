// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// hull-host-agent task 12e-2: ak-khold in a khold service VM. The
// sideband option takes a vsock port as well as a Unix path, and the
// heartbeat beats once per interval while the node runs, redialling a
// dropped connection.

#define BOOST_TEST_MODULE khold_service_vm_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <vector>

#include <sys/socket.h>
#include <unistd.h>

#include "khold/service_vm_link.hpp"
#include "test_support.hpp"

namespace {

using ak::khold::Heartbeat;
using ak::khold::SidebandSpecError;
using ak::test::unit_timeout_seconds;
using std::chrono::milliseconds;

// Bytes waiting on `fd`, without blocking.
auto drain(int fd) -> std::size_t {
    std::array<std::byte, 64> buf{};
    std::size_t total = 0;
    for (;;) {
        const auto n = ::recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
        if (n <= 0) {
            return total;
        }
        total += static_cast<std::size_t>(n);
    }
}

}  // namespace

BOOST_AUTO_TEST_SUITE(service_vm, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_sideband_is_a_path_or_a_vsock_port) {
    const auto v = ak::khold::parse_sideband("vsock:2050");
    BOOST_REQUIRE(v.has_value());
    BOOST_TEST(v->path.empty());
    BOOST_TEST((v->vsock_port == 2050U));
    const auto p = ak::khold::parse_sideband("/run/ak/khold.sock");
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST(p->path == "/run/ak/khold.sock");
    BOOST_TEST(!p->vsock_port.has_value());
    BOOST_TEST((ak::khold::parse_sideband("").error() == SidebandSpecError::empty));
    BOOST_TEST((ak::khold::parse_sideband("vsock:").error() == SidebandSpecError::bad_port));
    BOOST_TEST((ak::khold::parse_sideband("vsock:0").error() == SidebandSpecError::bad_port));
    BOOST_TEST((ak::khold::parse_sideband("vsock:12x").error() == SidebandSpecError::bad_port));
    BOOST_TEST(
        (ak::khold::parse_sideband("vsock:4294967295").error() == SidebandSpecError::bad_port));
    BOOST_TEST(
        (ak::khold::parse_sideband("khold.sock").error() == SidebandSpecError::not_absolute));
}

BOOST_AUTO_TEST_CASE(beats_once_per_interval_while_the_node_runs) {
    std::vector<int> peers;
    int dials = 0;
    Heartbeat beat{[&] {
                       ++dials;
                       std::array<int, 2> sv{};
                       BOOST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv.data()) == 0);
                       peers.push_back(sv[1]);
                       return sv[0];
                   },
                   milliseconds{5000}};
    const Heartbeat::Clock::time_point t0{};
    beat.tick(t0, true);
    BOOST_TEST(dials == 1);
    BOOST_TEST(drain(peers.back()) == 1U);
    // Nothing more until the interval has passed.
    beat.tick(t0 + milliseconds{4999}, true);
    BOOST_TEST(drain(peers.back()) == 0U);
    beat.tick(t0 + milliseconds{5000}, true);
    BOOST_TEST(drain(peers.back()) == 1U);
    // A node that is down gets no beat, so hull fences the VM.
    beat.tick(t0 + milliseconds{10000}, false);
    BOOST_TEST(drain(peers.back()) == 0U);
    BOOST_TEST(beat.stats().beats == 2U);
    // hull went away: the write fails and the next beat dials again.
    ::close(peers.back());
    beat.tick(t0 + milliseconds{15000}, true);
    BOOST_TEST(beat.stats().failures == 1U);
    beat.tick(t0 + milliseconds{20000}, true);
    BOOST_TEST(dials == 2);
    BOOST_TEST(drain(peers.back()) == 1U);
    BOOST_TEST(beat.stats().beats == 3U);
    ::close(peers.back());
}

BOOST_AUTO_TEST_CASE(a_failed_dial_is_retried_at_the_next_beat) {
    int dials = 0;
    Heartbeat beat{[&] {
                       ++dials;
                       return -1;
                   },
                   milliseconds{5000}};
    const Heartbeat::Clock::time_point t0{};
    beat.tick(t0, true);
    beat.tick(t0 + milliseconds{100}, true);
    BOOST_TEST(dials == 1);
    beat.tick(t0 + milliseconds{5000}, true);
    BOOST_TEST(dials == 2);
    BOOST_TEST(beat.stats().failures == 2U);
    BOOST_TEST(beat.stats().beats == 0U);
}

BOOST_AUTO_TEST_SUITE_END()
