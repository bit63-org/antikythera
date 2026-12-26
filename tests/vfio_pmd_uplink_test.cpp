// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// VfioPmdUplink (.kiro/specs/helm-kvm-guests/ task 8c) on DPDK's net_ring
// virtual device, which hands each frame sent back to its own receive
// queue: no NIC, no hugepages, no root. In a build without DPDK it checks
// that every call refuses.

#define BOOST_TEST_MODULE vfio_pmd_uplink_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "oar/net/vfio_pmd_uplink.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
using ak::test::unit_timeout_seconds;
using Bytes = std::vector<std::byte>;

namespace {

constexpr const char* ring_port = "net_ring0";

// The EAL starts once per process; every case shares it.
auto dpdk() -> bool {
    static const bool up = [] {
        const auto ok = net::init_dpdk({"vfio_pmd_uplink_test", "--no-huge", "-m", "64", "--no-pci",
                                        "--no-shconf", "--vdev=net_ring0", "--log-level=*:error"});
        if (!ok) {
            BOOST_TEST_MESSAGE("DPDK did not start: " << ok.error());
        }
        return ok.has_value();
    }();
    return up;
}

auto frame(std::size_t size, int seed) -> Bytes {
    Bytes f(size);
    for (std::size_t i = 0; i < size; ++i) {
        f[i] = static_cast<std::byte>((i * 3 + static_cast<std::size_t>(seed)) & 0xFFU);
    }
    return f;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(vfio_pmd_uplink, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(refuses_without_dpdk) {
    if (net::dpdk_built) {
        return;
    }
    BOOST_TEST(!net::init_dpdk({"x"}).has_value());
    BOOST_TEST(!net::VfioPmdUplink::create({.device = ring_port}).has_value());
}

BOOST_AUTO_TEST_CASE(checks_its_config) {
    if (!net::dpdk_built || !dpdk()) {
        return;
    }
    BOOST_TEST(!net::init_dpdk({"again"}).has_value());  // once per process
    BOOST_TEST(!net::VfioPmdUplink::create({.device = "net_nothing9"}).has_value());
    BOOST_TEST(!net::VfioPmdUplink::create({.device = ring_port, .ring_size = 512, .mbufs = 100})
                    .has_value());
}

BOOST_AUTO_TEST_CASE(carries_frames_through_the_port) {
    if (!net::dpdk_built || !dpdk()) {
        return;
    }
    auto up = net::VfioPmdUplink::create({.device = ring_port, .ring_size = 256, .mbufs = 1023});
    BOOST_REQUIRE_MESSAGE(up.has_value(), (up ? "" : up.error()));
    auto& port = **up;
    BOOST_TEST(port.poll_fd() == -1);

    std::vector<Bytes> sent;
    for (int i = 0; i < 40; ++i) {  // more than one burst
        sent.push_back(frame(60 + static_cast<std::size_t>(i) * 30, i));
        BOOST_TEST_REQUIRE(port.send(sent.back()));
    }
    BOOST_TEST(!port.send(frame(4000, 0)));
    BOOST_TEST(port.counters().tx_too_long == 1U);
    port.flush();
    BOOST_TEST(port.counters().tx == 40U);

    std::vector<Bytes> got;
    const auto keep = [&got](std::span<std::byte> f) { got.emplace_back(f.begin(), f.end()); };
    BOOST_TEST(port.receive(25, keep) == 25U);
    BOOST_TEST(port.receive(100, keep) == 15U);
    BOOST_TEST(port.receive(100, keep) == 0U);
    BOOST_TEST((got == sent));
    BOOST_TEST(port.counters().rx == 40U);
}

BOOST_AUTO_TEST_SUITE_END()
