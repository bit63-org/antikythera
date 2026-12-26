// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// VfioVirtioUplink (.kiro/specs/helm-kvm-guests/ task 8b): hull's
// virtio-net driver in raw mode as oar-net's uplink, over oar-net's own
// virtio-net function standing in for the NIC.

#define BOOST_TEST_MODULE vfio_virtio_uplink_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "hull/virtio_net_driver.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/uplink_endpoint.hpp"
#include "oar/net/vfio_virtio_uplink.hpp"
#include "test_support.hpp"
#include "virtio_net_model.hpp"

namespace net = ak::oar::net;
namespace vn = ak::hull::virtio_net;
using ak::hull::VirtioNetDriver;
using ak::hull::VirtioNetError;
using ak::test::unit_timeout_seconds;
using ak::test::virtio_model::Bytes;
using ak::test::virtio_model::ModelFunction;
using ak::test::virtio_model::ModelOptions;

namespace {

constexpr std::array<std::uint8_t, 6> mac_a{0x02, 0, 0, 0, 0, 0x0A};
constexpr std::array<std::uint8_t, 6> mac_b{0x02, 0, 0, 0, 0, 0x0B};

auto frame(std::uint16_t type, std::size_t payload, int seed) -> Bytes {
    Bytes f(6, std::byte{0xFF});
    for (const auto b : mac_a) {
        f.push_back(static_cast<std::byte>(b));
    }
    f.push_back(static_cast<std::byte>(type >> 8U));
    f.push_back(static_cast<std::byte>(type & 0xFFU));
    for (std::size_t i = 0; i < payload; ++i) {
        f.push_back(static_cast<std::byte>((i + static_cast<std::size_t>(seed)) & 0xFFU));
    }
    return f;
}

auto raw_window() -> ModelOptions {
    return {.window = vn::dma_window_for(vn::max_raw_queue_size), .mac = mac_a};
}

auto v6(int last) -> net::Ipv6Address {
    net::Ipv6Address a{};
    a[0] = std::byte{0x20};
    a[1] = std::byte{0x01};
    a[2] = std::byte{0x0d};
    a[3] = std::byte{0xb8};
    a[15] = static_cast<std::byte>(last);
    return a;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(vfio_virtio_uplink, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_raw_driver_needs_a_window_for_its_rings) {
    ModelFunction small{{.mac = mac_a}};  // the mailbox's 128 KiB
    const auto refused = VirtioNetDriver::create_raw(small);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error() == VirtioNetError::dma_window_too_small));
    BOOST_TEST((VirtioNetDriver::create_raw(small, {.queue_size = 0}).error() ==
                VirtioNetError::queue_unavailable));
    BOOST_TEST((VirtioNetDriver::create_raw(small, {.queue_size = 512}).error() ==
                VirtioNetError::queue_unavailable));
    // 16 entries fit the mailbox window.
    BOOST_TEST(VirtioNetDriver::create_raw(small, {.queue_size = 16}).has_value());

    ModelFunction big{raw_window()};
    auto d = VirtioNetDriver::create_raw(big);
    BOOST_REQUIRE(d.has_value());
    BOOST_TEST((*d)->raw());
    BOOST_TEST((*d)->queue_size() == vn::max_raw_queue_size);
    // The mailbox calls refuse on a raw driver.
    std::array<std::byte, 64> buffer{};
    BOOST_TEST(!(*d)->send(std::span{buffer}.first(10)));
    BOOST_TEST(!(*d)->receive(buffer).has_value());
}

BOOST_AUTO_TEST_CASE(carries_whole_frames_of_any_ethertype) {
    auto owned = std::make_unique<ModelFunction>(raw_window());
    ModelFunction& card = *owned;
    auto up = net::VfioVirtioUplink::create(std::move(owned));
    BOOST_REQUIRE_MESSAGE(up.has_value(), (up ? "" : up.error()));
    auto& port = **up;
    BOOST_TEST((port.mac() == ak::test::virtio_model::to_mac(mac_a)));

    // Sends wait for flush().
    const auto v6frame = frame(0x86DD, 100, 1);
    const auto arp = frame(0x0806, 28, 2);
    BOOST_TEST(port.send(v6frame));
    BOOST_TEST(port.send(arp));
    BOOST_TEST(card.sent.empty());
    port.flush();
    BOOST_REQUIRE(card.sent.size() == 2U);
    BOOST_TEST((card.sent[0] == v6frame));
    BOOST_TEST((card.sent[1] == arp));
    BOOST_TEST(card.model().counters().tx_drop_spoofed == 0U);

    // Too long or too short never reaches the ring.
    BOOST_TEST(!port.send(frame(0x86DD, vn::max_raw_frame, 3)));
    BOOST_TEST(!port.send(std::span{v6frame}.first(10)));
    BOOST_TEST(port.stats().too_long == 1U);

    // Receive: in place, within the budget.
    for (int i = 0; i < 5; ++i) {
        BOOST_TEST((card.deliver(frame(i % 2 == 0 ? 0x86DD : 0x0800, 200, i)) ==
                    net::RxResult::delivered));
    }
    std::vector<Bytes> got;
    const auto keep = [&got](std::span<std::byte> f) { got.emplace_back(f.begin(), f.end()); };
    BOOST_TEST(port.receive(3, keep) == 3U);
    BOOST_TEST(port.receive(10, keep) == 2U);
    BOOST_TEST(port.receive(10, keep) == 0U);
    BOOST_REQUIRE(got.size() == 5U);
    for (int i = 0; i < 5; ++i) {
        BOOST_TEST(
            (got.at(static_cast<std::size_t>(i)) == frame(i % 2 == 0 ? 0x86DD : 0x0800, 200, i)));
    }
    BOOST_TEST(port.healthy());
}

BOOST_AUTO_TEST_CASE(keeps_a_full_ring_moving) {
    auto owned = std::make_unique<ModelFunction>(raw_window());
    ModelFunction& card = *owned;
    auto up = net::VfioVirtioUplink::create(std::move(owned), {.queue_size = 64});
    BOOST_REQUIRE(up.has_value());
    auto& port = **up;
    BOOST_TEST(port.queue_size() == 64U);
    // More frames than the ring holds, in batches the ring can take.
    std::size_t received = 0;
    for (int round = 0; round < 20; ++round) {
        for (int i = 0; i < 50; ++i) {
            BOOST_TEST_REQUIRE(port.send(frame(0x86DD, 64, round + i)));
            BOOST_TEST_REQUIRE((card.deliver(frame(0x86DD, 64, i)) == net::RxResult::delivered));
        }
        port.flush();
        received += port.receive(64, [](std::span<std::byte>) {});
    }
    BOOST_TEST(card.sent.size() == 1000U);
    BOOST_TEST(received == 1000U);
    BOOST_TEST(port.stats().tx_full == 0U);
    BOOST_TEST(port.stats().ring_errors == 0U);
}

// Two VTEPs, each on its own virtio function, the functions' wire joined:
// neighbor discovery and the datagram cross the raw driver both ways.
BOOST_AUTO_TEST_CASE(two_vteps_over_virtio_uplinks) {
    auto owned_a = std::make_unique<ModelFunction>(raw_window());
    ModelOptions ob = raw_window();
    ob.mac = mac_b;
    auto owned_b = std::make_unique<ModelFunction>(ob);
    ModelFunction& card_a = *owned_a;
    ModelFunction& card_b = *owned_b;
    std::deque<Bytes> to_a;
    std::deque<Bytes> to_b;
    card_a.on_transmit = [&to_b](const Bytes& f) { to_b.push_back(f); };
    card_b.on_transmit = [&to_a](const Bytes& f) { to_a.push_back(f); };
    const auto wire = [&] {
        while (!to_a.empty()) {
            (void)card_a.deliver(to_a.front());
            to_a.pop_front();
        }
        while (!to_b.empty()) {
            (void)card_b.deliver(to_b.front());
            to_b.pop_front();
        }
    };
    auto pa = net::VfioVirtioUplink::create(std::move(owned_a));
    auto pb = net::VfioVirtioUplink::create(std::move(owned_b));
    BOOST_REQUIRE(pa.has_value());
    BOOST_REQUIRE(pb.has_value());
    auto a = net::UplinkEndpoint::create(std::move(*pa), {.vtep = v6(1), .gateway = std::nullopt});
    auto b = net::UplinkEndpoint::create(std::move(*pb), {.vtep = v6(2), .gateway = std::nullopt});
    BOOST_REQUIRE(a.has_value());
    BOOST_REQUIRE(b.has_value());

    Bytes payload(300);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::byte>(i & 0xFFU);
    }
    std::array<std::byte, 2048> buf{};
    std::optional<net::Datagram> got;
    for (int i = 0; i < 20 && !got; ++i) {
        (void)(*a)->send_to(v6(2), 6081, 0, payload);
        (*a)->flush();
        wire();
        got = (*b)->receive(buf);  // the solicitation, then the datagram
        wire();
        (void)(*a)->receive(buf);  // the advertisement
        wire();
        if (!got) {
            got = (*b)->receive(buf);
        }
    }
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST(got->size == payload.size());
    BOOST_TEST((got->source == v6(1)));
    BOOST_TEST(std::ranges::equal(std::span{buf}.first(got->size), payload));
    BOOST_TEST((*b)->link().counters().na_replies >= 1U);
}

BOOST_AUTO_TEST_SUITE_END()
