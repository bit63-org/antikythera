// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The helm guest's control port on a single-port kvm host
// (.kiro/specs/helm-kvm-guests/ task 9b): frames from the guest leave the
// uplink tagged with the control VLAN, tagged frames for it come back
// untagged, and nothing else crosses.

#define BOOST_TEST_MODULE control_port_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <unistd.h>

#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "oar/net/control_port.hpp"
#include "oar/net/edge/frame_port.hpp"
#include "oar/net/uplink_endpoint.hpp"
#include "oar/net/virtio_net.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
using ak::test::unit_timeout_seconds;
using Bytes = std::vector<std::byte>;

namespace {

constexpr std::uint16_t control_vid = 42;

// A port that records what is sent and hands back what the test queues.
class FakePort final : public net::UplinkPort {
public:
    FakePort() : _fd{::eventfd(0, EFD_CLOEXEC)} {}
    FakePort(const FakePort&) = delete;
    auto operator=(const FakePort&) -> FakePort& = delete;
    FakePort(FakePort&&) = delete;
    auto operator=(FakePort&&) -> FakePort& = delete;
    ~FakePort() override { ::close(_fd); }

    auto send(std::span<const std::byte> frame) -> bool override {
        if (refuse) {
            return false;
        }
        sent.emplace_back(frame.begin(), frame.end());
        return true;
    }
    auto flush() -> void override { ++flushes; }
    auto receive(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t override {
        std::size_t n = 0;
        while (n < budget && !inbox.empty()) {
            auto f = std::move(inbox.front());
            inbox.pop_front();
            handle(f);
            ++n;
        }
        return n;
    }
    [[nodiscard]] auto poll_fd() const noexcept -> int override { return _fd; }
    [[nodiscard]] auto mac() const noexcept -> const net::MacAddress& override { return _mac; }

    std::deque<Bytes> inbox;
    std::vector<Bytes> sent;
    int flushes{0};
    bool refuse{false};

private:
    net::MacAddress _mac{std::byte{0x02}, std::byte{0}, std::byte{0},
                         std::byte{0},    std::byte{0}, std::byte{1}};
    int _fd;
};

// Stands in for the guest's virtio-net function.
class FakeGuest final : public net::RxPort {
public:
    auto deliver(std::span<const std::byte> frame) -> net::RxResult override {
        if (!ready) {
            return net::RxResult::not_ready;
        }
        got.emplace_back(frame.begin(), frame.end());
        return net::RxResult::delivered;
    }
    std::vector<Bytes> got;
    bool ready{true};
};

// dst, src, ethertype, then `body` bytes of 0xA5.
auto frame(std::uint16_t type, std::size_t body = 46) -> Bytes {
    Bytes f(14 + body, std::byte{0xA5});
    for (std::size_t i = 0; i < 6; ++i) {
        f[i] = std::byte{0xFF};
        f[6 + i] = static_cast<std::byte>(0x10 + i);
    }
    f[12] = static_cast<std::byte>(type >> 8U);
    f[13] = static_cast<std::byte>(type & 0xFFU);
    return f;
}

auto tagged(std::uint16_t vid, std::uint16_t type) -> Bytes {
    const Bytes plain = frame(type);
    Bytes out(plain.size() + net::vlan_tag_size);
    const auto n = net::tag_vlan(plain, vid, out);
    BOOST_TEST_REQUIRE(n.has_value());
    return out;
}

struct Fixture {
    Fixture() {
        auto p = std::make_unique<FakePort>();
        port = p.get();
        net::Ipv6Address vtep{};
        vtep[0] = std::byte{0x20};
        vtep[1] = std::byte{0x01};
        vtep[15] = std::byte{1};
        auto ep = net::UplinkEndpoint::create(std::move(p), {.vtep = vtep, .mtu = 1500});
        BOOST_TEST_REQUIRE(ep.has_value());
        uplink = std::move(*ep);
        control = std::make_unique<net::ControlPort>(*uplink, control_vid);
        control->attach(guest);
    }
    auto pump() -> std::optional<net::Datagram> {
        std::vector<std::byte> buffer(2048);
        return uplink->receive(buffer);
    }
    FakePort* port{nullptr};
    std::unique_ptr<net::UplinkEndpoint> uplink;
    FakeGuest guest;
    std::unique_ptr<net::ControlPort> control;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(vlan_tags, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(tag_then_untag_round_trips) {
    const Bytes plain = frame(0x0800);
    Bytes out(plain.size() + net::vlan_tag_size);
    const auto n = net::tag_vlan(plain, 4094, out);
    BOOST_TEST_REQUIRE(n.has_value());
    BOOST_TEST(*n == plain.size() + 4);
    BOOST_TEST((out[12] == std::byte{0x81}));
    BOOST_TEST((out[13] == std::byte{0x00}));
    BOOST_TEST((net::vlan_of(out) == std::optional<std::uint16_t>{4094}));
    const auto back = net::untag_vlan(out);
    BOOST_TEST((Bytes(back.begin(), back.end()) == plain));
}

BOOST_AUTO_TEST_CASE(refuses_short_frames_and_small_buffers) {
    const Bytes runt(13, std::byte{0});
    Bytes out(64);
    BOOST_TEST(!net::tag_vlan(runt, 1, out).has_value());
    const Bytes plain = frame(0x0800);
    Bytes small(plain.size() + 3);
    BOOST_TEST(!net::tag_vlan(plain, 1, small).has_value());
    BOOST_TEST(!net::vlan_of(plain).has_value());
    BOOST_TEST(!net::vlan_of(std::span{out}.first(17)).has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(control_port, Fixture, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(guest_frames_leave_tagged_and_flushed) {
    const Bytes f = frame(0x86DD);
    control->transmit({.source = {}, .frame = f});
    BOOST_TEST_REQUIRE(port->sent.size() == 1U);
    BOOST_TEST((net::vlan_of(port->sent[0]) == std::optional<std::uint16_t>{control_vid}));
    const auto inner = net::untag_vlan(port->sent[0]);
    BOOST_TEST((Bytes(inner.begin(), inner.end()) == f));
    BOOST_TEST(port->flushes >= 1);
    BOOST_TEST(control->counters().to_wire == 1U);
    BOOST_TEST(uplink->counters().tx_frames == 1U);
}

BOOST_AUTO_TEST_CASE(guest_cannot_choose_a_vlan) {
    const Bytes q = tagged(7, 0x0800);
    control->transmit({.source = {}, .frame = q});
    Bytes ad = q;
    ad[12] = std::byte{0x88};
    ad[13] = std::byte{0xA8};
    control->transmit({.source = {}, .frame = ad});
    BOOST_TEST(port->sent.empty());
    BOOST_TEST(control->counters().dropped_tagged == 2U);
}

BOOST_AUTO_TEST_CASE(an_intercept_sees_frames_first) {
    // The storage VM serving the target (storage_vm_target.hpp): what the
    // intercept takes never reaches the uplink; the rest still does.
    std::size_t seen = 0;
    control->set_intercept([&seen](std::span<const std::byte> f) {
        ++seen;
        return f[13] == std::byte{0x06};  // ARP
    });
    const Bytes arp = frame(0x0806);
    const Bytes ip = frame(0x0800);
    control->transmit({.source = {}, .frame = arp});
    control->transmit({.source = {}, .frame = ip});
    BOOST_TEST(seen == 2U);
    BOOST_TEST(port->sent.size() == 1U);
    BOOST_TEST(control->counters().intercepted == 1U);
    BOOST_TEST(control->counters().to_wire == 1U);
}

BOOST_AUTO_TEST_CASE(uplink_refusal_is_counted) {
    port->refuse = true;
    const Bytes f = frame(0x0800);
    control->transmit({.source = {}, .frame = f});
    BOOST_TEST(control->counters().dropped_uplink == 1U);
    BOOST_TEST(control->counters().to_wire == 0U);
}

BOOST_AUTO_TEST_CASE(only_its_vlan_reaches_the_guest_untagged) {
    port->inbox.push_back(tagged(control_vid, 0x0806));
    port->inbox.push_back(tagged(control_vid + 1, 0x0806));
    port->inbox.push_back(frame(0x0806));
    BOOST_TEST(!pump().has_value());
    BOOST_TEST_REQUIRE(guest.got.size() == 1U);
    BOOST_TEST((guest.got[0] == frame(0x0806)));
    BOOST_TEST(uplink->counters().rx_vlan == 1U);
    BOOST_TEST(control->counters().from_wire == 1U);
}

BOOST_AUTO_TEST_CASE(a_guest_not_ready_drops_and_counts) {
    guest.ready = false;
    port->inbox.push_back(tagged(control_vid, 0x0800));
    BOOST_TEST(!pump().has_value());
    BOOST_TEST(control->counters().dropped_not_ready == 1U);
}

// storage-vm-nvme task 5: storage VMs' ports beside helm's, one VLAN each.
BOOST_AUTO_TEST_CASE(ports_on_other_vlans_get_their_own_frames) {
    FakeGuest storage;
    auto second = std::make_unique<net::ControlPort>(*uplink, control_vid + 1);
    second->attach(storage);
    port->inbox.push_back(tagged(control_vid, 0x0806));
    port->inbox.push_back(tagged(control_vid + 1, 0x0800));
    BOOST_TEST(!pump().has_value());
    BOOST_TEST(guest.got.size() == 1U);
    BOOST_TEST_REQUIRE(storage.got.size() == 1U);
    BOOST_TEST((storage.got[0] == frame(0x0800)));
    // One going leaves the other's tap.
    second.reset();
    port->inbox.push_back(tagged(control_vid + 1, 0x0800));
    port->inbox.push_back(tagged(control_vid, 0x0800));
    BOOST_TEST(!pump().has_value());
    BOOST_TEST(guest.got.size() == 2U);
    BOOST_TEST(storage.got.size() == 1U);
}

BOOST_AUTO_TEST_CASE(removing_the_port_stops_the_tap) {
    control.reset();
    port->inbox.push_back(tagged(control_vid, 0x0800));
    BOOST_TEST(!pump().has_value());
    BOOST_TEST(uplink->counters().rx_vlan == 0U);
    BOOST_TEST(guest.got.empty());
}

BOOST_AUTO_TEST_SUITE_END()
