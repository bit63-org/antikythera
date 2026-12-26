// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The underlay over an uplink oar-net owns (.kiro/specs/helm-kvm-guests/
// task 8): neighbor discovery for the VTEP and its next hops, framing,
// and what it accepts, over a simulated LAN of frame ports.

#define BOOST_TEST_MODULE uplink_endpoint_test
#include <boost/test/unit_test.hpp>

#include <sched.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <array>
#include <cstdlib>
#include <cstddef>
#include <deque>
#include <memory>
#include <optional>
#include <vector>

#include "oar/net/edge/frame_port.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/uplink_endpoint.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace nb = ak::oar::net::neighbor;
using ak::test::unit_timeout_seconds;
using Bytes = std::vector<std::byte>;

namespace {

auto v6(std::initializer_list<int> tail) -> net::Ipv6Address {
    // 2001:db8::<tail>
    net::Ipv6Address a{};
    a[0] = std::byte{0x20};
    a[1] = std::byte{0x01};
    a[2] = std::byte{0x0d};
    a[3] = std::byte{0xb8};
    std::size_t i = 16 - tail.size();
    for (int b : tail) {
        a.at(i++) = static_cast<std::byte>(b);
    }
    return a;
}

auto mac(int last) -> net::MacAddress {
    return {std::byte{0x02}, std::byte{0}, std::byte{0},
            std::byte{0},    std::byte{0}, static_cast<std::byte>(last)};
}

struct Lan;

// One station's port on a simulated LAN: every frame sent reaches every
// other station (the LAN is a hub), so solicitations to multicast and
// frames to the wrong MAC both arrive, as on a real segment's floods.
class FakePort final : public net::UplinkPort {
public:
    FakePort(Lan& lan, net::MacAddress m) : _lan{&lan}, _mac{m}, _fd{::eventfd(0, EFD_CLOEXEC)} {}
    FakePort(const FakePort&) = delete;
    auto operator=(const FakePort&) -> FakePort& = delete;
    FakePort(FakePort&&) = delete;
    auto operator=(FakePort&&) -> FakePort& = delete;
    ~FakePort() override { ::close(_fd); }

    auto send(std::span<const std::byte> frame) -> bool override;
    auto flush() -> void override {}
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
    bool refuse{false};

private:
    Lan* _lan;
    net::MacAddress _mac;
    int _fd;
};

struct Lan {
    std::vector<FakePort*> ports;
    auto deliver(const FakePort* from, std::span<const std::byte> frame) -> void {
        for (auto* p : ports) {
            if (p != from) {
                p->inbox.emplace_back(frame.begin(), frame.end());
            }
        }
    }
};

auto FakePort::send(std::span<const std::byte> frame) -> bool {
    if (refuse) {
        return false;
    }
    sent.emplace_back(frame.begin(), frame.end());
    _lan->deliver(this, frame);
    return true;
}

// A router on the LAN that answers solicitations for its address.
struct Gateway {
    net::Ipv6Address address;
    net::MacAddress mac;
    FakePort* port;

    auto answer() -> void {
        while (!port->inbox.empty()) {
            auto f = std::move(port->inbox.front());
            port->inbox.pop_front();
            auto ns = nb::parse_neighbor_solicitation(f);
            if (ns && ns->target_ip == address) {
                (void)port->send(nb::build_neighbor_advertisement(*ns, mac, true));
            } else if (!ns) {
                forwarded.push_back(std::move(f));
            }
        }
    }
    std::vector<Bytes> forwarded;
};

auto endpoint(FakePort*& raw, Lan& lan, int station, const net::UplinkEndpointConfig& config)
    -> std::unique_ptr<net::UplinkEndpoint> {
    auto port = std::make_unique<FakePort>(lan, mac(station));
    raw = port.get();
    lan.ports.push_back(raw);
    auto ep = net::UplinkEndpoint::create(std::move(port), config);
    BOOST_TEST_REQUIRE(ep.has_value());
    return std::move(*ep);
}

auto payload(int n) -> Bytes {
    return Bytes(static_cast<std::size_t>(n), std::byte{0x5A});
}

auto dst_mac(const Bytes& f) -> net::MacAddress {
    net::MacAddress m{};
    std::ranges::copy(std::span{f}.first(6), m.begin());
    return m;
}

}  // namespace

BOOST_AUTO_TEST_CASE(two_vteps_on_a_link_find_each_other,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Lan lan;
    FakePort* pa = nullptr;
    FakePort* pb = nullptr;
    auto a = endpoint(pa, lan, 1, {.vtep = v6({1}), .gateway = std::nullopt});
    auto b = endpoint(pb, lan, 2, {.vtep = v6({2}), .gateway = std::nullopt});

    // Unknown neighbor: dropped, and a solicitation goes out.
    BOOST_TEST(!a->send_to(v6({2}), 6081, 7, payload(100)));
    BOOST_TEST(a->counters().tx_unresolved == 1U);
    BOOST_TEST(a->link().counters().ns_sent == 1U);
    // b answers it (consumed, not returned) and learns a on the way.
    std::array<std::byte, 2048> buf{};
    BOOST_TEST(!b->receive(buf).has_value());
    BOOST_TEST(b->counters().rx_neighbor == 1U);
    BOOST_TEST(b->link().counters().na_replies == 1U);
    BOOST_TEST(!a->receive(buf).has_value());  // the advertisement
    BOOST_TEST((a->link().neighbor({.family = ak::proto::edge_family_ipv6, .address = v6({2})}) ==
                std::optional{mac(2)}));

    // Now it goes, to b's MAC, as Geneve's UDP, and b takes it.
    BOOST_TEST(a->send_to(v6({2}), 6081, 7, payload(100)));
    BOOST_TEST((dst_mac(pa->sent.back()) == mac(2)));
    const auto d = b->receive(buf);
    BOOST_TEST_REQUIRE(d.has_value());
    BOOST_TEST(d->size == 100U);
    BOOST_TEST((d->source == v6({1})));
    BOOST_TEST(d->source_port == 6081U);  // no source-port pool
    BOOST_TEST(!d->truncated);
    BOOST_TEST(b->counters().rx == 1U);
    // b already learned a from its solicitation: the reply goes at once.
    BOOST_TEST(b->send_to(v6({1}), 6081, 0, payload(10)));
    BOOST_TEST(a->receive(buf).has_value());
}

BOOST_AUTO_TEST_CASE(off_link_traffic_goes_to_the_gateway,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Lan lan;
    FakePort* pa = nullptr;
    auto gw_port = std::make_unique<FakePort>(lan, mac(0xFE));
    lan.ports.push_back(gw_port.get());
    Gateway gw{
        .address = v6({0xFF, 0xFE}), .mac = mac(0xFE), .port = gw_port.get(), .forwarded = {}};
    auto a = endpoint(
        pa, lan, 1,
        {.vtep = v6({1}), .gateway = gw.address, .source_port_base = 49152, .source_ports = 16});
    // The gateway is asked for at creation.
    BOOST_TEST(a->link().counters().ns_sent == 1U);
    gw.answer();
    std::array<std::byte, 2048> buf{};
    (void)a->receive(buf);
    BOOST_TEST(a->link().next_hop_resolved());

    net::Ipv6Address far = v6({9});
    far[2] = std::byte{0x0e};  // 2001:eb8::9, off the /64
    BOOST_TEST(a->send_to(far, 6081, 21, payload(64)));
    gw.answer();
    BOOST_TEST_REQUIRE(gw.forwarded.size() == 1U);
    const auto& f = gw.forwarded[0];
    BOOST_TEST((dst_mac(f) == mac(0xFE)));
    const auto parsed = net::packet::parse(f);
    BOOST_TEST_REQUIRE(parsed.has_value());
    BOOST_TEST((parsed->dst6 == far));
    BOOST_TEST(parsed->l4->src_port == 49152U + 21U % 16U);
    BOOST_TEST(parsed->l4->dst_port == 6081U);
}

BOOST_AUTO_TEST_CASE(only_good_datagrams_to_the_vtep_are_taken,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Lan lan;
    FakePort* pa = nullptr;
    auto a = endpoint(pa, lan, 1, {.vtep = v6({1}), .gateway = std::nullopt});
    std::array<std::byte, 64> small{};
    const auto good = [&](net::Ipv6Address dst, std::uint16_t port, int size) {
        return net::packet::build_ipv6_udp(mac(1), mac(2), v6({2}), dst, 6081, port, payload(size));
    };
    pa->inbox.push_back(good(v6({3}), 6081, 10));  // another address
    pa->inbox.push_back(good(v6({1}), 4789, 10));  // another port
    auto bad_sum = good(v6({1}), 6081, 10);
    bad_sum.back() ^= std::byte{1};
    pa->inbox.push_back(bad_sum);
    auto no_sum = good(v6({1}), 6081, 10);
    no_sum[14 + 40 + 6] = std::byte{0};
    no_sum[14 + 40 + 7] = std::byte{0};
    pa->inbox.push_back(no_sum);
    auto short_frame = good(v6({1}), 6081, 10);
    short_frame.resize(30);
    pa->inbox.push_back(short_frame);
    auto lying_length = good(v6({1}), 6081, 10);
    lying_length[14 + 4] = std::byte{0x10};  // payload length past the frame
    pa->inbox.push_back(lying_length);
    pa->inbox.push_back(good(v6({1}), 6081, 100));  // too big for the buffer
    pa->inbox.push_back(Bytes(60, std::byte{0}));   // not IPv6 at all
    const auto d = a->receive(small);
    BOOST_TEST_REQUIRE(d.has_value());
    BOOST_TEST(d->truncated);
    BOOST_TEST(d->size == small.size());
    BOOST_TEST(!a->receive(small).has_value());
    BOOST_TEST(a->counters().rx_other == 5U);
    BOOST_TEST(a->counters().rx_checksum == 2U);
    BOOST_TEST(a->counters().rx == 1U);
    // ARP on an IPv6-only uplink is dropped, never answered.
    pa->inbox.push_back(Bytes(60, std::byte{0}));
    auto& arp = pa->inbox.back();
    arp[12] = std::byte{0x08};
    arp[13] = std::byte{0x06};
    BOOST_TEST(!a->receive(small).has_value());
    BOOST_TEST(a->counters().rx_neighbor == 1U);
    BOOST_TEST(a->link().counters().arp_replies == 0U);
}

BOOST_AUTO_TEST_CASE(sends_stay_within_the_mtu_and_config_is_checked,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Lan lan;
    FakePort* pa = nullptr;
    FakePort* pb = nullptr;
    auto a = endpoint(pa, lan, 1, {.vtep = v6({1}), .gateway = std::nullopt, .mtu = 1280});
    auto b = endpoint(pb, lan, 2, {.vtep = v6({2}), .gateway = std::nullopt});
    std::array<std::byte, 2048> buf{};
    (void)a->send_to(v6({2}), 6081, 0, payload(1));
    (void)b->receive(buf);
    (void)a->receive(buf);
    BOOST_TEST(a->send_to(v6({2}), 6081, 0, payload(1280 - 48)));
    BOOST_TEST(!a->send_to(v6({2}), 6081, 0, payload(1280 - 47)));
    BOOST_TEST(a->counters().tx_too_big == 1U);
    pa->refuse = true;
    BOOST_TEST(!a->send_to(v6({2}), 6081, 0, payload(10)));
    BOOST_TEST(a->counters().tx_unresolved == 1U);  // only the first, unresolved send

    auto port = [&] { return std::make_unique<FakePort>(lan, mac(9)); };
    BOOST_TEST(!net::UplinkEndpoint::create(nullptr, {}).has_value());
    BOOST_TEST(!net::UplinkEndpoint::create(port(), {.vtep = v6({1}), .prefix = 0}).has_value());
    BOOST_TEST(!net::UplinkEndpoint::create(port(), {.vtep = v6({1}), .mtu = 1279}).has_value());
    BOOST_TEST(!net::UplinkEndpoint::create(
                    port(), {.vtep = v6({1}), .source_port_base = 65530, .source_ports = 10})
                    .has_value());
    net::Ipv6Address outside = v6({1});
    outside[7] = std::byte{1};  // 2001:db8:0:1::1, another /64
    const auto off = net::UplinkEndpoint::create(port(), {.vtep = v6({1}), .gateway = outside});
    BOOST_TEST_REQUIRE(!off.has_value());
    BOOST_TEST(off.error() == "the gateway is not inside the uplink prefix");
    BOOST_TEST(
        net::UplinkEndpoint::create(port(), {.vtep = v6({1}), .prefix = 48, .gateway = outside})
            .has_value());
}

// Over a real veth pair with AF_PACKET at both ends, in a private network
// namespace: the kernel has no IPv6 on either side (it may have none at
// all), so everything the two VTEPs exchange, neighbor discovery
// included, is their own.
BOOST_AUTO_TEST_CASE(two_vteps_over_a_veth_pair, *boost::unit_test::timeout(unit_timeout_seconds)) {
    if (::geteuid() != 0 || ::unshare(CLONE_NEWNET) != 0) {
        BOOST_TEST_MESSAGE("skipped: needs root for a network namespace");
        return;
    }
    // NOLINTBEGIN(concurrency-mt-unsafe,cert-env33-c)
    if (std::system("ip link add aku0 type veth peer name aku1") != 0) {
        BOOST_TEST_MESSAGE("skipped: could not create a veth pair");
        return;
    }
    static_cast<void>(std::system("sysctl -qw net.ipv6.conf.aku0.disable_ipv6=1 2>/dev/null"));
    static_cast<void>(std::system("sysctl -qw net.ipv6.conf.aku1.disable_ipv6=1 2>/dev/null"));
    BOOST_TEST_REQUIRE(std::system("ip link set aku0 up && ip link set aku1 up") == 0);
    // NOLINTEND(concurrency-mt-unsafe,cert-env33-c)
    const auto open = [](const char* name, net::Ipv6Address vtep) {
        auto port = net::edge::open_frame_port(name, net::edge::EdgeIo::packet, 0);
        BOOST_TEST_REQUIRE(port.has_value());
        auto ep = net::UplinkEndpoint::create(std::move(port->port),
                                              {.vtep = vtep, .gateway = std::nullopt});
        BOOST_TEST_REQUIRE(ep.has_value());
        return std::move(*ep);
    };
    auto a = open("aku0", v6({1}));
    auto b = open("aku1", v6({2}));
    std::array<std::byte, 2048> buf{};
    std::optional<net::Datagram> got;
    for (int i = 0; i < 200 && !got; ++i) {
        (void)a->send_to(v6({2}), 6081, 0, payload(300));
        a->flush();
        for (int j = 0; j < 20 && !got; ++j) {
            (void)a->receive(buf);  // the advertisement
            got = b->receive(buf);
            if (!got) {
                ::usleep(1000);
            }
        }
    }
    BOOST_TEST_REQUIRE(got.has_value());
    BOOST_TEST(got->size == 300U);
    BOOST_TEST((got->source == v6({1})));
    BOOST_TEST(b->link().counters().na_replies >= 1U);
}
