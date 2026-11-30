// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the edge role's outside link (.kiro/specs/vpc-internet-gateways/
// task 6): ARP and neighbor discovery from the outside LAN, which anyone
// on it can send.
//
// The first byte picks the mode (routed or on-link) and which addresses
// are allocated; the rest is a run of frames, each a one-byte length then
// that many bytes (a frame's first byte also advances the clock). Between
// frames the link is ticked, sends an IPv4 frame to the internet, and in
// on-link mode learns which other edges are up. Checked on every pass:
// - every frame the link sends is at least an Ethernet header, from the
//   port's own MAC;
// - a learned neighbor is never a multicast or zero MAC, nor the port's
//   own;
// - an ARP reply or neighbor advertisement only ever claims the role's
//   own outside address or, in on-link mode, an allocated address this
//   role wins the rendezvous for.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <vector>

#include "../tests/edge_packets.hpp"
#include "oar/net/edge/outside_link.hpp"

namespace {

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace ep = ak::test::edge;

using Mac = net::MacAddress;

constexpr Mac own_mac{std::byte{0x02}, std::byte{0xED}, std::byte{0},
                      std::byte{0},    std::byte{0},    std::byte{1}};

auto check(bool ok) -> void {
    if (!ok) {
        std::abort();
    }
}

auto v6(std::uint8_t tail) -> net::Ipv6Address {  // 2001:db8:77::<tail>
    net::Ipv6Address a{std::byte{0x20}, std::byte{0x01}, std::byte{0x0D},
                       std::byte{0xB8}, std::byte{0},    std::byte{0x77}};
    a[15] = std::byte{tail};
    return a;
}

auto vtep(std::uint8_t tail) -> net::Ipv6Address {
    net::Ipv6Address v{std::byte{0xFD}};
    v[15] = std::byte{tail};
    return v;
}

auto key4(const ep::Ip4& a) -> net::EdgeAddress {
    net::EdgeAddress k{.family = 4, .address = {}};
    std::ranges::copy(a, k.address.begin());
    return k;
}

auto good_neighbor(const Mac& m) -> bool {
    const bool multicast = (std::to_integer<unsigned>(m[0]) & 1U) != 0;
    return !multicast && m != Mac{} && m != own_mac;
}

struct Port final : edge::OutsidePort {
    std::function<bool(const net::EdgeAddress&)> may_claim;
    auto send(std::span<const std::byte> frame) -> bool override {
        check(frame.size() >= 14);
        check(std::ranges::equal(frame.subspan(6, 6), own_mac));
        const auto type =
            (std::to_integer<unsigned>(frame[12]) << 8U) | std::to_integer<unsigned>(frame[13]);
        if (type == 0x0806 && frame.size() >= 42 && std::to_integer<unsigned>(frame[21]) == 2) {
            net::EdgeAddress a{.family = 4, .address = {}};
            std::ranges::copy(frame.subspan(28, 4), a.address.begin());
            check(may_claim(a));
        }
        if (type == 0x86DD && frame.size() >= 78 && std::to_integer<unsigned>(frame[54]) == 136) {
            net::EdgeAddress a{.family = 6, .address = {}};
            std::ranges::copy(frame.subspan(62, 16), a.address.begin());
            check(may_claim(a));
        }
        return true;
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 1) {
        return 0;
    }
    const bool on_link = (data[0] & 1U) != 0;
    std::set<net::EdgeAddress> allocated;
    // Addresses on the outside subnet the fuzzer may ask about.
    for (std::uint8_t i = 0; i < 7; ++i) {
        if ((data[0] & (2U << i)) != 0) {
            allocated.insert(key4(ep::ip4(192, 168, 77, static_cast<std::uint8_t>(10 + i))));
        }
    }
    Port port;
    const edge::OutsideLink* claimant = nullptr;
    port.may_claim = [&](const net::EdgeAddress& a) {
        if (a == key4(ep::ip4(192, 168, 77, 2)) ||
            a == net::EdgeAddress{.family = 6, .address = v6(2)}) {
            return true;
        }
        return on_link && allocated.contains(a) && claimant->owns(a);
    };
    edge::LinkClock::time_point now{std::chrono::seconds{1000}};
    edge::OutsideLinkConfig config;
    config.mode = on_link ? edge::EdgeMode::on_link : edge::EdgeMode::routed;
    config.mac = own_mac;
    config.outside4 = ep::ip4(192, 168, 77, 2);
    config.prefix4 = 24;
    config.outside6 = v6(2);
    config.prefix6 = 64;
    config.next_hop4 = ep::ip4(192, 168, 77, 1);
    config.next_hop6 = v6(1);
    config.self_vtep = vtep(1);
    config.max_neighbors = 8;
    edge::OutsideLink link{
        port, config, [&](const net::EdgeAddress& a) { return allocated.contains(a); },
        [&] { return std::vector<net::EdgeAddress>{allocated.begin(), allocated.end()}; }, now};
    claimant = &link;

    const auto out = ep::ethernet(
        ep::ipv4_packet(ep::ip4(192, 168, 77, 2), ep::ip4(8, 8, 8, 8), 6, ep::tcp(1, 2)));
    std::span<const std::uint8_t> rest{data + 1, size - 1};
    std::uint8_t pass = 0;
    while (!rest.empty()) {
        const std::size_t length = std::min<std::size_t>(rest[0], rest.size() - 1);
        const auto bytes = rest.subspan(1, length);
        rest = rest.subspan(1 + length);
        std::vector<std::byte> frame(bytes.size());
        std::ranges::transform(bytes, frame.begin(), [](std::uint8_t b) { return std::byte{b}; });
        if (!frame.empty()) {
            now += std::chrono::milliseconds{std::to_integer<unsigned>(frame[0]) * 500U};
        }
        (void)link.receive(frame, now);
        link.tick(now);
        (void)link.send(out);
        if (on_link && (pass++ % 4U) == 0) {
            std::vector<net::Ipv6Address> up{vtep(2)};
            if ((pass & 8U) != 0) {
                up.push_back(vtep(3));
            }
            link.set_lan_edges(up, now);
        }
        for (const auto& hop :
             {key4(config.next_hop4), net::EdgeAddress{.family = 6, .address = v6(1)}}) {
            if (const auto mac = link.neighbor(hop)) {
                check(good_neighbor(*mac));
            }
        }
        for (std::uint8_t i = 0; i < 16; ++i) {
            const auto a = key4(ep::ip4(192, 168, 77, static_cast<std::uint8_t>(10 + i)));
            if (const auto mac = link.neighbor(a)) {
                check(good_neighbor(*mac));
            }
        }
    }
    return 0;
}
