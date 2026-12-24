// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The split placement's sideband over a real link (.kiro/specs/
// bluefield2-control-card/ task 9): a control end and a data end of
// EthernetSidebandBinding, each on an AF_PACKET PacketLink, standing in
// for the direct cable between two cards. tests/sideband_ethernet_netns.sh
// makes the veth pair in a network namespace and runs this as root.
//
//   sideband_ethernet_peer CONTROL_IF DATA_IF
//
// Checks: the session opens; packets of every size cross both ways in
// order; a data end that restarts gets a new session and nothing of the
// old one is taken; a card with an unpinned key never opens one.

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "helm/frame_link.hpp"
#include "helm/sideband_ethernet.hpp"

namespace helm = ak::helm;
namespace sf = ak::helm::sideband_frame;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

[[noreturn]] auto fail(const std::string& what) -> void {
    std::fprintf(stderr, "FAIL: %s\n", what.c_str());
    std::exit(1);
}

auto packet(std::size_t payload, std::uint8_t fill) -> std::vector<std::byte> {
    std::vector<std::byte> p{std::byte{0x20}, std::byte{0x0F}, static_cast<std::byte>(payload + 5),
                             std::byte{0x21}, std::byte{0x01}, std::byte{0x00},
                             std::byte{0x00}, std::byte{0xC8}};
    p.resize(p.size() + payload, std::byte{fill});
    p.push_back(std::byte{0x5A});
    return p;
}

auto key(std::uint8_t fill) -> helm::SidebandKeyPair {
    std::array<std::byte, 32> secret{};
    secret.fill(std::byte{fill});
    auto k = helm::sideband_key_from(secret);
    if (!k) {
        fail("no X25519 key");
    }
    return *k;
}

auto pin(const helm::SidebandKeyPair& k) -> helm::EthernetSidebandBinding::AcceptPeer {
    return [p = k.public_key](const sf::PublicKey& got) { return got == p; };
}

auto open_link(const char* name) -> std::unique_ptr<helm::PacketLink> {
    auto l = helm::PacketLink::open(name);
    if (!l) {
        fail(std::string{"open "} + name + ": " + helm::to_string(l.error()));
    }
    return std::move(*l);
}

auto wait_open(helm::EthernetSidebandBinding& a, helm::EthernetSidebandBinding& b) -> bool {
    const auto deadline = Clock::now() + 5s;
    while (Clock::now() < deadline) {
        (void)a.receive(10ms);
        (void)b.receive(10ms);
        if (a.open() && b.open()) {
            return true;
        }
    }
    return false;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    if (argc != 3) {
        std::fprintf(stderr, "usage: sideband_ethernet_peer CONTROL_IF DATA_IF\n");
        return 2;
    }
    auto control_link = open_link(argv[1]);
    auto data_link = open_link(argv[2]);
    const auto ck = key(1);
    const auto dk = key(2);
    helm::EthernetSidebandBinding control{*control_link, sf::Role::control, 1, ck, pin(dk)};
    auto data =
        std::make_unique<helm::EthernetSidebandBinding>(*data_link, sf::Role::data, 1, dk, pin(ck));
    if (!wait_open(control, *data)) {
        fail("the session did not open");
    }
    std::puts("session open");

    for (std::size_t n = 0; n <= 250; n += 25) {
        const auto out = packet(n, static_cast<std::uint8_t>(n));
        if (!control.send(out)) {
            fail("control send " + std::to_string(n));
        }
        const auto got = data->receive(1s);
        if (!got || *got != out) {
            fail("data receive " + std::to_string(n));
        }
        if (!data->send(out)) {
            fail("data send " + std::to_string(n));
        }
        const auto back = control.receive(1s);
        if (!back || *back != out) {
            fail("control receive " + std::to_string(n));
        }
    }
    std::puts("packets cross both ways");

    // The data role restarts.
    data =
        std::make_unique<helm::EthernetSidebandBinding>(*data_link, sf::Role::data, 1, dk, pin(ck));
    if (!wait_open(control, *data) || control.stats().sessions < 2) {
        fail("no new session after the data end restarted");
    }
    if (!data->send(packet(4, 9))) {
        fail("send after restart");
    }
    const auto after = control.receive(1s);
    if (!after || *after != packet(4, 9)) {
        fail("receive after restart");
    }
    std::puts("a restarted data end gets a new session");

    // A card whose key the control end does not hold.
    data.reset();
    helm::EthernetSidebandBinding stranger{*data_link, sf::Role::data, 1, key(7), pin(ck)};
    const auto refused_before = control.stats().peers_refused;
    const auto deadline = Clock::now() + 1s;
    while (Clock::now() < deadline) {
        (void)stranger.receive(10ms);
        (void)control.receive(10ms);
    }
    if (stranger.open() || control.stats().peers_refused == refused_before) {
        fail("an unpinned card opened a session");
    }
    std::puts("an unpinned card is refused");
    return 0;
}
