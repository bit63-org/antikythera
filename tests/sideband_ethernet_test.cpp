// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 9: the split placement's
// sideband. The frame codec against fixed vectors and strict decoding,
// and EthernetSidebandBinding over an in-memory link: the session, tags,
// pinning, replays, gaps and a restarted peer. tests/sideband_ethernet_
// netns.sh runs the same over AF_PACKET on a veth pair.

#define BOOST_TEST_MODULE sideband_ethernet_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "helm/frame_link.hpp"
#include "helm/sideband_ethernet.hpp"
#include "helm/sideband_frame.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace sf = ak::helm::sideband_frame;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

auto to_hex(std::span<const std::byte> b) -> std::string {
    static constexpr char digits[] = "0123456789abcdef";
    std::string s;
    for (const auto x : b) {
        s += digits[std::to_integer<unsigned>(x) >> 4U];
        s += digits[std::to_integer<unsigned>(x) & 0xFU];
    }
    return s;
}

// An SMBus packet: dest 0x20, MCTP, count, source 0x21, header, payload,
// PEC (not checked at this layer).
auto packet(std::size_t payload, std::uint8_t fill = 0xAB) -> std::vector<std::byte> {
    std::vector<std::byte> p{std::byte{0x20}, std::byte{0x0F}, static_cast<std::byte>(payload + 5),
                             std::byte{0x21}, std::byte{0x01}, std::byte{0x00},
                             std::byte{0x00}, std::byte{0xC8}};
    p.resize(p.size() + payload, std::byte{fill});
    p.push_back(std::byte{0x5A});
    return p;
}

// Both ends of a cable, in memory. Frames shorter than Ethernet's minimum
// arrive padded, as on a real link.
struct Cable {
    struct End final : helm::FrameLink {
        std::deque<std::vector<std::byte>>* in{nullptr};
        std::deque<std::vector<std::byte>>* out{nullptr};
        bool* cut{nullptr};
        auto send(std::span<const std::byte> payload) -> bool override {
            if (*cut) {
                return true;  // lost on the wire
            }
            std::vector<std::byte> f{payload.begin(), payload.end()};
            if (f.size() < sf::min_payload) {
                f.resize(sf::min_payload);
            }
            out->push_back(std::move(f));
            return true;
        }
        auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override {
            if (in->empty()) {
                return std::nullopt;
            }
            auto f = std::move(in->front());
            in->pop_front();
            std::copy_n(f.begin(), std::min(f.size(), buffer.size()), buffer.begin());
            return f.size();
        }
        [[nodiscard]] auto fd() const noexcept -> int override { return -1; }
    };
    std::deque<std::vector<std::byte>> to_control;
    std::deque<std::vector<std::byte>> to_data;
    bool cut{false};
    End control;
    End data;
    Cable() {
        control.in = &to_control;
        control.out = &to_data;
        control.cut = &cut;
        data.in = &to_data;
        data.out = &to_control;
        data.cut = &cut;
    }
};

auto key(std::uint8_t fill) -> helm::SidebandKeyPair {
    std::array<std::byte, 32> secret{};
    secret.fill(std::byte{fill});
    return helm::sideband_key_from(secret).value();
}

auto pin(const helm::SidebandKeyPair& k) -> helm::EthernetSidebandBinding::AcceptPeer {
    return [p = k.public_key](const sf::PublicKey& got) { return got == p; };
}

struct Pair {
    Cable cable;
    helm::SidebandKeyPair control_key = key(1);
    helm::SidebandKeyPair data_key = key(2);
    std::unique_ptr<helm::EthernetSidebandBinding> control;
    std::unique_ptr<helm::EthernetSidebandBinding> data;
    Pair() {
        control = std::make_unique<helm::EthernetSidebandBinding>(cable.control, sf::Role::control,
                                                                  3, control_key, pin(data_key));
        data = std::make_unique<helm::EthernetSidebandBinding>(cable.data, sf::Role::data, 3,
                                                               data_key, pin(control_key));
    }
    auto settle() -> void {
        for (int i = 0; i < 8; ++i) {
            control->poll();
            data->poll();
        }
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(frame, *boost::unit_test::timeout(unit_timeout_seconds))

// Fixed vectors: a hello from the control card for slot 3 (key 0x11 x 32,
// nonce 0x22 x 16), and data frame 7 carrying a 2-byte-payload packet
// under tag 0x33 x 16.
constexpr std::string_view hello_vector =
    "414b5342010300000000010000000000000011111111111111111111111111111111111111111111111111111111"
    "1111111122222222222222222222222222222222000000000000000000000000000000000";
constexpr std::string_view data_vector =
    "414b534201030700000020"
    "0f0721010000c8abab5a"
    "33333333333333333333333333333333";

BOOST_AUTO_TEST_CASE(vectors) {
    sf::Hello h{.role = sf::Role::control, .public_key = {}, .nonce = {}};
    h.public_key.fill(std::byte{0x11});
    h.nonce.fill(std::byte{0x22});
    const auto hello = sf::encode({.slot = 3, .body = h}).value();
    BOOST_TEST(hello.size() == sf::hello_frame_size);
    BOOST_TEST(to_hex(hello) == hello_vector.substr(0, 2 * sf::hello_frame_size));
    BOOST_TEST((sf::decode(hello).value() == sf::Frame{.slot = 3, .body = h}));

    sf::Data d{.seq = 7, .packet = packet(2), .tag = {}};
    d.tag.fill(std::byte{0x33});
    const auto data = sf::encode({.slot = 3, .body = d}).value();
    BOOST_TEST(to_hex(data) == data_vector);
    BOOST_TEST((sf::tag_input(data).size() == data.size() - sf::tag_size));
    // A short frame arrives padded to Ethernet's minimum: still the frame.
    auto padded = data;
    padded.resize(sf::min_payload);
    BOOST_TEST((sf::decode(padded).value() == sf::Frame{.slot = 3, .body = d}));
    const auto n = sf::gcm_nonce(0x01020304, 3, sf::Role::data);
    BOOST_TEST(to_hex(n) == "040302010302000000000000");
}

BOOST_AUTO_TEST_CASE(decoding_is_strict) {
    sf::Data d{.seq = 7, .packet = packet(2), .tag = {}};
    const auto good = sf::encode({.slot = 3, .body = d}).value();
    auto b = good;
    b[0] = std::byte{'X'};
    BOOST_TEST((sf::decode(b).error() == sf::FrameError::bad_magic));
    b = good;
    b[4] = std::byte{2};
    BOOST_TEST((sf::decode(b).error() == sf::FrameError::bad_version));
    BOOST_TEST((sf::decode(std::span{good}.first(9)).error() == sf::FrameError::truncated));
    BOOST_TEST(
        (sf::decode(std::span{good}.first(good.size() - 1)).error() == sf::FrameError::truncated));
    b = good;
    b[sf::header_size + 2] = std::byte{4};  // a count below the MCTP header
    BOOST_TEST((sf::decode(b).error() == sf::FrameError::bad_packet));
    b = good;
    b.resize(sf::min_payload);
    b.back() = std::byte{1};  // padding that is not zero
    BOOST_TEST((sf::decode(b).error() == sf::FrameError::trailing_bytes));
    b = good;
    b.resize(sf::min_payload + 1);  // past the minimum: not padding
    BOOST_TEST((sf::decode(b).error() == sf::FrameError::trailing_bytes));

    sf::Hello h;
    auto hello = sf::encode({.slot = 3, .body = h}).value();
    auto hb = hello;
    hb[sf::header_size] = std::byte{3};
    BOOST_TEST((sf::decode(hb).error() == sf::FrameError::bad_role));
    hb = hello;
    hb[sf::header_size + 1] = std::byte{1};
    BOOST_TEST((sf::decode(hb).error() == sf::FrameError::reserved_not_zero));
    hb = hello;
    hb.back() = std::byte{1};  // a hello's tag is zero
    BOOST_TEST((sf::decode(hb).error() == sf::FrameError::reserved_not_zero));
    BOOST_TEST(
        !sf::encode({.slot = 3, .body = sf::Data{.seq = 0, .packet = packet(1), .tag = {}}}));
    auto odd = packet(1);
    odd.push_back(std::byte{0});
    BOOST_TEST(!sf::encode({.slot = 3, .body = sf::Data{.seq = 1, .packet = odd, .tag = {}}}));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(binding, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_session_opens_and_carries_packets_both_ways) {
    Pair p;
    BOOST_TEST(!p.control->open());
    p.settle();
    BOOST_TEST_REQUIRE(p.control->open());
    BOOST_TEST_REQUIRE(p.data->open());
    BOOST_TEST(p.control->stats().sessions == 1U);
    BOOST_TEST(p.data->stats().sessions == 1U);
    for (std::size_t n : {1U, 40U, 250U}) {
        BOOST_REQUIRE(p.control->send(packet(n)).has_value());
        BOOST_TEST((p.data->receive(0ms).value() == packet(n)));
        BOOST_REQUIRE(p.data->send(packet(n, 0x01)).has_value());
        BOOST_TEST((p.control->receive(0ms).value() == packet(n, 0x01)));
    }
    BOOST_TEST((p.control->receive(0ms).error() == helm::BindingError::timed_out));
    BOOST_TEST((*p.control->peer_key() == p.data_key.public_key));
}

BOOST_AUTO_TEST_CASE(nothing_moves_before_the_session_or_with_a_stranger) {
    Pair p;
    p.cable.to_data.clear();  // control's hello never arrives
    BOOST_TEST((p.data->send(packet(4)).error() == helm::BindingError::timed_out));
    // A card that is not the pinned one: its hellos are refused.
    Cable c;
    helm::EthernetSidebandBinding control{c.control, sf::Role::control, 3, key(1), pin(key(2))};
    helm::EthernetSidebandBinding stranger{c.data, sf::Role::data, 3, key(9), pin(key(1))};
    for (int i = 0; i < 8; ++i) {
        control.poll();
        stranger.poll();
    }
    BOOST_TEST(!control.open());
    BOOST_TEST(control.stats().peers_refused >= 1U);
    // Two ends of the same role never pair; another slot is not ours.
    Cable c2;
    helm::EthernetSidebandBinding a{c2.control, sf::Role::data, 3, key(1), pin(key(2))};
    helm::EthernetSidebandBinding b{c2.data, sf::Role::data, 4, key(2), pin(key(1))};
    for (int i = 0; i < 8; ++i) {
        a.poll();
        b.poll();
    }
    BOOST_TEST(!a.open());
    BOOST_TEST(a.stats().other_slot >= 1U);
}

BOOST_AUTO_TEST_CASE(tampered_and_replayed_frames_are_dropped) {
    Pair p;
    p.settle();
    BOOST_REQUIRE(p.control->send(packet(8)).has_value());
    auto frame = p.cable.to_data.back();
    p.cable.to_data.back()[sf::header_size + 9] ^= std::byte{1};  // one payload bit
    BOOST_TEST((p.data->receive(0ms).error() == helm::BindingError::timed_out));
    BOOST_TEST(p.data->stats().bad_tags == 1U);
    // The untouched frame is still number 1, so it is taken...
    p.cable.to_data.push_back(frame);
    BOOST_TEST((p.data->receive(0ms).value() == packet(8)));
    // ...once.
    p.cable.to_data.push_back(frame);
    BOOST_TEST((p.data->receive(0ms).error() == helm::BindingError::timed_out));
    BOOST_TEST(p.data->stats().replays == 1U);
    BOOST_TEST(p.data->open());
}

BOOST_AUTO_TEST_CASE(a_gap_closes_and_reopens_the_session) {
    Pair p;
    p.settle();
    BOOST_REQUIRE(p.control->send(packet(4, 1)).has_value());
    p.cable.to_data.clear();  // frame 1 lost
    BOOST_REQUIRE(p.control->send(packet(4, 2)).has_value());
    BOOST_TEST((p.data->receive(0ms).error() == helm::BindingError::timed_out));
    BOOST_TEST(p.data->stats().gaps == 1U);
    p.settle();
    BOOST_TEST_REQUIRE(p.control->open());
    BOOST_TEST_REQUIRE(p.data->open());
    BOOST_TEST(p.control->stats().sessions == 2U);
    BOOST_REQUIRE(p.control->send(packet(4, 3)).has_value());
    BOOST_TEST((p.data->receive(0ms).value() == packet(4, 3)));
}

BOOST_AUTO_TEST_CASE(a_restarted_peer_gets_a_new_session) {
    Pair p;
    p.settle();
    BOOST_REQUIRE(p.data->send(packet(4)).has_value());
    BOOST_REQUIRE(p.control->receive(0ms).has_value());
    // The data role restarts: same key, new nonce, numbering from 1.
    p.data = std::make_unique<helm::EthernetSidebandBinding>(p.cable.data, sf::Role::data, 3,
                                                             p.data_key, pin(p.control_key));
    p.settle();
    BOOST_TEST_REQUIRE(p.data->open());
    BOOST_REQUIRE(p.data->send(packet(4, 7)).has_value());
    BOOST_TEST((p.control->receive(0ms).value() == packet(4, 7)));
    BOOST_REQUIRE(p.control->send(packet(4, 8)).has_value());
    BOOST_TEST((p.data->receive(0ms).value() == packet(4, 8)));
    // Frames of the old session do not verify in the new one.
    BOOST_TEST(p.control->stats().sessions == 2U);
}

BOOST_AUTO_TEST_CASE(a_lost_hello_is_answered_again) {
    Cable c;
    helm::SidebandKeyPair ck = key(1);
    helm::SidebandKeyPair dk = key(2);
    auto t = helm::EthernetSidebandBinding::Clock::time_point{};
    const auto clock = [&t] { return t; };
    helm::EthernetSidebandBinding control{c.control, sf::Role::control, 3, ck, pin(dk), 200ms,
                                          clock};
    c.to_data.clear();  // control's first hello is lost
    helm::EthernetSidebandBinding data{c.data, sf::Role::data, 3, dk, pin(ck), 200ms, clock};
    control.poll();  // data's hello: control opens and answers...
    BOOST_TEST(control.open());
    c.to_data.clear();  // ...and that answer is lost too
    data.poll();
    BOOST_TEST(!data.open());
    t += 200ms;
    data.poll();     // data says hello again
    control.poll();  // control answers, being open
    data.poll();
    BOOST_TEST(data.open());
    BOOST_REQUIRE(data.send(packet(4)).has_value());
    BOOST_TEST(control.receive(0ms).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
