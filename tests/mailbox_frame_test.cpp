// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/dpu-profiles/ Requirement 2.1, task 3: the Ethernet mailbox
// frame. Its documented layout, a round trip of every kind, Ethernet's
// zero padding on short frames, and refusal of everything else.

#define BOOST_TEST_MODULE mailbox_frame_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

#include "helm/mailbox_frame.hpp"
#include "test_support.hpp"

namespace mf = ak::helm::mailbox_frame;
using ak::test::unit_timeout_seconds;
using mf::FrameError;
using mf::FrameKind;

namespace {

auto slot_of(std::byte fill) -> ak::helm::mailbox::Slot {
    ak::helm::mailbox::Slot s{};
    s.fill(fill);
    return s;
}

auto error(const std::vector<std::byte>& b) -> FrameError {
    const auto f = mf::decode(b);
    BOOST_REQUIRE(!f.has_value());
    return f.error();
}

auto bytes(std::initializer_list<int> v) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (const int b : v) {
        out.push_back(static_cast<std::byte>(b));
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(mailbox_frame, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(encodes_the_documented_layout) {
    const auto ack = mf::encode({.kind = FrameKind::ack,
                                 .epoch = 0x0102'0304,
                                 .doorbell = 0x0A0B'0C0D,
                                 .acked = FrameKind::response});
    const auto want = bytes({'A',  'K',  'M',  'B', 1, 4, 0x04, 0x03, 0x02, 0x01, 0x0D,
                             0x0C, 0x0B, 0x0A, 0,   0, 1, 0,    2,    0,    0,    0});
    BOOST_TEST((ack == want));
    BOOST_TEST(ack.size() == mf::header_size + mf::ack_body_size);

    const auto cmd = mf::encode(
        {.kind = FrameKind::command, .epoch = 9, .doorbell = 3, .slot = slot_of(std::byte{0x5A})});
    BOOST_TEST(cmd.size() == mf::data_frame_size);
    BOOST_TEST((cmd[5] == std::byte{1}));
    BOOST_TEST((cmd[mf::header_size] == std::byte{0x5A}));
    BOOST_TEST((cmd.back() == std::byte{0x5A}));

    const auto hello = mf::encode({.kind = FrameKind::hello, .epoch = 9, .doorbell = 77});
    BOOST_TEST(hello.size() == mf::header_size);
    BOOST_TEST((hello[0x0A] == std::byte{0}));  // hello carries no doorbell
}

BOOST_AUTO_TEST_CASE(every_kind_round_trips) {
    for (const auto k : {FrameKind::command, FrameKind::response, FrameKind::event}) {
        const mf::Frame f{
            .kind = k, .epoch = 7, .doorbell = 0xFFFF'FFFF, .slot = slot_of(std::byte{0x11})};
        BOOST_TEST((mf::decode(mf::encode(f)) == f));
    }
    for (const auto k :
         {FrameKind::command, FrameKind::response, FrameKind::event, FrameKind::hello}) {
        const mf::Frame f{.kind = FrameKind::ack, .epoch = 7, .doorbell = 4, .acked = k};
        BOOST_TEST((mf::decode(mf::encode(f)) == f));
    }
    const mf::Frame hello{.kind = FrameKind::hello, .epoch = 7};
    BOOST_TEST((mf::decode(mf::encode(hello)) == hello));
}

BOOST_AUTO_TEST_CASE(short_frames_may_carry_ethernet_padding) {
    auto ack = mf::encode({.kind = FrameKind::ack, .epoch = 1, .doorbell = 1});
    ack.resize(mf::min_payload, std::byte{0});
    BOOST_TEST(mf::decode(ack).has_value());
    ack.back() = std::byte{1};
    BOOST_TEST((error(ack) == FrameError::trailing_bytes));
    ack.back() = std::byte{0};
    ack.push_back(std::byte{0});  // beyond the minimum payload
    BOOST_TEST((error(ack) == FrameError::trailing_bytes));

    auto cmd = mf::encode({.kind = FrameKind::command, .epoch = 1, .doorbell = 1});
    cmd.push_back(std::byte{0});
    BOOST_TEST((error(cmd) == FrameError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(refuses_bad_frames) {
    const auto good = mf::encode({.kind = FrameKind::response, .epoch = 1, .doorbell = 1});
    BOOST_TEST((error({}) == FrameError::truncated));
    BOOST_TEST((error({good.begin(), good.begin() + 17}) == FrameError::truncated));
    BOOST_TEST((error({good.begin(), good.end() - 1}) == FrameError::truncated));
    auto b = good;
    b[0] = std::byte{'X'};
    BOOST_TEST((error(b) == FrameError::bad_magic));
    b = good;
    b[4] = std::byte{2};
    BOOST_TEST((error(b) == FrameError::bad_version));
    for (const int k : {0, 200, 255}) {
        b = good;
        b[5] = static_cast<std::byte>(k);
        BOOST_TEST((error(b) == FrameError::unknown_kind));
    }
    b = good;
    b[0x0E] = std::byte{1};  // chunk 1
    BOOST_TEST((error(b) == FrameError::bad_chunking));
    b = good;
    b[0x10] = std::byte{2};  // two chunks
    BOOST_TEST((error(b) == FrameError::bad_chunking));

    const auto ack = mf::encode({.kind = FrameKind::ack, .epoch = 1, .doorbell = 1});
    b = ack;
    b[mf::header_size] = std::byte{4};  // an ack of an ack
    BOOST_TEST((error(b) == FrameError::unknown_kind));
    b = ack;
    b[mf::header_size + 3] = std::byte{1};
    BOOST_TEST((error(b) == FrameError::reserved_not_zero));

    b = mf::encode({.kind = FrameKind::hello, .epoch = 1});
    b[0x0A] = std::byte{1};
    BOOST_TEST((error(b) == FrameError::reserved_not_zero));
    BOOST_TEST(mf::to_string(FrameError::bad_chunking) == std::string_view{"bad_chunking"});
}

// The provisioning frame for an HTTP-booted host, asked for before the
// boot epoch is known (Clark's choice, 2026-12-25).
BOOST_AUTO_TEST_CASE(provision_frames_go_before_the_epoch) {
    const mf::Frame request{.kind = FrameKind::provision_request, .doorbell = 3};
    BOOST_TEST((mf::decode(mf::encode(request)) == request));
    std::vector<std::byte> frame(0x28, std::byte{0x5A});
    const mf::Frame answer{.kind = FrameKind::provision, .doorbell = 3, .provisioning = frame};
    const auto wire = mf::encode(answer);
    BOOST_TEST(wire.size() == mf::header_size + mf::provision_body_size);
    BOOST_TEST((wire[mf::header_size] == std::byte{0x28}));
    BOOST_TEST((mf::decode(wire) == answer));
    const mf::Frame none{.kind = FrameKind::provision, .doorbell = 1};
    BOOST_TEST((mf::decode(mf::encode(none)) == none));

    // An epoch, given or not, is never sent; one received is refused.
    auto withepoch = mf::encode({.kind = FrameKind::provision_request, .epoch = 9, .doorbell = 1});
    BOOST_TEST((withepoch[0x06] == std::byte{0}));
    withepoch[0x06] = std::byte{9};
    BOOST_TEST((error(withepoch) == FrameError::reserved_not_zero));
    auto b = wire;
    b[mf::header_size] = std::byte{65};  // longer than the body holds
    BOOST_TEST((error(b) == FrameError::reserved_not_zero));
    b = wire;
    b[mf::header_size + 2] = std::byte{1};  // rsvd
    BOOST_TEST((error(b) == FrameError::reserved_not_zero));
    b = wire;
    b.back() = std::byte{1};  // past the frame's length
    BOOST_TEST((error(b) == FrameError::reserved_not_zero));
    BOOST_TEST((error({wire.begin(), wire.end() - 1}) == FrameError::truncated));
}

BOOST_AUTO_TEST_CASE(counts_compare_with_wraparound) {
    BOOST_TEST(mf::after(2, 1));
    BOOST_TEST(!mf::after(1, 1));
    BOOST_TEST(!mf::after(1, 2));
    BOOST_TEST(mf::after(0, 0xFFFF'FFFF));
    BOOST_TEST(!mf::after(0xFFFF'FFFF, 0));
}

BOOST_AUTO_TEST_SUITE_END()
