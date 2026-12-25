// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 2: the length-prefixed VsockLink that
// carries the mailbox frames between a helm guest and hull. The framing
// (lengths checked before the body, a bad length closing the link for
// good), the link on a Unix stream (partial reads and writes, a peer that
// hangs up, refused sends) and hull's listener. The mailbox cases
// themselves run over it in ethernet_mailbox_vsock_test.

#define BOOST_TEST_MODULE vsock_link_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

#include <sys/socket.h>

#include "helm/vsock_link.hpp"
#include "test_support.hpp"

using ak::helm::StreamDeframer;
using ak::helm::VsockLink;
using ak::helm::VsockListener;
using ak::test::unit_timeout_seconds;

namespace {

auto bytes(std::size_t n, std::uint8_t fill) -> std::vector<std::byte> {
    return std::vector<std::byte>(n, std::byte{fill});
}

auto length(std::uint16_t n) -> std::vector<std::byte> {
    return {static_cast<std::byte>(n & 0xFFU), static_cast<std::byte>(n >> 8U)};
}

// A VsockLink on one end of a socketpair; the raw fd of the other end.
struct Pair {
    std::unique_ptr<VsockLink> link;
    int raw{-1};

    explicit Pair(std::size_t max_payload = ak::helm::default_vsock_max_payload) {
        std::array<int, 2> fds{};
        BOOST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.data()) == 0);
        auto l = VsockLink::adopt(fds[0], max_payload);
        BOOST_REQUIRE(l.has_value());
        link = std::move(*l);
        raw = fds[1];
    }
    Pair(const Pair&) = delete;
    auto operator=(const Pair&) -> Pair& = delete;
    Pair(Pair&&) = delete;
    auto operator=(Pair&&) -> Pair& = delete;
    ~Pair() {
        if (raw >= 0) {
            ::close(raw);
        }
    }

    auto write(std::span<const std::byte> b) const -> void {
        BOOST_REQUIRE(::write(raw, b.data(), b.size()) == static_cast<ssize_t>(b.size()));
    }
    [[nodiscard]] auto read_all() const -> std::vector<std::byte> {
        std::vector<std::byte> out;
        std::array<std::byte, 4096> buf{};
        for (;;) {
            const auto n = ::recv(raw, buf.data(), buf.size(), MSG_DONTWAIT);
            if (n <= 0) {
                return out;
            }
            out.insert(out.end(), buf.begin(), buf.begin() + n);
        }
    }
    auto hang_up() -> void {
        ::close(raw);
        raw = -1;
    }
    [[nodiscard]] auto receive() const -> std::optional<std::vector<std::byte>> {
        std::array<std::byte, ak::helm::default_vsock_max_payload> buf{};
        const auto n = link->receive(buf);
        if (!n) {
            return std::nullopt;
        }
        return std::vector<std::byte>{buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*n)};
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(deframer, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(frames_round_trip_whatever_the_pieces) {
    const auto a = ak::helm::vsock_frame(bytes(3, 0xA1));
    const auto b = ak::helm::vsock_frame(bytes(274, 0xB2));
    BOOST_TEST(a.size() == 5U);
    BOOST_TEST((std::span{a}.first(2)[0] == std::byte{3}));
    std::vector<std::byte> stream = a;
    stream.insert(stream.end(), b.begin(), b.end());
    // Byte by byte: nothing comes out until a payload is whole.
    StreamDeframer d;
    std::vector<std::vector<std::byte>> out;
    for (const auto x : stream) {
        d.feed(std::span{&x, 1});
        while (auto p = d.next()) {
            out.push_back(std::move(*p));
        }
    }
    BOOST_REQUIRE(out.size() == 2U);
    BOOST_TEST((out[0] == bytes(3, 0xA1)));
    BOOST_TEST((out[1] == bytes(274, 0xB2)));
    BOOST_TEST(d.buffered() == 0U);
    // All at once: the same.
    StreamDeframer whole;
    whole.feed(stream);
    BOOST_TEST((whole.next() == bytes(3, 0xA1)));
    BOOST_TEST((whole.next() == bytes(274, 0xB2)));
    BOOST_TEST(!whole.next().has_value());
}

BOOST_AUTO_TEST_CASE(a_bad_length_breaks_it_before_the_body) {
    for (const std::uint16_t bad : {std::uint16_t{0}, std::uint16_t{1501}, std::uint16_t{0xFFFF}}) {
        StreamDeframer d;
        d.feed(length(bad));  // no body yet: refused on the length alone
        BOOST_TEST(!d.next().has_value());
        BOOST_TEST(d.broken());
        d.feed(ak::helm::vsock_frame(bytes(4, 1)));
        BOOST_TEST(!d.next().has_value());  // final
        BOOST_TEST(d.buffered() == 0U);
    }
    // The limit is the link's own.
    StreamDeframer small{274};
    small.feed(ak::helm::vsock_frame(bytes(275, 1)));
    BOOST_TEST(!small.next().has_value());
    BOOST_TEST(small.broken());
}

BOOST_AUTO_TEST_CASE(frames_only_what_fits) {
    BOOST_TEST(ak::helm::vsock_frame({}).empty());
    BOOST_TEST(ak::helm::vsock_frame(bytes(1501, 0)).empty());
    BOOST_TEST(ak::helm::vsock_frame(bytes(1500, 0)).size() == 1502U);
    BOOST_TEST(ak::helm::vsock_frame(bytes(200, 0), 100).empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(stream_link, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(sends_and_receives_framed_payloads) {
    Pair p;
    BOOST_TEST(p.link->send(bytes(18, 0x11)));
    BOOST_TEST(p.link->send(bytes(274, 0x22)));
    auto want = ak::helm::vsock_frame(bytes(18, 0x11));
    const auto second = ak::helm::vsock_frame(bytes(274, 0x22));
    want.insert(want.end(), second.begin(), second.end());
    BOOST_TEST((p.read_all() == want));

    BOOST_TEST(!p.receive().has_value());  // nothing yet
    const auto in = ak::helm::vsock_frame(bytes(46, 0x33));
    p.write(std::span{in}.first(10));
    BOOST_TEST(!p.receive().has_value());  // half a frame
    p.write(std::span{in}.subspan(10));
    BOOST_TEST((p.receive() == bytes(46, 0x33)));
    BOOST_TEST(p.link->stats().frames_in == 1U);
    BOOST_TEST(p.link->stats().frames_out == 2U);
    BOOST_TEST(!p.link->closed());
    BOOST_TEST(p.link->fd() >= 0);
}

BOOST_AUTO_TEST_CASE(a_short_buffer_gets_the_full_length) {
    Pair p;
    p.write(ak::helm::vsock_frame(bytes(300, 0x44)));
    std::array<std::byte, 16> small{};
    const auto n = p.link->receive(small);
    BOOST_REQUIRE(n.has_value());
    BOOST_TEST(*n == 300U);  // the caller drops it, as on a packet socket
    BOOST_TEST((small[0] == std::byte{0x44}));
}

BOOST_AUTO_TEST_CASE(a_bad_length_closes_the_link) {
    Pair p;
    auto stream = ak::helm::vsock_frame(bytes(8, 0x55));
    const auto bad = length(2000);
    stream.insert(stream.end(), bad.begin(), bad.end());
    p.write(stream);
    BOOST_TEST((p.receive() == bytes(8, 0x55)));  // the good frame first
    BOOST_TEST(!p.receive().has_value());
    BOOST_TEST(p.link->closed());
    BOOST_TEST(p.link->bad_length());
    BOOST_TEST(p.link->fd() == -1);
    BOOST_TEST(!p.link->send(bytes(4, 0)));
    BOOST_TEST(p.link->stats().send_refused == 1U);
}

BOOST_AUTO_TEST_CASE(a_hang_up_delivers_what_arrived_then_closes) {
    Pair p;
    auto stream = ak::helm::vsock_frame(bytes(5, 0x66));
    const auto second = ak::helm::vsock_frame(bytes(6, 0x67));
    stream.insert(stream.end(), second.begin(), second.end());
    p.write(stream);
    p.hang_up();
    BOOST_TEST((p.receive() == bytes(5, 0x66)));
    BOOST_TEST((p.receive() == bytes(6, 0x67)));
    BOOST_TEST(!p.receive().has_value());
    BOOST_TEST(p.link->closed());
    BOOST_TEST(!p.link->bad_length());
    BOOST_TEST(!p.link->send(bytes(4, 0)));
}

BOOST_AUTO_TEST_CASE(refuses_payloads_it_cannot_frame) {
    Pair p{274};
    BOOST_TEST(!p.link->send({}));
    BOOST_TEST(!p.link->send(bytes(275, 0)));
    BOOST_TEST(p.link->send(bytes(274, 0)));
    BOOST_TEST(p.link->stats().send_refused == 2U);
    BOOST_TEST(!p.link->closed());
}

BOOST_AUTO_TEST_CASE(a_slow_peer_backs_up_then_drains) {
    Pair p;
    int small = 4096;
    BOOST_REQUIRE(::setsockopt(p.link->fd(), SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
    // Fill the socket, then the link's own unsent bytes, until it refuses.
    std::size_t sent = 0;
    while (p.link->send(bytes(1000, 0x77))) {
        ++sent;
        BOOST_REQUIRE(sent < 1000U);
    }
    BOOST_TEST(p.link->unsent() > 0U);
    BOOST_TEST(p.link->stats().send_refused == 1U);
    BOOST_TEST(!p.link->closed());
    // The peer reads; the backlog drains on the link's next calls, and the
    // stream carries every accepted frame whole and in order.
    StreamDeframer d;
    std::size_t got = 0;
    for (int round = 0; round < 1000 && got < sent; ++round) {
        d.feed(p.read_all());
        (void)p.receive();
        while (auto f = d.next()) {
            BOOST_REQUIRE((*f == bytes(1000, 0x77)));
            ++got;
        }
    }
    BOOST_TEST(got == sent);
    BOOST_TEST(p.link->unsent() == 0U);
}

BOOST_AUTO_TEST_CASE(adopt_refuses_a_bad_fd) {
    BOOST_TEST(!VsockLink::adopt(-1).has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(listener, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(hands_out_each_connection) {
    const auto dir =
        std::filesystem::temp_directory_path() / ("ak-vsock-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    // Cloud Hypervisor's name for the host end of guest port 1024.
    const auto path = (dir / "helm-1.vsock_1024").string();
    {
        auto l = VsockListener::listen(path);
        BOOST_REQUIRE_MESSAGE(l.has_value(), (l ? std::string{} : to_string(l.error())));
        BOOST_TEST(!(*l)->accept().has_value());  // nobody yet
        auto guest = VsockLink::connect_unix(path);
        BOOST_REQUIRE(guest.has_value());
        auto host = (*l)->accept();
        BOOST_REQUIRE(host.has_value());
        BOOST_TEST((*guest)->send(bytes(18, 0x88)));
        std::array<std::byte, 64> buf{};
        std::optional<std::size_t> n;
        for (int i = 0; i < 100 && !n; ++i) {
            n = (*host)->receive(buf);
        }
        BOOST_REQUIRE(n.has_value());
        BOOST_TEST(*n == 18U);
        // A second listener on the same path replaces a stale socket file.
        auto again = VsockListener::listen(path);
        BOOST_TEST(again.has_value());
    }
    BOOST_TEST(!std::filesystem::exists(path));  // removed with the listener
    BOOST_TEST(!VsockListener::listen(std::string(200, 'x')).has_value());
    BOOST_TEST(!VsockLink::connect_unix((dir / "nobody").string()).has_value());
    std::filesystem::remove_all(dir);
}

// Where the kernel has no vsock (most CI runners), connecting fails with
// an error instead of a link; inside a guest it reaches hull.
BOOST_AUTO_TEST_CASE(vsock_connect_fails_cleanly_without_a_host) {
    auto l = VsockLink::connect_vsock(ak::helm::vsock_host_cid, 0x7FFF'FFF0);
    if (!l) {
        BOOST_TEST(!l.error().step.empty());
        BOOST_TEST(l.error().error != 0);
    }
}

BOOST_AUTO_TEST_SUITE_END()
