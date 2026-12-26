// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 5b: helm's ends of the kvm profile's
// vsock ports. VsockBinding carries a board's sideband packets, one
// VsockLink frame each, as hull's SidebandRelay sends them; RedialLink
// keeps the mailbox's link up across hull hanging up. Both run here on
// Unix streams, which is what Cloud Hypervisor gives hull's side.

#define BOOST_TEST_MODULE vsock_binding_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

#include <sys/socket.h>

#include "helm/mctp.hpp"
#include "helm/vsock_binding.hpp"
#include "helm/vsock_link.hpp"
#include "test_support.hpp"

using ak::helm::BindingError;
using ak::helm::RedialLink;
using ak::helm::VsockBinding;
using ak::helm::VsockLink;
using ak::helm::VsockListener;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

auto packet(std::size_t n, std::uint8_t fill) -> std::vector<std::byte> {
    return std::vector<std::byte>(n, std::byte{fill});
}

// helm's binding on one end of a socketpair, hull's relay end (a
// VsockLink) on the other.
struct Pair {
    std::unique_ptr<VsockBinding> helm;
    std::unique_ptr<VsockLink> hull;

    Pair() {
        std::array<int, 2> fds{};
        BOOST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.data()) == 0);
        auto a = VsockLink::adopt(fds[0], ak::helm::mctp::max_packet_size);
        auto b = VsockLink::adopt(fds[1], ak::helm::mctp::max_packet_size);
        BOOST_REQUIRE(a.has_value());
        BOOST_REQUIRE(b.has_value());
        helm = std::make_unique<VsockBinding>(std::move(*a));
        hull = std::move(*b);
    }

    // hull's next frame, waiting a little for it.
    [[nodiscard]] auto hull_receive() const -> std::optional<std::vector<std::byte>> {
        std::array<std::byte, ak::helm::mctp::max_packet_size> buf{};
        for (int i = 0; i < 100; ++i) {
            if (const auto n = hull->receive(buf)) {
                return std::vector<std::byte>(buf.begin(),
                                              buf.begin() + static_cast<std::ptrdiff_t>(*n));
            }
            ::usleep(1000);
        }
        return std::nullopt;
    }
};

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::string tmpl = (std::filesystem::temp_directory_path() / "ak-vsock-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(vsock_binding, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(packets_cross_whole_both_ways) {
    Pair p;
    const auto big = packet(ak::helm::mctp::max_packet_size, 0x5A);
    BOOST_REQUIRE(p.helm->send(big).has_value());
    BOOST_REQUIRE(p.helm->send(packet(3, 1)).has_value());
    BOOST_TEST((p.hull_receive() == big));
    BOOST_TEST((p.hull_receive() == packet(3, 1)));

    BOOST_REQUIRE(p.hull->send(packet(7, 2)));
    const auto got = p.helm->receive(1s);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((*got == packet(7, 2)));
}

BOOST_AUTO_TEST_CASE(receive_times_out_when_nothing_comes) {
    Pair p;
    const auto start = std::chrono::steady_clock::now();
    const auto got = p.helm->receive(30ms);
    BOOST_TEST((!got && got.error() == BindingError::timed_out));
    BOOST_TEST((std::chrono::steady_clock::now() - start >= 30ms));
    BOOST_TEST((!p.helm->receive(0ms) && p.helm->receive(0ms).error() == BindingError::timed_out));
}

BOOST_AUTO_TEST_CASE(an_oversized_packet_is_refused) {
    Pair p;
    const auto sent = p.helm->send(packet(ak::helm::mctp::max_packet_size + 1, 0));
    BOOST_TEST((!sent && sent.error() == BindingError::oversized));
    BOOST_TEST(!p.hull_receive().has_value());
}

BOOST_AUTO_TEST_CASE(hull_hanging_up_disconnects) {
    Pair p;
    BOOST_REQUIRE(p.hull->send(packet(4, 9)));
    p.hull.reset();
    // What came before the hang-up is still delivered.
    const auto first = p.helm->receive(1s);
    BOOST_REQUIRE(first.has_value());
    BOOST_TEST((*first == packet(4, 9)));
    const auto next = p.helm->receive(1s);
    BOOST_TEST((!next && next.error() == BindingError::disconnected));
    const auto sent = p.helm->send(packet(1, 0));
    BOOST_TEST((!sent && sent.error() == BindingError::disconnected));
}

BOOST_AUTO_TEST_CASE(nothing_listening_is_disconnected) {
    // No guest here: AF_VSOCK may not exist at all, and nothing listens.
    const auto b = VsockBinding::connect(1025);
    BOOST_TEST((!b && b.error() == BindingError::disconnected));
}

BOOST_AUTO_TEST_CASE(the_mailbox_link_dials_again_after_hull_hangs_up) {
    const TempDir dir;
    const auto path = (dir.path / "vsock.sock_1024").string();
    RedialLink link{[&path] { return VsockLink::connect_unix(path); }, 0ms};
    // Nothing listens yet: the link is down and says why.
    BOOST_TEST(!link.connected());
    BOOST_TEST(link.fd() == -1);
    BOOST_TEST(link.last_error().has_value());
    BOOST_TEST(link.stats().dial_failures == 1U);
    BOOST_TEST(!link.send(packet(2, 1)));

    auto listener = VsockListener::listen(path);
    BOOST_REQUIRE(listener.has_value());
    BOOST_TEST(link.send(packet(2, 1)));  // dials, then sends
    BOOST_TEST(link.connected());
    BOOST_TEST(link.stats().dials == 1U);
    auto hull = (*listener)->accept();
    BOOST_REQUIRE(hull.has_value());
    std::array<std::byte, 64> buf{};
    std::optional<std::size_t> n;
    for (int i = 0; i < 100 && !n; ++i) {
        n = (*hull)->receive(buf);
        ::usleep(1000);
    }
    BOOST_TEST((n == std::optional<std::size_t>{2}));

    // hull-agent restarts: the old connection goes, the next use dials.
    hull->reset();
    for (int i = 0; i < 100 && link.connected(); ++i) {
        (void)link.receive(buf);
        ::usleep(1000);
    }
    BOOST_TEST(link.send(packet(3, 2)));
    BOOST_TEST(link.stats().dials == 2U);
    auto again = (*listener)->accept();
    BOOST_TEST(again.has_value());
}

BOOST_AUTO_TEST_CASE(dials_wait_for_the_retry_interval) {
    const TempDir dir;
    const auto path = (dir.path / "none").string();
    RedialLink link{[&path] { return VsockLink::connect_unix(path); }, 1h};
    BOOST_TEST(!link.send(packet(1, 0)));
    std::array<std::byte, 8> buf{};
    BOOST_TEST(!link.receive(buf).has_value());
    BOOST_TEST(link.stats().dial_failures == 1U);  // once, at construction
}

BOOST_AUTO_TEST_SUITE_END()
