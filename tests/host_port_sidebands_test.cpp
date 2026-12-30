// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// HostPortSidebands (storage-vm-nvme task 19b): hull copies helm's
// sideband frames between the host port and each storage VM's vsock port
// 2050, filtered by magic and slot byte, and reconnects to a VM whose
// connection drops.

#define BOOST_TEST_MODULE host_port_sidebands_test
#include <boost/test/unit_test.hpp>

#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "helm/sideband_frame.hpp"
#include "helm/vsock_link.hpp"
#include "hull/host_port_sidebands.hpp"
#include "hull/storage_relay_host.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace sf = ak::helm::sideband_frame;
using ak::hull::Fd;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

struct TempDir {
    TempDir()
        : path{fs::temp_directory_path() / ("host_port_sidebands_" + std::to_string(::getpid()))} {
        fs::remove_all(path);
        fs::create_directories(path);
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    fs::path path;
};

// A storage VM's vsock: answers each CONNECT with OK, then for every
// payload it gets sends it back, and a copy with the slot byte one higher
// (a VM speaking for another VM's slot).
class FakeVm {
public:
    explicit FakeVm(const fs::path& socket)
        : _listener{ak::hull::listen_unix(socket, SOCK_STREAM).value()},
          _stop{::eventfd(0, EFD_CLOEXEC)},
          _thread{[this] { serve(); }} {}
    FakeVm(const FakeVm&) = delete;
    auto operator=(const FakeVm&) -> FakeVm& = delete;
    FakeVm(FakeVm&&) = delete;
    auto operator=(FakeVm&&) -> FakeVm& = delete;
    ~FakeVm() {
        static_cast<void>(::eventfd_write(_stop.get(), 1));
        _thread.join();
    }
    auto lines() -> std::vector<std::string> {
        const std::scoped_lock lock{_mutex};
        return _lines;
    }
    auto hang_up() -> void { _hang_up = true; }

private:
    auto serve() -> void {
        std::vector<std::unique_ptr<ak::helm::VsockLink>> links;
        for (;;) {
            std::vector<pollfd> p{pollfd{.fd = _listener.get(), .events = POLLIN, .revents = 0},
                                  pollfd{.fd = _stop.get(), .events = POLLIN, .revents = 0}};
            for (const auto& l : links) {
                p.push_back({.fd = l->fd(), .events = POLLIN, .revents = 0});
            }
            if (::poll(p.data(), p.size(), 20) < 0 || p[1].revents != 0) {
                return;
            }
            if (_hang_up.exchange(false)) {
                links.clear();
                continue;
            }
            if (p[0].revents != 0) {
                Fd peer{::accept4(_listener.get(), nullptr, nullptr, SOCK_CLOEXEC)};
                std::string line;
                char c = 0;
                while (::recv(peer.get(), &c, 1, 0) == 1 && c != '\n') {
                    line.push_back(c);
                }
                {
                    const std::scoped_lock lock{_mutex};
                    _lines.push_back(line);
                }
                static_cast<void>(::send(peer.get(), "OK 1\n", 5, MSG_NOSIGNAL));
                if (auto l = ak::helm::VsockLink::adopt(peer.release(), sf::max_frame_size)) {
                    links.push_back(std::move(*l));
                }
            }
            for (auto& l : links) {
                std::array<std::byte, sf::max_frame_size> buf{};
                while (const auto n = l->receive(buf)) {
                    auto frame = std::span{buf}.first(*n);
                    static_cast<void>(l->send(frame));
                    std::vector<std::byte> other{frame.begin(), frame.end()};
                    other[5] = static_cast<std::byte>(std::to_integer<int>(other[5]) + 1);
                    static_cast<void>(l->send(other));
                }
            }
        }
    }

    Fd _listener;
    Fd _stop;
    std::mutex _mutex;
    std::vector<std::string> _lines;
    std::atomic<bool> _hang_up{false};
    std::thread _thread;
};

// A hello frame from helm (role control) for `slot`, as it crosses the port.
auto hello(std::uint8_t slot) -> std::vector<std::byte> {
    const sf::Frame f{.slot = slot,
                      .body = sf::Hello{.role = sf::Role::control, .public_key = {}, .nonce = {}}};
    return sf::encode(f).value();
}

struct Harness {
    TempDir tmp;
    fs::path vsock{tmp.path / "sv-vsock"};
    std::vector<std::vector<std::byte>> to_port;
    ak::hull::HostPortSidebands sidebands{{2, 3},
                                          [this](std::span<const std::byte> f) {
                                              to_port.emplace_back(f.begin(), f.end());
                                              return true;
                                          },
                                          1s,
                                          20ms};

    template<typename F> auto step_until(F done) -> bool {
        const auto until = std::chrono::steady_clock::now() + 2s;
        while (std::chrono::steady_clock::now() < until) {
            sidebands.step();
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(5ms);
        }
        return false;
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(host_port_sidebands, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(frames_cross_for_the_vms_own_slot_only) {
    Harness h;
    // Hybrid vsock: CONNECT to the VMM's socket, port in the line.
    FakeVm vm{h.vsock};
    h.sidebands.storage_vm_up(2, h.vsock);
    BOOST_TEST_REQUIRE(h.sidebands.connected() == 1U);
    BOOST_TEST(vm.lines() == std::vector<std::string>{"CONNECT 2050"});

    const auto frame = hello(2);
    h.sidebands.from_port(frame);
    BOOST_TEST(h.sidebands.stats().to_vm == 1U);
    // Back from the VM: its own slot goes out on the port as it came; the
    // copy naming slot 3 is another VM's and is dropped.
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.sidebands.stats().dropped_vm == 1U; }));
    BOOST_TEST_REQUIRE(h.to_port.size() == 1U);
    BOOST_TEST((h.to_port[0] == frame));
    BOOST_TEST(h.sidebands.stats().to_helm == 1U);

    // A VM that is configured but not up, one that is not configured, and
    // a frame without the magic: dropped.
    h.sidebands.from_port(hello(3));
    h.sidebands.from_port(hello(9));
    auto bad = frame;
    bad[0] = std::byte{0};
    h.sidebands.from_port(bad);
    BOOST_TEST(h.sidebands.stats().dropped_port == 3U);
    BOOST_TEST(h.sidebands.stats().to_vm == 1U);
}

BOOST_AUTO_TEST_CASE(a_dropped_connection_is_made_again) {
    Harness h;
    FakeVm vm{h.vsock};
    h.sidebands.storage_vm_up(2, h.vsock);
    BOOST_TEST_REQUIRE(h.sidebands.connected() == 1U);
    vm.hang_up();
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.sidebands.stats().connections == 2U; }));
    BOOST_TEST(h.sidebands.connected() == 1U);
    h.sidebands.from_port(hello(2));
    BOOST_TEST(h.step_until([&] { return h.to_port.size() == 1U; }));
}

BOOST_AUTO_TEST_CASE(a_vm_that_goes_down_is_cut_off) {
    Harness h;
    FakeVm vm{h.vsock};
    h.sidebands.storage_vm_up(2, h.vsock);
    BOOST_TEST_REQUIRE(h.sidebands.connected() == 1U);
    BOOST_TEST(h.sidebands.fds().size() == 1U);
    h.sidebands.storage_vm_down(2);
    BOOST_TEST(h.sidebands.connected() == 0U);
    BOOST_TEST(h.sidebands.fds().empty());
    h.sidebands.from_port(hello(2));
    BOOST_TEST(h.sidebands.stats().dropped_port == 1U);
    // A number hull.conf does not have is never joined.
    h.sidebands.storage_vm_up(7, h.vsock);
    BOOST_TEST(h.sidebands.connected() == 0U);
}

BOOST_AUTO_TEST_SUITE_END()
