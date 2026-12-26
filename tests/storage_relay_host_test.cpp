// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 5: hull's end of a storage VM's relay.
// Cloud Hypervisor's hybrid vsock is played by a UNIX listener that answers
// CONNECT lines; the relay is the real one (storage_relay/relay.hpp), run
// in-process one step at a time.

#define BOOST_TEST_MODULE storage_relay_host_test
#include <boost/test/unit_test.hpp>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "hull/storage_relay/relay.hpp"
#include "hull/storage_relay_host.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace sr = ak::hull::storage_relay;
using ak::hull::Fd;
using ak::hull::VsockConnectError;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

struct TempDir {
    TempDir()
        : path{fs::temp_directory_path() /
               ("srh-" + std::to_string(::getpid()) + "-" +
                std::to_string(reinterpret_cast<std::uintptr_t>(this)))} {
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

auto connect_to(const fs::path& path) -> Fd {
    Fd fd{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    BOOST_TEST_REQUIRE(
        ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    return fd;
}

auto read_line(int fd) -> std::string {
    std::string line;
    char c = 0;
    while (::recv(fd, &c, 1, 0) == 1 && c != '\n') {
        line.push_back(c);
    }
    return line;
}

// Cloud Hypervisor's vsock socket for one connection: reads the CONNECT
// line, then answers with `reply` (empty: hangs up; nullopt: says nothing
// until the test is done).
class FakeVsock {
public:
    FakeVsock(const fs::path& socket, std::optional<std::string> reply)
        : _listener{ak::hull::listen_unix(socket, SOCK_STREAM).value()},
          _thread{[this, reply = std::move(reply)] {
              pollfd p{.fd = _listener.get(), .events = POLLIN, .revents = 0};
              if (::poll(&p, 1, 5000) != 1) {
                  return;
              }
              _peer = Fd{::accept4(_listener.get(), nullptr, nullptr, SOCK_CLOEXEC)};
              line = read_line(_peer.get());
              if (!reply) {
                  return;
              }
              if (reply->empty()) {
                  _peer = Fd{};
                  return;
              }
              static_cast<void>(::send(_peer.get(), reply->data(), reply->size(), MSG_NOSIGNAL));
          }} {}
    FakeVsock(const FakeVsock&) = delete;
    auto operator=(const FakeVsock&) -> FakeVsock& = delete;
    FakeVsock(FakeVsock&&) = delete;
    auto operator=(FakeVsock&&) -> FakeVsock& = delete;
    ~FakeVsock() { join(); }

    auto join() -> void {
        if (_thread.joinable()) {
            _thread.join();
        }
    }
    [[nodiscard]] auto peer() const -> int { return _peer.get(); }

    std::string line;

private:
    Fd _listener;
    Fd _peer;
    std::thread _thread;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(hybrid_vsock)

BOOST_AUTO_TEST_CASE(connect_takes_the_stream_after_ok,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const TempDir tmp;
    const auto socket = tmp.path / "vsock";
    FakeVsock vm{socket, std::string{"OK 1073741824\nhello"}};
    auto fd = ak::hull::hybrid_vsock_connect(socket, 4099, 2s);
    BOOST_TEST_REQUIRE(fd.has_value());
    vm.join();
    BOOST_TEST(vm.line == "CONNECT 4099");
    // The bytes after the answer are the stream's.
    std::array<char, 5> got{};
    pollfd p{.fd = fd->get(), .events = POLLIN, .revents = 0};
    BOOST_TEST(::poll(&p, 1, 2000) == 1);
    BOOST_TEST(::recv(fd->get(), got.data(), got.size(), 0) == 5);
    BOOST_TEST(std::string(got.data(), got.size()) == "hello");
}

BOOST_AUTO_TEST_CASE(connect_failures_are_told_apart,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const TempDir tmp;
    BOOST_TEST((ak::hull::hybrid_vsock_connect(tmp.path / "none", 1, 1s).error().error ==
                VsockConnectError::socket));
    {
        FakeVsock vm{tmp.path / "a", std::string{}};
        BOOST_TEST((ak::hull::hybrid_vsock_connect(tmp.path / "a", 1, 2s).error().error ==
                    VsockConnectError::refused));
    }
    {
        FakeVsock vm{tmp.path / "b", std::string{"NO\n"}};
        BOOST_TEST((ak::hull::hybrid_vsock_connect(tmp.path / "b", 1, 2s).error().error ==
                    VsockConnectError::refused));
    }
    {
        FakeVsock vm{tmp.path / "c", std::nullopt};
        const auto r = ak::hull::hybrid_vsock_connect(tmp.path / "c", 1, 100ms);
        BOOST_TEST((r.error().error == VsockConnectError::timeout));
    }
    BOOST_TEST(std::string{ak::hull::to_string(VsockConnectError::timeout)} ==
               "no vsock CONNECT answer");
}

BOOST_AUTO_TEST_CASE(a_guest_port_listens_beside_the_socket,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const TempDir tmp;
    const auto socket = tmp.path / "vsock";
    BOOST_TEST(ak::hull::hybrid_vsock_port_path(socket, 2049) == tmp.path / "vsock_2049");
    auto l = ak::hull::hybrid_vsock_listen(socket, 2049);
    BOOST_TEST_REQUIRE(l.has_value());
    struct stat st{};
    BOOST_TEST(::stat((tmp.path / "vsock_2049").c_str(), &st) == 0);
    BOOST_TEST((st.st_mode & 0777U) == 0600U);
    // A stale socket from an earlier run is replaced; a file that is not a
    // socket is not.
    l = ak::hull::hybrid_vsock_listen(socket, 2049);
    BOOST_TEST_REQUIRE(l.has_value());
    const auto client = connect_to(tmp.path / "vsock_2049");
    BOOST_TEST(client.get() >= 0);
    std::FILE* f = std::fopen((tmp.path / "plain").c_str(), "w");
    BOOST_TEST_REQUIRE(f != nullptr);
    BOOST_TEST(std::fclose(f) == 0);
    BOOST_TEST(ak::hull::listen_unix(tmp.path / "plain", SOCK_STREAM).error() == EEXIST);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(relay)

namespace {

constexpr std::uint64_t doorbell_size = 0x4000;

struct Fixture {
    TempDir tmp;
    std::optional<sr::Relay> relay;
    std::optional<ak::hull::StorageRelayHost> host;
    Fd doorbell;
    ak::hull::MemoryZone zone;

    Fixture() {
        // hull listens; the relay connects, as ak-storage-relay does.
        const auto control = tmp.path / "control";
        auto listener = ak::hull::listen_unix(control, SOCK_SEQPACKET).value();
        Fd relay_end{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, control.c_str(), sizeof(addr.sun_path) - 1);
        BOOST_TEST_REQUIRE(::connect(relay_end.get(), reinterpret_cast<const sockaddr*>(&addr),
                                     sizeof(addr)) == 0);
        auto h = ak::hull::StorageRelayHost::accept_relay(listener.get(), 1s);
        BOOST_TEST_REQUIRE(h.has_value());
        host.emplace(std::move(*h));
        relay.emplace(::dup(relay_end.get()));

        const auto db = tmp.path / "db";
        doorbell = Fd{::open(db.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600)};
        BOOST_TEST_REQUIRE(::ftruncate(doorbell.get(), doorbell_size) == 0);
        zone = {.id = "ak-mem0", .file = tmp.path / "zone-0", .size = 1U << 20U};
        Fd ram{::open(zone.file.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600)};
        BOOST_TEST_REQUIRE(::ftruncate(ram.get(), 1U << 20U) == 0);
    }

    auto step_until(auto done) -> bool {
        for (int i = 0; i < 50 && !done(); ++i) {
            relay->step(5);
        }
        return done();
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(window_tables_name_the_files,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const Fixture f;
    const std::vector zones{f.zone};
    const std::vector<std::uint32_t> ids{7};
    const auto table = ak::hull::relay_window_table(zones, ids);
    BOOST_TEST_REQUIRE(table.has_value());
    struct stat st{};
    BOOST_TEST_REQUIRE(::stat(f.zone.file.c_str(), &st) == 0);
    BOOST_TEST_REQUIRE(table->windows().size() == 1U);
    BOOST_TEST(table->windows()[0].file.ino == static_cast<std::uint64_t>(st.st_ino));
    BOOST_TEST(table->windows()[0].window == 7U);
    BOOST_TEST(table->windows()[0].size == f.zone.size);
    BOOST_TEST(ak::hull::relay_window_table(zones, std::vector<std::uint32_t>{}).error() == EINVAL);
    const std::vector missing{
        ak::hull::MemoryZone{.id = "x", .file = "/nonexistent", .size = 4096}};
    BOOST_TEST(ak::hull::relay_window_table(missing, ids).error() == ENOENT);
}

BOOST_AUTO_TEST_CASE(a_controller_is_served_and_reported,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Fixture f;
    const auto socket = f.tmp.path / "fn-0.sock";
    const auto table =
        ak::hull::relay_window_table(std::vector{f.zone}, std::vector<std::uint32_t>{1}).value();
    BOOST_TEST_REQUIRE(
        f.host->add_controller(3, socket, f.doorbell.get(), doorbell_size, table).has_value());
    BOOST_TEST_REQUIRE(f.step_until([&] { return f.relay->controller_count() == 1U; }));
    struct stat st{};
    BOOST_TEST(::stat(socket.c_str(), &st) == 0);
    BOOST_TEST((st.st_mode & 0777U) == 0600U);

    // The storage VM's stream, then the tenant, who hangs up.
    std::array<int, 2> pair{};
    BOOST_TEST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair.data()) == 0);
    const Fd storage{pair[0]};
    BOOST_TEST(f.host->storage_up(3, pair[1]).has_value());
    ::close(pair[1]);
    std::vector<ak::hull::RelayReport> reports;
    {
        const auto tenant = connect_to(socket);
        f.step_until([&] { return false; });
    }
    f.step_until([&] {
        BOOST_TEST(f.host->poll(reports));
        return !reports.empty();
    });
    BOOST_TEST_REQUIRE(!reports.empty());
    BOOST_TEST((reports.front().type == sr::ControlType::tenant_closed));
    BOOST_TEST(reports.front().controller == 3U);

    BOOST_TEST(f.host->storage_down(3).has_value());
    BOOST_TEST(f.host->remove_controller(3).has_value());
    BOOST_TEST(f.step_until([&] { return f.relay->controller_count() == 0U; }));
    auto notify = ak::hull::hybrid_vsock_listen(f.tmp.path / "vsock", 2049).value();
    BOOST_TEST(f.host->notify_listener(notify.get()).has_value());
    f.step_until([&] { return false; });
}

BOOST_AUTO_TEST_CASE(a_relay_that_goes_is_seen, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Fixture f;
    std::vector<ak::hull::RelayReport> reports;
    BOOST_TEST(f.host->poll(reports));
    f.relay.reset();
    BOOST_TEST(!f.host->poll(reports));
    BOOST_TEST(reports.empty());
}

BOOST_AUTO_TEST_SUITE_END()
