// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 5: the storage VMs in hull-agent's
// kvm loop (hull/storage_vm_host.hpp). The storage VM supervisor is the
// real one over a fake VMM whose vsock is a UNIX listener that answers
// CONNECT lines and then echoes; helm's guest is a VsockLink on the port
// hull listens on for it.

#define BOOST_TEST_MODULE storage_vm_host_test
#include <boost/test/unit_test.hpp>

#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "helm/vsock_link.hpp"
#include "hull/guest_sidebands.hpp"
#include "hull/storage_attach.hpp"
#include "hull/storage_relay_host.hpp"
#include "hull/storage_vm_host.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
using ak::hull::Fd;
using ak::hull::StorageVmRule;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

struct TempDir {
    TempDir()
        : path{fs::temp_directory_path() / ("storage_vm_host_" + std::to_string(::getpid()))} {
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

// The storage VM's vsock: answers each CONNECT with OK, records the line,
// then echoes what the stream carries until it closes.
class EchoVsock {
public:
    explicit EchoVsock(const fs::path& socket)
        : _listener{ak::hull::listen_unix(socket, SOCK_STREAM).value()},
          _stop{::eventfd(0, EFD_CLOEXEC)},
          _thread{[this] { serve(); }} {
        // Cloud Hypervisor makes it with the VMM's umask.
        static_cast<void>(::chmod(socket.c_str(), 0755));
    }
    EchoVsock(const EchoVsock&) = delete;
    auto operator=(const EchoVsock&) -> EchoVsock& = delete;
    EchoVsock(EchoVsock&&) = delete;
    auto operator=(EchoVsock&&) -> EchoVsock& = delete;
    ~EchoVsock() {
        static_cast<void>(::eventfd_write(_stop.get(), 1));
        _thread.join();
    }
    auto lines() -> std::vector<std::string> {
        const std::scoped_lock lock{_mutex};
        return _lines;
    }
    // Closes every stream it holds (the storage VM went away).
    auto hang_up() -> void { _hang_up = true; }

private:
    auto serve() -> void {
        std::vector<Fd> streams;
        for (;;) {
            std::vector<pollfd> p{pollfd{.fd = _listener.get(), .events = POLLIN, .revents = 0},
                                  pollfd{.fd = _stop.get(), .events = POLLIN, .revents = 0}};
            for (const auto& s : streams) {
                p.push_back({.fd = s.get(), .events = POLLIN, .revents = 0});
            }
            if (::poll(p.data(), p.size(), 50) < 0 || p[1].revents != 0) {
                return;
            }
            if (_hang_up) {
                streams.clear();
                continue;
            }
            // Only the streams p was built with: one accepted below has
            // no pollfd yet.
            const std::size_t polled = streams.size();
            if (p[0].revents != 0) {
                Fd peer{::accept4(_listener.get(), nullptr, nullptr, SOCK_CLOEXEC)};
                std::string line;
                char c = 0;
                while (::recv(peer.get(), &c, 1, 0) == 1 && c != '\n') {
                    line.push_back(c);
                }
                {
                    // Before the answer, so a caller that has its OK sees
                    // the line.
                    const std::scoped_lock lock{_mutex};
                    _lines.push_back(line);
                }
                static_cast<void>(::send(peer.get(), "OK 1\n", 5, MSG_NOSIGNAL));
                streams.push_back(std::move(peer));
            }
            for (std::size_t i = 0; i < polled; ++i) {
                if (p[2 + i].revents == 0) {
                    continue;
                }
                std::array<char, 4096> buf{};
                const auto n = ::recv(streams[i].get(), buf.data(), buf.size(), MSG_DONTWAIT);
                if (n > 0) {
                    static_cast<void>(::send(streams[i].get(), buf.data(),
                                             static_cast<std::size_t>(n), MSG_NOSIGNAL));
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

class FakeVm final : public ak::hull::StorageVm {
public:
    FakeVm(fs::path vsock, const bool* boots)
        : _vsock{std::move(vsock)}, _boots{boots}, _fd{::eventfd(0, EFD_CLOEXEC)} {}
    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd.get(); }
    [[nodiscard]] auto booted() -> bool override { return *_boots; }
    [[nodiscard]] auto add_window(std::uint32_t /*w*/, const fs::path& /*f*/, std::uint64_t /*s*/)
        -> bool override {
        return true;
    }
    [[nodiscard]] auto remove_window(std::uint32_t /*w*/) -> bool override { return true; }
    [[nodiscard]] auto set_memlock(std::uint64_t /*b*/) -> bool override { return true; }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return ::getgid(); }
    [[nodiscard]] auto vsock_socket() const -> fs::path override { return _vsock; }
    auto revoke_all() -> void override {}
    auto kill() -> void override {}
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return 0; }
    // The VMM exits: its pidfd becomes readable.
    auto exit() -> void { static_cast<void>(::eventfd_write(_fd.get(), 1)); }

private:
    fs::path _vsock;
    const bool* _boots;
    Fd _fd;
};

class FakeVmLauncher final : public ak::hull::StorageVmLauncher {
public:
    explicit FakeVmLauncher(fs::path vsock) : _vsock{std::move(vsock)} {}
    FakeVm* live{nullptr};
    int launches{0};
    bool boots{true};  // whether its VMs have booted
    auto launch(const StorageVmRule& /*rule*/, std::span<const ak::hull::HelmFunction> /*f*/)
        -> std::expected<std::unique_ptr<ak::hull::StorageVm>, ak::hull::LaunchFailure> override {
        ++launches;
        auto vm = std::make_unique<FakeVm>(_vsock, &boots);
        live = vm.get();
        return vm;
    }

private:
    fs::path _vsock;
};

// No relay: these cases have no controllers.
class NoRelays final : public ak::hull::RelayLauncher {
public:
    auto launch(std::uint8_t /*number*/, const fs::path& /*control*/)
        -> std::expected<std::unique_ptr<ak::hull::RelayProcess>, int> override {
        return std::unexpected(ENOSYS);
    }
};

struct Harness {
    TempDir tmp;
    StorageVmRule rule{.number = 2, .cpus = {6, 7, 8}, .slot = 10, .functions = 1};
    fs::path vsock{tmp.path / "sv-vsock"};
    fs::path helm_vsock{tmp.path / "helm-vsock"};
    EchoVsock storage_vm{vsock};
    FakeVmLauncher vm_launcher{vsock};
    ak::hull::StorageVmSupervisor vms{{.vms = {{.rule = rule, .functions = {}}}, .retry = 10ms},
                                      vm_launcher};
    NoRelays relays;
    std::vector<std::uint8_t> numbers{2};
    ak::hull::StorageAttach attach{
        {.run_dir = tmp.path / "run", .doorbell_dir = tmp.path / "db", .connect_timeout = 2s},
        vms,
        relays,
        numbers};
    std::vector<std::string> logs;
    ak::hull::StorageVmHost host{{.numbers = numbers,
                                  .connect_timeout = 2s,
                                  .log = [this](const std::string& line) { logs.push_back(line); }},
                                 vms,
                                 attach};
    ak::hull::GuestSidebands sidebands{numbers, 2s};
    Harness() { host.set_sidebands(&sidebands); }

    [[nodiscard]] auto sideband_path() const -> std::string {
        return ak::hull::hybrid_vsock_port_path(helm_vsock,
                                                ak::hull::storage_vm_sideband_vsock_port(2))
            .string();
    }
    // Steps the host until `done` or two seconds pass.
    template<typename F> auto step_until(F done) -> bool {
        const auto until = std::chrono::steady_clock::now() + 2s;
        while (std::chrono::steady_clock::now() < until) {
            host.step();
            if (done()) {
                return true;
            }
            std::this_thread::sleep_for(5ms);
        }
        return false;
    }
};

// Sends `payload` on `link` and waits for it to come back.
auto round_trip(Harness& h, ak::helm::VsockLink& link, std::span<const std::byte> payload)
    -> std::optional<std::vector<std::byte>> {
    if (!link.send(payload)) {
        return std::nullopt;
    }
    std::vector<std::byte> buf(2048);
    std::optional<std::size_t> got;
    const bool ok = h.step_until([&] {
        got = link.receive(buf);
        return got.has_value();
    });
    if (!ok || !got) {
        return std::nullopt;
    }
    buf.resize(*got);
    return buf;
}

}  // namespace

BOOST_AUTO_TEST_CASE(port_numbers_are_past_the_boards) {
    BOOST_TEST(ak::hull::storage_vm_sideband_vsock_port(1) == 1041U);
    BOOST_TEST(ak::hull::storage_vm_sideband_vsock_port(8) == 1048U);
}

BOOST_AUTO_TEST_CASE(helm_reaches_a_storage_vms_sideband,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.host.vsock(2).has_value(); }));
    // The agent took the VMM's socket for itself.
    struct stat st{};
    BOOST_TEST_REQUIRE(::stat(h.vsock.c_str(), &st) == 0);
    BOOST_TEST((st.st_mode & 0777U) == 0600U);
    BOOST_TEST(st.st_uid == ::geteuid());

    h.sidebands.on_promoted(h.helm_vsock);
    BOOST_TEST_REQUIRE(::stat(h.sideband_path().c_str(), &st) == 0);
    BOOST_TEST((st.st_mode & 0777U) == 0666U);  // the helm guest's VMM connects as its own UID

    auto link = ak::helm::VsockLink::connect_unix(h.sideband_path());
    BOOST_TEST_REQUIRE(link.has_value());
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.sidebands.relays() == 1; }));
    BOOST_TEST((h.storage_vm.lines() == std::vector<std::string>{"CONNECT 2050"}));

    const std::array<std::byte, 3> packet{std::byte{1}, std::byte{2}, std::byte{3}};
    const auto echoed = round_trip(h, **link, packet);
    BOOST_TEST_REQUIRE(echoed.has_value());
    BOOST_TEST((*echoed == std::vector<std::byte>(packet.begin(), packet.end())));
    BOOST_TEST(h.sidebands.stats().sideband_connections == 1U);

    // The storage VM drops its end: the relay goes, and helm's link closes.
    h.storage_vm.hang_up();
    BOOST_TEST(h.step_until([&] { return h.sidebands.relays() == 0; }));
    std::array<std::byte, 16> buf{};
    BOOST_TEST(h.step_until([&] {
        static_cast<void>((*link)->receive(buf));
        return (*link)->closed();
    }));
}

BOOST_AUTO_TEST_CASE(a_connection_while_the_storage_vm_is_down_is_closed,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.vm_launcher.boots = false;
    h.sidebands.on_promoted(h.helm_vsock);
    auto link = ak::helm::VsockLink::connect_unix(h.sideband_path());
    BOOST_TEST_REQUIRE(link.has_value());
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.sidebands.stats().sideband_failures == 1; }));
    std::array<std::byte, 16> buf{};
    BOOST_TEST(h.step_until([&] {
        static_cast<void>((*link)->receive(buf));
        return (*link)->closed();
    }));
    BOOST_TEST(h.storage_vm.lines().empty());

    // Booted: helm's next dial is joined.
    h.vm_launcher.boots = true;
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.host.vsock(2).has_value(); }));
    auto again = ak::helm::VsockLink::connect_unix(h.sideband_path());
    BOOST_TEST_REQUIRE(again.has_value());
    BOOST_TEST(h.step_until([&] { return h.sidebands.relays() == 1; }));
}

BOOST_AUTO_TEST_CASE(a_standby_reaches_nothing, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.host.vsock(2).has_value(); }));
    h.sidebands.on_promoted(h.helm_vsock);
    auto link = ak::helm::VsockLink::connect_unix(h.sideband_path());
    BOOST_TEST_REQUIRE(link.has_value());
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.sidebands.relays() == 1; }));
    // The active guest is fenced: its relays and listener go.
    h.sidebands.drop_guest();
    BOOST_TEST(h.sidebands.relays() == 0U);
    BOOST_TEST(!fs::exists(h.sideband_path()));
    BOOST_TEST(!ak::helm::VsockLink::connect_unix(h.sideband_path()).has_value());
}

BOOST_AUTO_TEST_CASE(a_storage_vm_exit_ends_its_relays_until_it_is_back,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.host.vsock(2).has_value(); }));
    h.sidebands.on_promoted(h.helm_vsock);
    auto link = ak::helm::VsockLink::connect_unix(h.sideband_path());
    BOOST_TEST_REQUIRE(link.has_value());
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.sidebands.relays() == 1; }));

    h.vm_launcher.live->exit();
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.sidebands.relays() == 0; }));
    // Restarted after the supervisor's retry; helm's next dial gets through.
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.vm_launcher.launches == 2; }));
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.host.vsock(2).has_value(); }));
    auto again = ak::helm::VsockLink::connect_unix(h.sideband_path());
    BOOST_TEST_REQUIRE(again.has_value());
    BOOST_TEST(h.step_until([&] { return h.sidebands.relays() == 1; }));
}

// Task 11: beats on "<vsock>_2051" keep the storage VM up; its going down
// is a device_lost fault naming its slot.
BOOST_AUTO_TEST_CASE(heartbeats_reach_the_supervisor_and_a_loss_is_a_fault,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.host.vsock(2).has_value(); }));
    const auto port = ak::hull::hybrid_vsock_port_path(h.vsock, 2051);
    BOOST_TEST_REQUIRE(fs::exists(port));
    // The storage VM dials it, as its heartbeat thread does, and beats.
    Fd beat{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::ranges::copy(port.native(), addr.sun_path);
    BOOST_TEST_REQUIRE(::connect(beat.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
                       0);
    const char one = 1;
    BOOST_TEST_REQUIRE(::send(beat.get(), &one, 1, MSG_NOSIGNAL) == 1);
    BOOST_TEST(h.step_until([&] { return h.vms.stats().heartbeats == 1U; }));
    BOOST_TEST(h.host.stats().heartbeat_connections == 1U);
    BOOST_TEST(h.host.take_faults().empty());
    // Hung up: a redial is taken again.
    beat = Fd{};
    h.host.step();
    BOOST_TEST(h.host.stats().heartbeat_failures == 0U);

    h.vm_launcher.live->exit();
    BOOST_TEST_REQUIRE(h.step_until([&] { return !h.host.vsock(2).has_value(); }));
    const auto faults = h.host.take_faults();
    BOOST_TEST_REQUIRE(faults.size() == 1U);
    BOOST_TEST((faults[0].code == ak::helm::mailbox::FaultCode::device_lost));
    BOOST_TEST(faults[0].slot == 10);
    BOOST_TEST((faults[0].detail >> 32U) == 1U);  // exited
    BOOST_TEST(h.host.take_faults().empty());
    // hull-agent's log, which harbor's storage smoke waits on.
    const auto logged = [&](std::string_view prefix) {
        return std::ranges::any_of(h.logs,
                                   [&](const std::string& l) { return l.starts_with(prefix); });
    };
    BOOST_TEST(logged("storage VM 2 up"));
    BOOST_TEST(logged("storage VM 2 heartbeat"));
    BOOST_TEST(logged("storage VM 2 lost: exited"));
    BOOST_TEST(std::ranges::count(h.logs, std::string{"storage VM 2 heartbeat"}) == 1);
}
