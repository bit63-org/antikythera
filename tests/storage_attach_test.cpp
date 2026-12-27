// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 5: a tenant's storage-VM function
// attached end to end on the hull side. The storage VM supervisor is the
// real one over a fake VMM, the relay is the real one on a thread, and
// the storage VM's vsock is a UNIX listener that answers CONNECT lines.

#define BOOST_TEST_MODULE storage_attach_test
#include <algorithm>
#include <boost/test/unit_test.hpp>

#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <array>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include "hull/storage_attach.hpp"
#include "hull/storage_relay/relay.hpp"
#include "hull/storage_relay/vfio_user_wire.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace mb = ak::helm::mailbox;
using ak::hull::Fd;
using ak::hull::InventoryEntry;
using ak::hull::MemoryZone;
using ak::hull::StorageAttach;
using ak::hull::StorageVmRule;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

struct TempDir {
    TempDir() : path{fs::temp_directory_path() / ("storage_attach_" + std::to_string(::getpid()))} {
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

// The storage VM's vsock: accepts every connection, answers OK, and keeps
// the streams.
class FakeVsock {
public:
    explicit FakeVsock(const fs::path& socket)
        : _listener{ak::hull::listen_unix(socket, SOCK_STREAM).value()},
          _stop{::eventfd(0, EFD_CLOEXEC)},
          _thread{[this] { serve(); }} {}
    FakeVsock(const FakeVsock&) = delete;
    auto operator=(const FakeVsock&) -> FakeVsock& = delete;
    FakeVsock(FakeVsock&&) = delete;
    auto operator=(FakeVsock&&) -> FakeVsock& = delete;
    ~FakeVsock() {
        static_cast<void>(::eventfd_write(_stop.get(), 1));
        _thread.join();
    }
    auto lines() -> std::vector<std::string> {
        const std::scoped_lock lock{_mutex};
        return _lines;
    }
    // While set, a CONNECT is refused: no controller listens there.
    std::atomic<bool> refuse{false};

private:
    auto serve() -> void {
        for (;;) {
            std::array<pollfd, 2> p{pollfd{.fd = _listener.get(), .events = POLLIN, .revents = 0},
                                    pollfd{.fd = _stop.get(), .events = POLLIN, .revents = 0}};
            if (::poll(p.data(), p.size(), 5000) <= 0 || p[1].revents != 0) {
                return;
            }
            Fd peer{::accept4(_listener.get(), nullptr, nullptr, SOCK_CLOEXEC)};
            std::string line;
            char c = 0;
            while (::recv(peer.get(), &c, 1, 0) == 1 && c != '\n') {
                line.push_back(c);
            }
            if (refuse.load()) {
                continue;  // hung up with no answer
            }
            static_cast<void>(::send(peer.get(), "OK 1\n", 5, MSG_NOSIGNAL));
            const std::scoped_lock lock{_mutex};
            _lines.push_back(line);
            _streams.push_back(std::move(peer));
        }
    }

    Fd _listener;
    Fd _stop;
    std::mutex _mutex;
    std::vector<std::string> _lines;
    std::vector<Fd> _streams;
    std::thread _thread;
};

// The relay on a thread; it ends when hull closes the control channel.
class ThreadRelay final : public ak::hull::RelayProcess {
public:
    explicit ThreadRelay(int fd)
        : _thread{[fd] {
              ak::hull::storage_relay::Relay relay{fd};
              relay.run();
          }} {}
    ThreadRelay(const ThreadRelay&) = delete;
    auto operator=(const ThreadRelay&) -> ThreadRelay& = delete;
    ThreadRelay(ThreadRelay&&) = delete;
    auto operator=(ThreadRelay&&) -> ThreadRelay& = delete;
    ~ThreadRelay() override { _thread.join(); }
    [[nodiscard]] auto pidfd() const noexcept -> int override { return -1; }

private:
    std::thread _thread;
};

class ThreadRelayLauncher final : public ak::hull::RelayLauncher {
public:
    int launches{0};
    int fail_with{0};  // non-zero: every launch fails with this errno
    auto launch(std::uint8_t /*number*/, const fs::path& control)
        -> std::expected<std::unique_ptr<ak::hull::RelayProcess>, int> override {
        ++launches;
        if (fail_with != 0) {
            return std::unexpected(fail_with);
        }
        const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return std::unexpected(errno);
        }
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, control.c_str(), sizeof(addr.sun_path) - 1);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            return std::unexpected(errno);
        }
        return std::make_unique<ThreadRelay>(fd);
    }
};

class FakeVm final : public ak::hull::StorageVm {
public:
    explicit FakeVm(fs::path vsock) : _vsock{std::move(vsock)}, _fd{::eventfd(0, EFD_CLOEXEC)} {}
    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd.get(); }
    [[nodiscard]] auto booted() -> bool override { return true; }
    [[nodiscard]] auto add_window(std::uint32_t /*w*/, const fs::path& /*f*/, std::uint64_t /*s*/)
        -> bool override {
        ++windows;
        return true;
    }
    [[nodiscard]] auto remove_window(std::uint32_t /*w*/) -> bool override {
        --windows;
        return true;
    }
    [[nodiscard]] auto set_memlock(std::uint64_t /*b*/) -> bool override { return true; }
    // The notify device: slot -> the inode of the eventfd wired there.
    [[nodiscard]] auto notify_set(std::uint32_t slot, int fd) -> bool override {
        const std::scoped_lock lock{notify_mutex};
        if (fd < 0) {
            notify.erase(slot);
            return true;
        }
        struct stat st{};
        BOOST_TEST_REQUIRE(::fstat(fd, &st) == 0);
        notify.insert_or_assign(slot, st.st_ino);
        return true;
    }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return ::getgid(); }
    [[nodiscard]] auto vsock_socket() const -> fs::path override { return _vsock; }
    auto revoke_all() -> void override {}
    auto kill() -> void override {}
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return 0; }

    int windows{0};
    std::mutex notify_mutex;
    std::map<std::uint32_t, ino_t> notify;

private:
    fs::path _vsock;
    Fd _fd;
};

class FakeVmLauncher final : public ak::hull::StorageVmLauncher {
public:
    explicit FakeVmLauncher(fs::path vsock) : _vsock{std::move(vsock)} {}
    FakeVm* live{nullptr};
    auto launch(const StorageVmRule& /*rule*/, std::span<const ak::hull::HelmFunction> /*f*/)
        -> std::expected<std::unique_ptr<ak::hull::StorageVm>, ak::hull::LaunchFailure> override {
        auto vm = std::make_unique<FakeVm>(_vsock);
        live = vm.get();
        return vm;
    }

private:
    fs::path _vsock;
};

auto entry(std::uint8_t storage_vm, std::uint16_t function) -> InventoryEntry {
    return {.ref = {.slot = 10, .type = mb::DeviceType::blk_fn, .function = function},
            .bdf = {},
            .iommu_group = 0,
            .reset = ak::hull::ResetMethod::bus,
            .kind = ak::hull::FunctionKind::storage_vm,
            .board = ak::proto::SoftwareBoard::oar_blk,
            .board_function = 0,
            .storage_vm = storage_vm};
}

struct Harness {
    TempDir tmp;
    StorageVmRule rule{.number = 1, .cpus = {6, 7, 8}, .slot = 10, .functions = 2};
    fs::path vsock{tmp.path / "vsock"};
    FakeVsock storage_vm{vsock};
    FakeVmLauncher vm_launcher{vsock};
    ak::hull::StorageVmSupervisor vms{{.vms = {{.rule = rule, .functions = {}}}}, vm_launcher};
    ThreadRelayLauncher relay_launcher;
    std::vector<MemoryZone> zones;
    std::vector<std::uint8_t> numbers{1};
    std::unique_ptr<StorageAttach> attach;
    std::vector<std::string> log;

    Harness() {
        fs::create_directories(tmp.path / "db");
        fs::create_directories(tmp.path / "mem");
        BOOST_TEST_REQUIRE(
            ak::hull::prepare_doorbells(tmp.path / "db", rule, ::getgid()).has_value());
        zones = ak::hull::tenant_memory_plan(tmp.path / "mem", 0x20, 3U << 20U);
        BOOST_TEST_REQUIRE(
            ak::hull::create_tenant_memory(zones, ::getuid(), ::getgid()).has_value());
        attach = std::make_unique<StorageAttach>(
            ak::hull::StorageAttachConfig{
                .run_dir = tmp.path / "run",
                .doorbell_dir = tmp.path / "db",
                .connect_timeout = 2s,
                .log = [this](const std::string& line) { log.push_back(line); }},
            vms, relay_launcher, numbers);
    }
    Harness(const Harness&) = delete;
    auto operator=(const Harness&) -> Harness& = delete;
    Harness(Harness&&) = delete;
    auto operator=(Harness&&) -> Harness& = delete;
    ~Harness() { attach.reset(); }

    // Boots the storage VM and starts the relay.
    auto up() -> void {
        static_cast<void>(vms.poll());
        static_cast<void>(vms.poll());
        attach->poll();
        for (const auto& e : vms.take_events()) {
            attach->on_event(e);
        }
    }
};

// Function `function`'s window record in a record table, or nothing if it
// is zero or bad.
auto read_record(const fs::path& table, std::uint16_t function) -> std::vector<std::uint32_t> {
    std::ifstream in{table, std::ios::binary};
    in.seekg(static_cast<std::streamoff>(ak::proto::storage_vm_record_offset(function)));
    std::vector<char> page(ak::proto::window_record_size);
    in.read(page.data(), static_cast<std::streamsize>(page.size()));
    auto r = ak::proto::decode_window_record(std::as_bytes(std::span{page}));
    return r ? *r : std::vector<std::uint32_t>{};
}

// Function `function`'s held word in a record table.
auto held_word(const fs::path& table, std::uint16_t function) -> std::uint32_t {
    std::ifstream in{table, std::ios::binary};
    in.seekg(static_cast<std::streamoff>(ak::proto::storage_vm_held_offset(function)));
    std::array<unsigned char, 4> b{};
    in.read(reinterpret_cast<char*>(b.data()), b.size());
    return static_cast<std::uint32_t>(b[0]) | (static_cast<std::uint32_t>(b[1]) << 8U) |
           (static_cast<std::uint32_t>(b[2]) << 16U) | (static_cast<std::uint32_t>(b[3]) << 24U);
}

// What the storage VM does when it has let go of a function's windows.
auto clear_held(const fs::path& table, std::uint16_t function) -> void {
    std::fstream out{table, std::ios::binary | std::ios::in | std::ios::out};
    out.seekp(static_cast<std::streamoff>(ak::proto::storage_vm_held_offset(function)));
    const std::array<char, 4> zero{};
    out.write(zero.data(), zero.size());
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_controller_goes_from_attach_to_detach,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.up();
    BOOST_TEST(h.attach->stats().relay_starts == 1U);
    const auto e = entry(1, 1);
    BOOST_TEST(h.attach->socket(e) == h.tmp.path / "run" / "relay-1" / "fn-1.sock");
    BOOST_TEST_REQUIRE(h.attach->open(e, 0x20, h.zones).has_value());
    BOOST_TEST(h.attach->controllers(1) == 1U);
    BOOST_TEST(fs::exists(h.attach->socket(e)));
    // 3 MiB: two zones, two windows, and the files now the VMM's group.
    BOOST_TEST(h.vms.window_holders(1, 0x20) == 1U);
    BOOST_TEST(h.vm_launcher.live->windows == 2);
    // Function 1's slot of the record table names the tenant's windows,
    // and the doorbell file the tenant's VMM is given holds no record.
    const auto table = ak::hull::record_file(h.tmp.path / "db", 1);
    BOOST_TEST((read_record(table, 1) == std::vector<std::uint32_t>{1, 2}));
    BOOST_TEST(read_record(table, 0).empty());
    {
        const auto db = ak::hull::doorbell_file(h.tmp.path / "db", 1, 1);
        std::ifstream in{db, std::ios::binary};
        std::vector<char> page(ak::proto::window_record_size);
        in.read(page.data(), static_cast<std::streamsize>(page.size()));
        BOOST_TEST(std::ranges::all_of(page, [](char c) { return c == 0; }));
    }
    // The storage VM's controller port for function 1.
    for (int i = 0; i < 100 && h.storage_vm.lines().empty(); ++i) {
        std::this_thread::sleep_for(10ms);
    }
    BOOST_TEST((h.storage_vm.lines() == std::vector<std::string>{"CONNECT 4097"}));
    BOOST_TEST(h.attach->stats().connects == 1U);

    BOOST_TEST((h.attach->open(e, 0x21, h.zones).error() == mb::Status::conflict));
    BOOST_TEST((h.attach->open(entry(3, 0), 0x20, h.zones).error() == mb::Status::unknown_device));

    // The function is held: the storage VM still uses the windows.
    BOOST_TEST((held_word(table, 1) == ak::proto::window_held_magic));
    BOOST_TEST(held_word(table, 0) == 0U);

    h.attach->close(e, 0x20);
    BOOST_TEST(h.attach->controllers(1) == 0U);
    BOOST_TEST(!fs::exists(h.attach->socket(e)));
    BOOST_TEST(read_record(table, 1).empty());
    // Detached, but the windows stay until the storage VM lets go, and
    // the function cannot be attached again meanwhile.
    BOOST_TEST(h.attach->releasing() == 1U);
    BOOST_TEST(h.attach->stats().release_waits == 1U);
    BOOST_TEST(h.vms.window_holders(1, 0x20) == 1U);
    BOOST_TEST(h.vm_launcher.live->windows == 2);
    BOOST_TEST((h.attach->open(e, 0x20, h.zones).error() == mb::Status::conflict));
    h.attach->poll();
    BOOST_TEST(h.attach->releasing() == 1U);
    // The storage VM cleans the function (StorageVmEndpoints::release).
    clear_held(table, 1);
    h.attach->poll();
    BOOST_TEST(h.attach->releasing() == 0U);
    BOOST_TEST(h.vms.window_holders(1, 0x20) == 0U);
    BOOST_TEST(h.vm_launcher.live->windows == 0);

    // Cleaned before the detach, as helm usually does: the windows go at once.
    BOOST_TEST_REQUIRE(h.attach->open(e, 0x20, h.zones).has_value());
    clear_held(table, 1);
    h.attach->close(e, 0x20);
    BOOST_TEST(h.attach->releasing() == 0U);
    BOOST_TEST(h.vm_launcher.live->windows == 0);
}

BOOST_AUTO_TEST_CASE(a_storage_vm_that_goes_lets_go_of_its_windows,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.up();
    const auto e = entry(1, 0);
    BOOST_TEST_REQUIRE(h.attach->open(e, 0x20, h.zones).has_value());
    h.attach->close(e, 0x20);
    BOOST_TEST(h.attach->releasing() == 1U);
    BOOST_TEST(h.vms.window_holders(1, 0x20) == 1U);
    h.attach->on_event(ak::hull::StorageVmLost{.number = 1});
    BOOST_TEST(h.attach->releasing() == 0U);
    BOOST_TEST(h.vms.window_holders(1, 0x20) == 0U);
    // And a detach while it is down does not wait.
    h.attach->on_event(
        ak::hull::StorageVmUp{.number = 1, .restarted = true, .vsock_socket = h.vsock});
    BOOST_TEST_REQUIRE(h.attach->open(e, 0x20, h.zones).has_value());
    h.attach->on_event(ak::hull::StorageVmLost{.number = 1});
    h.attach->close(e, 0x20);
    BOOST_TEST(h.attach->releasing() == 0U);
    BOOST_TEST(h.vms.window_holders(1, 0x20) == 0U);
}

BOOST_AUTO_TEST_CASE(a_controller_waits_for_a_storage_vm_that_is_down,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.up();
    h.attach->on_event(ak::hull::StorageVmLost{.number = 1});
    const auto e = entry(1, 0);
    BOOST_TEST_REQUIRE(h.attach->open(e, 0x20, h.zones).has_value());
    BOOST_TEST(h.attach->stats().connects == 0U);
    // Back: the notify listener and every controller's stream.
    h.attach->on_event(
        ak::hull::StorageVmUp{.number = 1, .restarted = true, .vsock_socket = h.vsock});
    BOOST_TEST(h.attach->stats().connects == 1U);
    BOOST_TEST(fs::exists(ak::hull::hybrid_vsock_port_path(h.vsock, 2049)));
    h.attach->poll();
    BOOST_TEST(h.attach->stats().relay_failures == 0U);
    h.attach->close(e, 0x20);
}

// A relay that will not start says why, once, and says when it starts.
BOOST_AUTO_TEST_CASE(a_relay_that_will_not_start_is_logged_once,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.relay_launcher.fail_with = EACCES;
    h.up();
    h.attach->poll();
    BOOST_TEST(h.relay_launcher.launches == 2);
    BOOST_TEST(h.attach->stats().relay_failures == 2U);
    BOOST_TEST_REQUIRE(h.log.size() == 1U);
    BOOST_TEST(h.log[0] == "storage VM 1 relay: launch: " + std::string{std::strerror(EACCES)});
    h.relay_launcher.fail_with = 0;
    h.attach->poll();
    BOOST_TEST((h.log.back() == "storage VM 1 relay started"));
    BOOST_TEST(fs::exists(ak::hull::hybrid_vsock_port_path(h.vsock, 2049)));
}

// Task 11: after a restart the storage VM has no controller until helm
// prepares the function again; hull keeps trying, backing off.
BOOST_AUTO_TEST_CASE(a_controller_is_retried_until_the_storage_vm_serves_it,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    auto now = std::chrono::steady_clock::time_point{} + std::chrono::hours{1};
    h.attach->set_clock([&now] { return now; });
    h.up();
    h.storage_vm.refuse = true;
    const auto e = entry(1, 0);
    BOOST_TEST_REQUIRE(h.attach->open(e, 0x20, h.zones).has_value());
    BOOST_TEST(h.attach->stats().connect_failures == 1U);
    BOOST_TEST(h.attach->disconnected(1) == 1U);
    BOOST_TEST((h.attach->next_connect() == std::optional{now + 100ms}));
    // Not before its time...
    h.attach->poll();
    BOOST_TEST(h.attach->stats().connect_failures == 1U);
    // ...then again, waiting twice as long after each failure.
    now += 100ms;
    h.attach->poll();
    BOOST_TEST(h.attach->stats().connect_failures == 2U);
    BOOST_TEST((h.attach->next_connect() == std::optional{now + 200ms}));
    h.storage_vm.refuse = false;
    now += 200ms;
    h.attach->poll();
    BOOST_TEST(h.attach->stats().connects == 1U);
    BOOST_TEST(h.attach->disconnected(1) == 0U);
    BOOST_TEST(!h.attach->next_connect().has_value());
    // A storage VM that goes leaves it disconnected, with nothing to try
    // until it is back.
    h.attach->on_event(ak::hull::StorageVmLost{.number = 1});
    BOOST_TEST(h.attach->disconnected(1) == 1U);
    BOOST_TEST(!h.attach->next_connect().has_value());
    h.attach->on_event(
        ak::hull::StorageVmUp{.number = 1, .restarted = true, .vsock_socket = h.vsock});
    BOOST_TEST(h.attach->stats().connects == 2U);
    BOOST_TEST(h.attach->disconnected(1) == 0U);
    h.attach->close(e, 0x20);
}

BOOST_AUTO_TEST_CASE(a_tenants_vectors_are_wired_to_the_notify_device,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    namespace sr = ak::hull::storage_relay;
    Harness h;
    h.up();
    const auto e = entry(1, 1);
    BOOST_TEST_REQUIRE(h.attach->open(e, 0x20, h.zones).has_value());

    // The tenant's VMM: VERSION, then MSI-X vectors 0 and 1 with eventfds.
    const Fd tenant{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, h.attach->socket(e).c_str(), sizeof(addr.sun_path) - 1);
    BOOST_TEST_REQUIRE(
        ::connect(tenant.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    const std::vector<std::byte> version{std::byte{0}, std::byte{0}, std::byte{2}, std::byte{0}};
    const auto v =
        sr::build_message(sr::Header{.msg_id = 1,
                                     .cmd = static_cast<std::uint16_t>(sr::Command::version),
                                     .flags = sr::flag_type_command},
                          version);
    BOOST_TEST_REQUIRE(::send(tenant.get(), v.data(), v.size(), MSG_NOSIGNAL) ==
                       static_cast<ssize_t>(v.size()));
    const sr::IrqSet set{
        .flags = sr::irq_data_eventfd | sr::irq_action_trigger, .index = 2, .start = 0, .count = 2};
    const auto irqs = sr::build_message(
        sr::Header{.msg_id = 2,
                   .cmd = static_cast<std::uint16_t>(sr::Command::device_set_irqs),
                   .flags = sr::flag_type_command},
        sr::encode_irq_set(set));
    const std::array efds{Fd{::eventfd(0, EFD_CLOEXEC)}, Fd{::eventfd(0, EFD_CLOEXEC)}};
    const std::array raw{efds[0].get(), efds[1].get()};
    iovec iov{.iov_base = const_cast<std::byte*>(irqs.data()), .iov_len = irqs.size()};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(raw))> control{};
    msg.msg_control = control.data();
    msg.msg_controllen = control.size();
    cmsghdr* c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(raw));
    std::memcpy(CMSG_DATA(c), raw.data(), sizeof(raw));
    BOOST_TEST_REQUIRE(::sendmsg(tenant.get(), &msg, MSG_NOSIGNAL) ==
                       static_cast<ssize_t>(irqs.size()));

    // The relay offers both; hull wires them to function 1's row.
    const auto wired = [&] {
        const std::scoped_lock lock{h.vm_launcher.live->notify_mutex};
        return h.vm_launcher.live->notify;
    };
    for (int i = 0; i < 200 && wired().size() < 2; ++i) {
        h.attach->poll();
        std::this_thread::sleep_for(10ms);
    }
    const auto ino = [](const Fd& fd) {
        struct stat st{};
        static_cast<void>(::fstat(fd.get(), &st));
        return st.st_ino;
    };
    BOOST_TEST((wired() == std::map<std::uint32_t, ino_t>{
                               {ak::proto::storage_vm_notify_slot(1, 0), ino(efds[0])},
                               {ak::proto::storage_vm_notify_slot(1, 1), ino(efds[1])}}));
    BOOST_TEST(h.attach->stats().vectors_wired == 2U);
    BOOST_TEST(h.attach->stats().wire_failures == 0U);

    // Detached: the slots are unwired.
    h.attach->close(e, 0x20);
    BOOST_TEST(wired().empty());
}
