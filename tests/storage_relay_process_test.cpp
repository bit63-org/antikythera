// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ Requirements 3.1, 3.5, 3.6, 4.4, 4.5 and 7:
// the relay process end to end over real sockets. The test plays hull (the
// control channel), the tenant's VMM (a vfio-user client with fds over
// SCM_RIGHTS) and the storage VM (a stream for vfio-user and a notify
// connection), and drives the relay's loop one step at a time.

#define BOOST_TEST_MODULE storage_relay_process_test
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "common/wire.hpp"
#include "hull/storage_relay/control.hpp"
#include "hull/storage_relay/notify.hpp"
#include "hull/storage_relay/relay.hpp"
#include "hull/storage_relay/relay_jail.hpp"
#include "hull/storage_relay/vfio_user_wire.hpp"
#include "test_support.hpp"

namespace sr = ak::hull::storage_relay;
using ak::test::unit_timeout_seconds;
using Bytes = std::vector<std::byte>;

namespace {

constexpr std::uint32_t controller_id = 3;
constexpr std::uint32_t window_id = 9;
constexpr std::uint64_t ram_size = std::uint64_t{16} << 20;
constexpr std::uint64_t doorbell_size = 0x2000;
constexpr int steps = 200;

auto memfd(const char* name, std::uint64_t size) -> sr::Fd {
    sr::Fd fd{::memfd_create(name, MFD_CLOEXEC)};
    BOOST_TEST_REQUIRE(fd.get() >= 0);
    BOOST_TEST_REQUIRE(::ftruncate(fd.get(), static_cast<off_t>(size)) == 0);
    return fd;
}

auto file_of(int fd) -> sr::FileId {
    struct stat st{};
    BOOST_TEST_REQUIRE(::fstat(fd, &st) == 0);
    return {.dev = static_cast<std::uint64_t>(st.st_dev),
            .ino = static_cast<std::uint64_t>(st.st_ino)};
}

auto send_fds(int fd, const Bytes& bytes, const std::vector<int>& fds = {}) -> void {
    iovec iov{.iov_base = const_cast<std::byte*>(bytes.data()), .iov_len = bytes.size()};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    std::vector<std::byte> control(CMSG_SPACE(std::max<std::size_t>(fds.size(), 1) * sizeof(int)));
    if (!fds.empty()) {
        msg.msg_control = control.data();
        msg.msg_controllen = CMSG_SPACE(fds.size() * sizeof(int));
        cmsghdr* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(fds.size() * sizeof(int));
        std::memcpy(CMSG_DATA(c), fds.data(), fds.size() * sizeof(int));
    }
    BOOST_TEST_REQUIRE(::sendmsg(fd, &msg, MSG_NOSIGNAL) == static_cast<ssize_t>(bytes.size()));
}

struct Received {
    Bytes bytes;
    std::vector<sr::Fd> fds;
};

// Steps the relay until `fd` has a whole vfio-user message (or, for a
// SOCK_SEQPACKET socket, one packet), then reads it with its fds.
auto receive(sr::Relay& relay, int fd, bool packet = false) -> std::optional<Received> {
    Received r;
    for (int i = 0; i < steps; ++i) {
        relay.step(5);
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        if (::poll(&p, 1, 0) <= 0) {
            continue;
        }
        std::array<std::byte, 8192> buffer{};
        std::array<std::byte, CMSG_SPACE(16 * sizeof(int))> control{};
        const auto want = packet ? buffer.size()
                                 : (r.bytes.size() < sr::header_size
                                        ? sr::header_size - r.bytes.size()
                                        : sr::decode_header(r.bytes).value().size - r.bytes.size());
        iovec iov{.iov_base = buffer.data(), .iov_len = want};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.data();
        msg.msg_controllen = control.size();
        const auto n = ::recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n <= 0) {
            return std::nullopt;
        }
        for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
            const auto count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            for (std::size_t k = 0; k < count; ++k) {
                int v = -1;
                std::memcpy(&v, CMSG_DATA(c) + (k * sizeof(int)), sizeof(int));
                r.fds.emplace_back(v);
            }
        }
        r.bytes.insert(r.bytes.end(), buffer.begin(), buffer.begin() + n);
        if (packet) {
            return r;
        }
        if (r.bytes.size() >= sr::header_size &&
            r.bytes.size() == sr::decode_header(r.bytes).value().size) {
            return r;
        }
    }
    return std::nullopt;
}

auto command(std::uint16_t id, sr::Command cmd, const Bytes& body = {}) -> Bytes {
    return sr::build_message(
        sr::Header{
            .msg_id = id, .cmd = static_cast<std::uint16_t>(cmd), .flags = sr::flag_type_command},
        body);
}

auto reply(const Bytes& request, const Bytes& body = {}) -> Bytes {
    auto h = sr::decode_header(request).value();
    h.flags = sr::flag_type_reply;
    return sr::build_message(h, body);
}

auto body_of(const Bytes& m) -> Bytes {
    return {m.begin() + sr::header_size, m.end()};
}

auto u32s(std::initializer_list<std::uint32_t> values) -> Bytes {
    Bytes out;
    ak::wire::Writer w{out};
    for (auto v : values) {
        w.le32(v);
    }
    return out;
}

auto dma_map(std::uint64_t offset, std::uint64_t addr, std::uint64_t size) -> Bytes {
    Bytes out;
    ak::wire::Writer w{out};
    w.le32(32);
    w.le32(sr::dma_flag_read | sr::dma_flag_write);
    w.le64(offset);
    w.le64(addr);
    w.le64(size);
    return out;
}

auto control_type(const Received& r) -> sr::ControlType {
    return sr::decode_control(r.bytes, r.fds.size()).value().type;
}

struct Fixture {
    std::filesystem::path dir;
    sr::Fd hull;
    std::optional<sr::Relay> relay;
    sr::Fd ram = memfd("tenant-ram", ram_size);
    sr::Fd doorbell = memfd("doorbell", doorbell_size);
    sr::Fd tenant;
    sr::Fd storage;
    std::filesystem::path socket_path;

    Fixture() {
        dir = std::filesystem::temp_directory_path() /
              ("ak-relay-" + std::to_string(::getpid()) + "-" +
               std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        std::filesystem::create_directories(dir);
        std::array<int, 2> pair{};
        BOOST_TEST_REQUIRE(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) ==
                           0);
        hull = sr::Fd{pair[0]};
        relay.emplace(pair[1]);

        socket_path = dir / "nvme0.sock";
        sr::Fd listen = listener(socket_path);
        const auto windows =
            sr::WindowTable::make(
                {sr::Window{.file = file_of(ram.get()), .size = ram_size, .window = window_id}})
                .value();
        send_fds(hull.get(),
                 sr::encode_control({.type = sr::ControlType::add_controller,
                                     .controller = controller_id,
                                     .doorbell_size = doorbell_size,
                                     .windows = windows}),
                 {listen.get(), doorbell.get()});
        for (int i = 0; i < 10 && relay->controller_count() == 0; ++i) {
            relay->step(5);
        }
        BOOST_TEST_REQUIRE(relay->controller_count() == 1U);
        connect_storage();
        tenant = connect_to(socket_path);
    }
    Fixture(const Fixture&) = delete;
    auto operator=(const Fixture&) -> Fixture& = delete;
    Fixture(Fixture&&) = delete;
    auto operator=(Fixture&&) -> Fixture& = delete;
    ~Fixture() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    static auto listener(const std::filesystem::path& path) -> sr::Fd {
        sr::Fd fd{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
        BOOST_TEST_REQUIRE(
            ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
        BOOST_TEST_REQUIRE(::listen(fd.get(), 4) == 0);
        return fd;
    }
    static auto connect_to(const std::filesystem::path& path) -> sr::Fd {
        sr::Fd fd{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
        BOOST_TEST_REQUIRE(
            ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
        return fd;
    }

    // hull connects a (new) storage VM's stream.
    auto connect_storage() -> void {
        std::array<int, 2> pair{};
        BOOST_TEST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair.data()) == 0);
        storage = sr::Fd{pair[0]};
        send_fds(
            hull.get(),
            sr::encode_control({.type = sr::ControlType::storage_up, .controller = controller_id}),
            {pair[1]});
        ::close(pair[1]);
    }

    // The tenant sends; the storage VM gets the forwarded message.
    auto forward(const Bytes& message, const std::vector<int>& fds = {}) -> Bytes {
        send_fds(tenant.get(), message, fds);
        auto got = receive(*relay, storage.get());
        BOOST_TEST_REQUIRE(got.has_value());
        return got->bytes;
    }
    // The storage VM replies; the tenant gets the answer.
    auto answer(const Bytes& message) -> Received {
        send_fds(storage.get(), message);
        auto got = receive(*relay, tenant.get());
        BOOST_TEST_REQUIRE(got.has_value());
        return std::move(*got);
    }

    auto version() -> void {
        const Bytes body = {std::byte{0}, std::byte{0}, std::byte{2}, std::byte{0}};
        const auto fwd = forward(command(1, sr::Command::version, body));
        BOOST_TEST(fwd == command(1, sr::Command::version, body));
        auto back = answer(reply(fwd, body));
        BOOST_TEST(!sr::decode_header(back.bytes).value().is_error());
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(forwards_and_rewrites, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Fixture f;
    f.version();

    // DMA_MAP of the tenant's RAM reaches the storage VM as a window.
    auto fwd =
        f.forward(command(2, sr::Command::dma_map, dma_map(0x10000, 0, 0x100000)), {f.ram.get()});
    const auto body = body_of(fwd);
    BOOST_TEST_REQUIRE(body.size() == sr::dma_map_window_size);
    ak::wire::Reader r{std::span{body}.subspan(32)};
    BOOST_TEST(r.le32().value() == window_id);
    auto back = f.answer(reply(fwd));
    BOOST_TEST(!sr::decode_header(back.bytes).value().is_error());

    // BAR0's doorbells come back with hull's doorbell file.
    fwd = f.forward(command(3, sr::Command::device_get_region_info,
                            sr::encode_region_info_reply({.argsz = 256, .index = 0})));
    back = f.answer(reply(
        fwd, sr::encode_region_info_reply(
                 {.flags = sr::region_flag_read | sr::region_flag_write | sr::region_flag_mmap,
                  .index = 0,
                  .size = 0x4000,
                  .offset = 0x9000,
                  .sparse = {{.offset = 0x1000, .size = 0x1000}}})));
    BOOST_TEST_REQUIRE(back.fds.size() == 1U);
    BOOST_TEST((file_of(back.fds[0].get()) == file_of(f.doorbell.get())));

    // Interrupts: the eventfds stay in the relay, and a notify record
    // from the storage VM signals the tenant's.
    sr::Fd irq0{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)};
    sr::Fd irq1{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)};
    const auto flags = sr::irq_data_eventfd | sr::irq_action_trigger;
    fwd = f.forward(command(4, sr::Command::device_set_irqs, u32s({20, flags, 2, 0, 2})),
                    {irq0.get(), irq1.get()});
    BOOST_TEST(body_of(fwd) ==
               u32s({28, flags, 2, 0, 2, sr::notify_slot(2, 0), sr::notify_slot(2, 1)}));
    (void)f.answer(reply(fwd));

    const auto notify_path = f.dir / "notify.sock";
    sr::Fd notify_listen = Fixture::listener(notify_path);
    send_fds(f.hull.get(), sr::encode_control({.type = sr::ControlType::notify_listener}),
             {notify_listen.get()});
    for (int i = 0; i < 5; ++i) {
        f.relay->step(5);
    }
    sr::Fd notify = Fixture::connect_to(notify_path);
    const std::vector<sr::NotifyRecord> records{
        {.controller = controller_id, .slot = sr::notify_slot(2, 1)},
        {.controller = controller_id, .slot = sr::notify_slot(2, 1)},
        {.controller = 77, .slot = sr::notify_slot(2, 0)}};
    send_fds(notify.get(), sr::encode_notify_frame(records));
    std::uint64_t count = 0;
    for (int i = 0; i < steps && count == 0; ++i) {
        f.relay->step(5);
        if (::read(irq1.get(), &count, sizeof(count)) != sizeof(count)) {
            count = 0;
        }
    }
    BOOST_TEST(count == 2U);
    BOOST_TEST(::read(irq0.get(), &count, sizeof(count)) < 0);  // nothing for vector 0
}

BOOST_AUTO_TEST_CASE(foreign_memory_is_reported, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Fixture f;
    f.version();
    auto other = memfd("not-the-tenant", ram_size);
    send_fds(f.tenant.get(), command(2, sr::Command::dma_map, dma_map(0, 0, 0x100000)),
             {other.get()});
    auto refused = receive(*f.relay, f.tenant.get());
    BOOST_TEST_REQUIRE(refused.has_value());
    BOOST_TEST(sr::decode_header(refused->bytes).value().error_no == sr::err_perm);
    auto report = receive(*f.relay, f.hull.get(), true);
    BOOST_TEST_REQUIRE(report.has_value());
    const auto frame = sr::decode_control(report->bytes, 0).value();
    BOOST_TEST((frame.type == sr::ControlType::fault));
    BOOST_TEST((frame.fault == sr::Fault::foreign_dma_map));
    BOOST_TEST(frame.controller == controller_id);
}

BOOST_AUTO_TEST_CASE(storage_vm_restart, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Fixture f;
    f.version();
    auto fwd = f.forward(command(2, sr::Command::dma_map, dma_map(0, 0, 0x100000)), {f.ram.get()});
    (void)f.answer(reply(fwd));

    // The storage VM dies: hull hears, the tenant keeps its socket and
    // reads controller fatal status.
    f.storage = sr::Fd{};
    auto lost = receive(*f.relay, f.hull.get(), true);
    BOOST_TEST_REQUIRE(lost.has_value());
    BOOST_TEST((control_type(*lost) == sr::ControlType::storage_lost));
    send_fds(f.tenant.get(),
             command(3, sr::Command::region_read, sr::encode_region_access(0x1C, 0, 4, {})));
    auto csts = receive(*f.relay, f.tenant.get());
    BOOST_TEST_REQUIRE(csts.has_value());
    // The decoded access views the body, so the body must outlive it.
    const auto csts_body = body_of(csts->bytes);
    const auto access = sr::decode_region_access(csts_body, sr::AccessKind::read_reply).value();
    BOOST_TEST(std::to_integer<unsigned>(access.data[0]) == sr::csts_cfs);

    // hull brings a new storage VM: the relay replays before anything new.
    f.connect_storage();
    auto version = receive(*f.relay, f.storage.get());
    BOOST_TEST_REQUIRE(version.has_value());
    BOOST_TEST(sr::decode_header(version->bytes).value().cmd ==
               static_cast<std::uint16_t>(sr::Command::version));
    send_fds(f.storage.get(), reply(version->bytes, body_of(version->bytes)));
    auto map = receive(*f.relay, f.storage.get());
    BOOST_TEST_REQUIRE(map.has_value());
    BOOST_TEST(body_of(map->bytes).size() == sr::dma_map_window_size);
    send_fds(f.storage.get(), reply(map->bytes));
    for (int i = 0; i < 10; ++i) {
        f.relay->step(5);
    }
    BOOST_TEST((f.relay->session(controller_id)->state() == sr::RelaySession::State::connected));
}

BOOST_AUTO_TEST_CASE(tenant_hangs_up, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Fixture f;
    f.version();
    f.tenant = sr::Fd{};
    auto closed = receive(*f.relay, f.hull.get(), true);
    BOOST_TEST_REQUIRE(closed.has_value());
    BOOST_TEST((control_type(*closed) == sr::ControlType::tenant_closed));
    // A fresh session waits for the next VMM; hull reconnects the storage VM.
    BOOST_TEST((f.relay->session(controller_id)->state() == sr::RelaySession::State::away));

    // Closing the control channel ends the relay.
    f.hull = sr::Fd{};
    bool open = true;
    for (int i = 0; i < 10 && open; ++i) {
        open = f.relay->step(5);
    }
    BOOST_TEST(!open);
}

BOOST_AUTO_TEST_CASE(control_frames, *boost::unit_test::timeout(unit_timeout_seconds)) {
    using sr::ControlError;
    using sr::ControlType;
    const auto windows =
        sr::WindowTable::make({sr::Window{.file = {.dev = 1, .ino = 2}, .size = 4096, .window = 1}})
            .value();
    const sr::ControlFrame add{.type = ControlType::add_controller,
                               .controller = 5,
                               .doorbell_size = 0x2000,
                               .windows = windows};
    const auto bytes = sr::encode_control(add);
    BOOST_TEST((sr::decode_control(bytes, 2).value() == add));
    BOOST_TEST((sr::decode_control(bytes, 1).error() == ControlError::bad_fds));
    auto bad_doorbell = add;
    bad_doorbell.doorbell_size = 100;
    BOOST_TEST((sr::decode_control(sr::encode_control(bad_doorbell), 2).error() ==
                ControlError::bad_body));
    auto unknown = bytes;
    unknown[0] = std::byte{9};
    BOOST_TEST((sr::decode_control(unknown, 2).error() == ControlError::unknown_type));
    auto reserved = bytes;
    reserved[2] = std::byte{1};
    BOOST_TEST((sr::decode_control(reserved, 2).error() == ControlError::reserved_set));

    const sr::ControlFrame fault{
        .type = ControlType::fault, .controller = 5, .fault = sr::Fault::replay_refused};
    BOOST_TEST((sr::decode_control(sr::encode_control(fault), 0).value() == fault));
    auto bad_fault = sr::encode_control(fault);
    bad_fault[8] = std::byte{9};
    BOOST_TEST((sr::decode_control(bad_fault, 0).error() == ControlError::bad_body));
    auto notify = sr::encode_control({.type = ControlType::notify_listener, .controller = 1});
    BOOST_TEST((sr::decode_control(notify, 1).error() == ControlError::bad_body));
    BOOST_TEST((sr::decode_control(Bytes(4), 0).error() == ControlError::truncated));
}

BOOST_AUTO_TEST_CASE(jail_spec, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto spec = sr::relay_jail_spec({.ids = {.uid = 5000, .gid = 5000},
                                           .executable = "/usr/sbin/ak-storage-relay",
                                           .control_socket = "/run/hull/relay/0/control.sock"});
    BOOST_TEST(ak::hull::validate(spec).has_value());
    BOOST_TEST(spec.paths.size() == 2U);
    BOOST_TEST(spec.env.empty());
    BOOST_TEST(spec.argv.back() == "/run/hull/relay/0/control.sock");
    // A dynamic build's libraries, readable and executable.
    const auto with_libs = sr::relay_jail_spec(
        {.ids = {.uid = 5000, .gid = 5000},
         .executable = "/usr/sbin/ak-storage-relay",
         .control_socket = "/run/hull/relay/0/control.sock",
         .library_paths = {"/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu"}});
    BOOST_TEST(ak::hull::validate(with_libs).has_value());
    BOOST_TEST_REQUIRE(with_libs.paths.size() == 4U);
    BOOST_TEST((with_libs.paths[3].path == "/lib/x86_64-linux-gnu"));
    BOOST_TEST((with_libs.paths[3].access == ak::hull::PathAccess::read_exec));
}

// Only the interpreter and library directories that exist under the root.
BOOST_AUTO_TEST_CASE(library_paths_that_exist, *boost::unit_test::timeout(unit_timeout_seconds)) {
    namespace fs = std::filesystem;
    const auto root = fs::temp_directory_path() / ("relay_libs_" + std::to_string(::getpid()));
    fs::remove_all(root);
    fs::create_directories(root / "lib64");
    std::ofstream{root / "lib64" / "ld-linux-x86-64.so.2"} << "";
    fs::create_directories(root / "lib" / "x86_64-linux-gnu");
    const auto paths = ak::hull::shared_library_paths(root);
    BOOST_TEST_REQUIRE(paths.size() == 2U);
    BOOST_TEST((paths[0] == "/lib64/ld-linux-x86-64.so.2"));
    BOOST_TEST((paths[1] == "/lib/x86_64-linux-gnu"));
    BOOST_TEST(ak::hull::shared_library_paths(root / "missing").empty());
    fs::remove_all(root);
}
