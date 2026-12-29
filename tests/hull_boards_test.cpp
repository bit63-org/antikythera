// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 4: hull's software boards (their
// command line, jail paths and cgroup, restarts with a host fault) and the
// sideband relay between a helm guest's vsock stream and a board's
// SOCK_SEQPACKET socket.

#define BOOST_TEST_MODULE hull_boards_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "helm/vsock_link.hpp"
#include "hull/sideband_relay.hpp"
#include "hull/software_board.hpp"
#include "test_support.hpp"

namespace mb = ak::helm::mailbox;
namespace proto = ak::proto;
using ak::hull::BoardRule;
using ak::hull::PathAccess;
using ak::test::unit_timeout_seconds;

BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<std::uint64_t>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(proto::SoftwareBoard)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::vector<proto::SoftwareBoard>)

namespace {

auto net_rule() -> BoardRule {
    BoardRule r;
    r.board = proto::SoftwareBoard::oar_net;
    r.cpus = {2, 3, 4, 5};
    r.memory_mib = 4096;
    r.uplink_bdf = "0000:19:00.0";
    r.driver = ak::hull::UplinkDriver::vfio;
    r.slot = 8;
    r.functions = 2;
    r.args = {"--underlay-mtu", "9000"};
    return r;
}

auto blk_rule() -> BoardRule {
    BoardRule r;
    r.board = proto::SoftwareBoard::oar_blk;
    r.cpus = {6, 7};
    r.memory_mib = 6144;
    r.slot = 9;
    r.functions = 1;
    return r;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(launch)

BOOST_AUTO_TEST_CASE(command_line_paths_and_limits,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const ak::hull::BoardLaunchConfig config;
    BOOST_TEST(
        ak::hull::board_argv(net_rule(), config) ==
            (std::vector<std::string>{
                "/usr/sbin/ak-oar-net", "--sideband", "/run/hull/boards/oar-net/sideband.sock",
                "--function", "/run/hull/boards/oar-net/function-0.sock", "--function",
                "/run/hull/boards/oar-net/function-1.sock", "--underlay-mtu", "9000"}),
        boost::test_tools::per_element());
    BOOST_TEST(ak::hull::board_argv(blk_rule(), config).front() == "/usr/sbin/ak-oar-blk");
    // With its uplink resolved and the control port on a VLAN (task 9).
    auto wired = net_rule();
    wired.uplink = "vfio:0000:19:00.0";
    wired.control_vlan = 10;
    BOOST_TEST(
        ak::hull::board_argv(wired, config) ==
            (std::vector<std::string>{
                "/usr/sbin/ak-oar-net", "--sideband", "/run/hull/boards/oar-net/sideband.sock",
                "--function", "/run/hull/boards/oar-net/function-0.sock", "--function",
                "/run/hull/boards/oar-net/function-1.sock", "--uplink", "vfio:0000:19:00.0",
                "--control-vlan", "10", "--control-function",
                "/run/hull/boards/oar-net/control.sock", "--underlay-mtu", "9000"}),
        boost::test_tools::per_element());
    // Storage VMs' ports on VLANs too (storage-vm-nvme task 5).
    wired.storage_vlans = {{.number = 1, .vlan = 20}, {.number = 3, .vlan = 22}};
    const auto with_storage = ak::hull::board_argv(wired, config);
    BOOST_TEST((std::vector<std::string>{with_storage.end() - 6, with_storage.end() - 2}) ==
                   (std::vector<std::string>{
                       "--storage-port", "20:/run/hull/boards/oar-net/storage-1.sock",
                       "--storage-port", "22:/run/hull/boards/oar-net/storage-3.sock"}),
               boost::test_tools::per_element());
    // The storage VM serving the storage target (task 17).
    wired.storage_target_port = 2;
    const auto with_target = ak::hull::board_argv(wired, config);
    BOOST_TEST((std::vector<std::string>{with_target.end() - 4, with_target.end() - 2}) ==
                   (std::vector<std::string>{"--storage-target-port", "2"}),
               boost::test_tools::per_element());
    // oar-blk takes neither.
    auto bare = blk_rule();
    bare.uplink = "x";
    bare.control_vlan = 10;
    BOOST_TEST(ak::hull::board_argv(bare, config).size() == 5U);

    const auto net = ak::hull::board_paths(net_rule(), config);
    auto has = [](const std::vector<ak::hull::PathRule>& v, std::string_view p, PathAccess a) {
        return std::ranges::any_of(v, [&](const auto& r) { return r.path == p && r.access == a; });
    };
    BOOST_TEST(has(net, "/usr/sbin/ak-oar-net", PathAccess::read_exec));
    BOOST_TEST(has(net, "/run/hull/boards/oar-net", PathAccess::socket_dir));
    BOOST_TEST(has(net, "/dev/vfio", PathAccess::device_rw));
    // oar-blk, and oar-net over XDP, get no VFIO at all.
    const auto blk = ak::hull::board_paths(blk_rule(), config);
    BOOST_TEST(!has(blk, "/dev/vfio", PathAccess::device_rw));
    auto xdp = net_rule();
    xdp.driver = ak::hull::UplinkDriver::xdp;
    BOOST_TEST(!has(ak::hull::board_paths(xdp, config), "/dev/vfio", PathAccess::device_rw));

    const auto limits = ak::hull::board_limits(net_rule(), 256);
    BOOST_TEST(limits.cpus == (std::vector<ak::hull::CpuId>{2, 3, 4, 5}),
               boost::test_tools::per_element());
    BOOST_TEST(limits.hugepages == 0U);
    BOOST_TEST(limits.memory_max == std::optional<std::uint64_t>{std::uint64_t{4096} << 20U});
    const auto writes = ak::hull::cgroup_writes(limits);
    BOOST_TEST_REQUIRE(writes.has_value());

    BOOST_TEST(ak::hull::board_id(proto::SoftwareBoard::oar_blk) == 0xFFFF'FFFF'FFFF'FE02U);
    BOOST_TEST(!ak::hull::is_helm_guest_vm_id(ak::hull::board_id(proto::SoftwareBoard::oar_net)));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(supervisor)

namespace {

class FakeBoard final : public ak::hull::BoardProcess {
public:
    explicit FakeBoard(int& alive) : _alive{&alive}, _fd{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)} {
        ++*_alive;
    }
    FakeBoard(const FakeBoard&) = delete;
    auto operator=(const FakeBoard&) -> FakeBoard& = delete;
    FakeBoard(FakeBoard&&) = delete;
    auto operator=(FakeBoard&&) -> FakeBoard& = delete;
    ~FakeBoard() override {
        --*_alive;
        ::close(_fd);
    }
    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    auto kill() -> void override {}
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return status; }
    auto exit_now(int s) -> void {
        status = s;
        static_cast<void>(::eventfd_write(_fd, 1));
    }
    int status{0};

private:
    int* _alive;
    int _fd;
};

class FakeLauncher final : public ak::hull::BoardLauncher {
public:
    std::map<proto::SoftwareBoard, FakeBoard*> live;
    std::vector<proto::SoftwareBoard> launches;
    int alive{0};
    int fail{0};
    auto launch(const BoardRule& rule) -> std::expected<std::unique_ptr<ak::hull::BoardProcess>,
                                                        ak::hull::LaunchFailure> override {
        launches.push_back(rule.board);
        if (fail > 0) {
            --fail;
            return std::unexpected(
                ak::hull::LaunchFailure{.error = ak::hull::LaunchError::jail, .detail = {}});
        }
        auto b = std::make_unique<FakeBoard>(alive);
        live[rule.board] = b.get();
        return b;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_board_that_exits_restarts_alone,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    FakeLauncher launcher;
    ak::hull::BoardSupervisor boards{{blk_rule(), net_rule()}, launcher, std::chrono::seconds{1}};
    ak::hull::BoardSupervisor::Clock::time_point now{};
    boards.set_clock([&] { return now; });
    BOOST_TEST(boards.poll());
    // Both start, in board order whatever hull.conf's.
    BOOST_TEST((launcher.launches ==
                std::vector{proto::SoftwareBoard::oar_net, proto::SoftwareBoard::oar_blk}));
    BOOST_TEST(boards.exit_fds().size() == 2U);
    BOOST_TEST(!boards.poll());

    launcher.live.at(proto::SoftwareBoard::oar_net)->exit_now(9);  // as if SIGKILLed
    BOOST_TEST(boards.poll());
    BOOST_TEST(launcher.launches.size() == 3U);  // only oar-net again
    BOOST_TEST(launcher.launches.back() == proto::SoftwareBoard::oar_net);
    BOOST_TEST(launcher.alive == 2);
    const auto events = boards.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(events[0].board == proto::SoftwareBoard::oar_net);
    BOOST_TEST(events[0].slot == 8);
    BOOST_TEST(events[0].restarts == 1U);
    const auto fault = ak::hull::host_fault_for(events[0]);
    BOOST_TEST((fault.code == mb::FaultCode::device_lost));
    BOOST_TEST(fault.slot == 8);
    BOOST_TEST(fault.detail == 9U);
    const auto status = boards.status();
    BOOST_TEST_REQUIRE(status.size() == 2U);
    BOOST_TEST(status[0].restarts == 1U);
    BOOST_TEST(status[1].restarts == 0U);
}

BOOST_AUTO_TEST_CASE(failed_starts_wait_out_the_pause,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    FakeLauncher launcher;
    launcher.fail = 1;
    ak::hull::BoardSupervisor boards{{blk_rule()}, launcher, std::chrono::seconds{1}};
    ak::hull::BoardSupervisor::Clock::time_point now{};
    boards.set_clock([&] { return now; });
    BOOST_TEST(!boards.poll());
    BOOST_TEST(!boards.running(proto::SoftwareBoard::oar_blk));
    BOOST_TEST(!boards.poll());
    BOOST_TEST(launcher.launches.size() == 1U);
    now += std::chrono::seconds{1};
    BOOST_TEST(boards.poll());
    BOOST_TEST(boards.running(proto::SoftwareBoard::oar_blk));
    BOOST_TEST(boards.stats().launch_failures == 1U);
}

// helm-kvm-guests task 11: before a power order, every board stops and
// none comes back.
BOOST_AUTO_TEST_CASE(stopped_boards_stay_down, *boost::unit_test::timeout(unit_timeout_seconds)) {
    FakeLauncher launcher;
    ak::hull::BoardSupervisor boards{{blk_rule(), net_rule()}, launcher, std::chrono::seconds{1}};
    BOOST_TEST(boards.poll());
    BOOST_TEST(launcher.alive == 2);
    boards.stop();
    BOOST_TEST(boards.stopped());
    BOOST_TEST(launcher.alive == 0);
    BOOST_TEST(boards.exit_fds().empty());
    BOOST_TEST(!boards.poll());
    BOOST_TEST(launcher.launches.size() == 2U);
    BOOST_TEST(boards.take_events().empty());  // not a restart
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(relay)

namespace {

struct Pair {
    Pair() {
        std::array<int, 2> stream{};
        std::array<int, 2> seq{};
        BOOST_TEST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, stream.data()) ==
                           0);
        BOOST_TEST_REQUIRE(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, seq.data()) ==
                           0);
        helm_side = ak::helm::VsockLink::adopt(stream[0]).value();
        relay = std::make_unique<ak::hull::SidebandRelay>(
            ak::helm::VsockLink::adopt(stream[1]).value(), seq[0], 64);
        board = seq[1];
    }
    Pair(const Pair&) = delete;
    auto operator=(const Pair&) -> Pair& = delete;
    Pair(Pair&&) = delete;
    auto operator=(Pair&&) -> Pair& = delete;
    ~Pair() { ::close(board); }

    // The helm end receives one frame, pumping the relay between tries.
    auto helm_receives() -> std::vector<std::byte> {
        std::array<std::byte, 256> buf{};
        for (int i = 0; i < 1000; ++i) {
            relay->pump();
            if (const auto n = helm_side->receive(buf)) {
                return {buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*n)};
            }
            ::usleep(1000);
        }
        return {};
    }
    auto board_receives() -> std::vector<std::byte> {
        std::array<std::byte, 256> buf{};
        for (int i = 0; i < 1000; ++i) {
            relay->pump();
            const auto n = ::recv(board, buf.data(), buf.size(), MSG_DONTWAIT);
            if (n > 0) {
                return {buf.begin(), buf.begin() + n};
            }
            ::usleep(1000);
        }
        return {};
    }

    std::unique_ptr<ak::helm::VsockLink> helm_side;
    std::unique_ptr<ak::hull::SidebandRelay> relay;
    int board{-1};
};

auto bytes(std::string_view s) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (const char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(packets_cross_both_ways_whole,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Pair p;
    BOOST_TEST_REQUIRE(p.helm_side->send(bytes("first")));
    BOOST_TEST_REQUIRE(p.helm_side->send(bytes("second")));
    BOOST_TEST((p.board_receives() == bytes("first")));
    BOOST_TEST((p.board_receives() == bytes("second")));
    BOOST_TEST_REQUIRE(::send(p.board, "reply", 5, 0) == 5);
    BOOST_TEST((p.helm_receives() == bytes("reply")));
    BOOST_TEST(p.relay->stats().to_board == 2U);
    BOOST_TEST(p.relay->stats().to_guest == 1U);
}

BOOST_AUTO_TEST_CASE(oversized_packets_and_closes_end_it,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    {
        Pair p;
        const std::vector<char> big(65, 'x');  // the bound is 64
        BOOST_TEST_REQUIRE(::send(p.board, big.data(), big.size(), 0) == 65);
        BOOST_TEST(!p.relay->pump());
        BOOST_TEST(!p.relay->pump());  // stays done
    }
    {
        Pair p;
        BOOST_TEST_REQUIRE(p.helm_side->send(std::vector<std::byte>(65, std::byte{1})));
        bool alive = true;
        for (int i = 0; i < 100 && alive; ++i) {
            alive = p.relay->pump();
            ::usleep(1000);
        }
        BOOST_TEST(!alive);
    }
    {
        Pair p;
        ::shutdown(p.board, SHUT_RDWR);
        bool alive = true;
        for (int i = 0; i < 100 && alive; ++i) {
            alive = p.relay->pump();
            ::usleep(1000);
        }
        BOOST_TEST(!alive);
    }
}

BOOST_AUTO_TEST_SUITE_END()
