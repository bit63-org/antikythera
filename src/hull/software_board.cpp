// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/software_board.hpp"

#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <format>
#include <fstream>
#include <iterator>
#include <string>
#include <system_error>

#include "hull/device_inventory.hpp"
#include "hull/host_setup.hpp"

namespace ak::hull {

namespace {

namespace fs = std::filesystem;

// Everything one board launch took, released in reverse order.
class JailedBoard final : public BoardProcess {
public:
    JailedBoard(UidPool& uids, VmId id, fs::path dir)
        : _uids{&uids}, _id{id}, _dir{std::move(dir)} {}
    // The uplink's VFIO group goes back to root once the board is gone.
    fs::path _group_node;
    JailedBoard(const JailedBoard&) = delete;
    auto operator=(const JailedBoard&) -> JailedBoard& = delete;
    JailedBoard(JailedBoard&&) = delete;
    auto operator=(JailedBoard&&) -> JailedBoard& = delete;

    ~JailedBoard() override {
        _process.reset();  // SIGKILL and reap before the cgroup can go
        if (_cgroup) {
            (void)_cgroup->remove();
            _cgroup.reset();
        }
        // Best effort: the node goes back to root, and a failure leaves
        // it with a uid no process holds once the board's is released.
        // glibc's fortify marks chown warn_unused_result, which a (void)
        // cast does not silence in a release build.
        if (!_group_node.empty() && ::chown(_group_node.c_str(), 0, 0) != 0) {
            _group_node.clear();
        }
        (void)remove_jailed_dir(_dir);
        _uids->release(_id);
    }

    [[nodiscard]] auto pidfd() const noexcept -> int override {
        return _process ? _process->pidfd() : -1;
    }
    auto kill() -> void override {
        if (_process) {
            (void)_process->signal(SIGKILL);
        }
    }
    [[nodiscard]] auto wait() -> std::expected<int, int> override {
        if (!_process) {
            return std::unexpected(ECHILD);
        }
        return _process->wait();
    }

    std::optional<VmCgroup> _cgroup;
    std::optional<JailedProcess> _process;

private:
    UidPool* _uids;
    VmId _id;
    fs::path _dir;
};

auto exited(int pidfd) -> bool {
    pollfd p{.fd = pidfd, .events = POLLIN, .revents = 0};
    return pidfd >= 0 && ::poll(&p, 1, 0) > 0;
}

}  // namespace

auto board_program(const BoardRule& rule, const BoardLaunchConfig& config) -> fs::path {
    return rule.board == proto::SoftwareBoard::oar_net ? config.oar_net : config.oar_blk;
}

auto board_sideband(const fs::path& dir, proto::SoftwareBoard board) -> fs::path {
    return dir / board_name(board) / "sideband.sock";
}

auto board_control_socket(const fs::path& dir) -> fs::path {
    return dir / board_name(proto::SoftwareBoard::oar_net) / "control.sock";
}

auto board_storage_socket(const fs::path& dir, std::uint8_t number) -> fs::path {
    return dir / board_name(proto::SoftwareBoard::oar_net) /
           ("storage-" + std::to_string(number) + ".sock");
}

auto board_argv(const BoardRule& rule, const BoardLaunchConfig& config)
    -> std::vector<std::string> {
    std::vector<std::string> argv{board_program(rule, config).native(), "--sideband",
                                  board_sideband(config.dir, rule.board).native()};
    for (std::uint16_t f = 0; f < rule.functions; ++f) {
        argv.emplace_back("--function");
        argv.push_back(vfio_user_socket(config.dir, rule.board, f).native());
    }
    if (rule.board == proto::SoftwareBoard::oar_net) {
        if (!rule.uplink.empty()) {
            argv.emplace_back("--uplink");
            argv.push_back(rule.uplink);
        }
        if (rule.control_vlan) {
            argv.emplace_back("--control-vlan");
            argv.push_back(std::to_string(*rule.control_vlan));
            argv.emplace_back("--control-function");
            argv.push_back(board_control_socket(config.dir).native());
        }
        for (const auto& s : rule.storage_vlans) {
            argv.emplace_back("--storage-port");
            argv.push_back(
                std::format("{}:{}", s.vlan, board_storage_socket(config.dir, s.number).native()));
        }
        if (rule.storage_target_port) {
            argv.emplace_back("--storage-target-port");
            argv.push_back(std::to_string(*rule.storage_target_port));
        }
    }
    argv.insert(argv.end(), rule.args.begin(), rule.args.end());
    return argv;
}

auto board_paths(const BoardRule& rule, const BoardLaunchConfig& config) -> std::vector<PathRule> {
    std::vector<PathRule> paths{
        {.path = board_program(rule, config), .access = PathAccess::read_exec},
        {.path = config.dir / board_name(rule.board), .access = PathAccess::socket_dir},
        {.path = "/dev/urandom", .access = PathAccess::read_only},
    };
    if (rule.board == proto::SoftwareBoard::oar_net && rule.driver == UplinkDriver::vfio) {
        paths.push_back({.path = "/dev/vfio", .access = PathAccess::device_rw});
        paths.push_back({.path = "/sys", .access = PathAccess::read_only});
    }
    paths.insert(paths.end(), config.extra_paths.begin(), config.extra_paths.end());
    return paths;
}

auto resolve_board_uplinks(std::vector<BoardRule>& boards, const fs::path& sysfs)
    -> std::expected<void, std::string> {
    constexpr std::string_view virtio_vendor = "0x1af4";
    for (auto& b : boards) {
        if (b.board != proto::SoftwareBoard::oar_net) {
            continue;
        }
        const auto why = [&b](const SetupFailure& f) {
            return "oar-net uplink " + b.uplink_bdf + ": " + f.step + ": " + f.detail;
        };
        if (b.driver == UplinkDriver::xdp) {
            auto netdev = netdev_of(b.uplink_bdf, sysfs);
            if (!netdev) {
                return std::unexpected(why(netdev.error()));
            }
            b.uplink = std::move(*netdev);
            b.uplink_group.reset();
            continue;
        }
        const auto group = isolated_group(b.uplink_bdf, sysfs);
        if (!group) {
            return std::unexpected(why(group.error()));
        }
        std::ifstream in{sysfs / "bus" / "pci" / "devices" / b.uplink_bdf / "vendor"};
        std::string vendor;
        if (!(in >> vendor)) {
            return std::unexpected("oar-net uplink " + b.uplink_bdf + ": no vendor ID");
        }
        b.uplink = (vendor == virtio_vendor ? "vfio:" : "dpdk:") + b.uplink_bdf;
        b.uplink_group = *group;
    }
    return {};
}

auto board_limits(const BoardRule& rule, std::uint32_t pids_max) -> CgroupLimits {
    CgroupLimits limits;
    limits.cpus = rule.cpus;
    limits.hugepages = 0;
    limits.pids_max = pids_max;
    limits.memory_max = std::uint64_t{rule.memory_mib} << 20U;
    return limits;
}

auto JailedBoardLauncher::launch(const BoardRule& rule)
    -> std::expected<std::unique_ptr<BoardProcess>, LaunchFailure> {
    const auto id = board_id(rule.board);
    const auto ids = _uids->acquire(id);
    if (!ids) {
        return std::unexpected(LaunchFailure{.error = LaunchError::no_ids, .detail = {}});
    }
    const auto dir = _config.dir / board_name(rule.board);
    auto board = std::make_unique<JailedBoard>(*_uids, id, dir);

    // A board's sockets from before a restart are gone with it. 0711: a
    // tenant's VMM may pass through to the one socket hull made its own.
    (void)remove_jailed_dir(dir);
    if (::mkdir(dir.c_str(), 0711) != 0 || ::chown(dir.c_str(), ids->uid, ids->gid) != 0 ||
        ::chmod(dir.c_str(), 0711) != 0) {
        return std::unexpected(LaunchFailure{
            .error = LaunchError::run_dir, .detail = dir.native(), .sys_errno = errno});
    }

    if (_config.cgroup_parent_fd >= 0) {
        auto cg =
            VmCgroup::create(_config.cgroup_parent_fd, id, board_limits(rule, _config.pids_max));
        if (!cg) {
            return std::unexpected(LaunchFailure{.error = LaunchError::cgroup,
                                                 .detail = cg.error().file,
                                                 .sys_errno = cg.error().sys_errno});
        }
        board->_cgroup.emplace(std::move(*cg));
    }

    if (rule.uplink_group && !_config.vfio_dir.empty()) {
        const auto node = _config.vfio_dir / std::to_string(*rule.uplink_group);
        if (::chown(node.c_str(), ids->uid, ids->gid) != 0) {
            return std::unexpected(LaunchFailure{
                .error = LaunchError::run_dir, .detail = node.native(), .sys_errno = errno});
        }
        board->_group_node = node;
    }

    JailSpec spec;
    spec.ids = *ids;
    spec.executable = board_program(rule, _config);
    spec.argv = board_argv(rule, _config);
    spec.working_dir = dir;
    spec.paths = board_paths(rule, _config);
    for (const auto& lib : _library_paths) {
        spec.paths.push_back({.path = lib, .access = PathAccess::read_exec});
    }
    spec.cgroup_fd = board->_cgroup ? board->_cgroup->fd() : -1;
    spec.stderr_fd = _config.stderr_fd;
    auto process = spawn_jailed(spec);
    if (!process) {
        return std::unexpected(
            LaunchFailure{.error = LaunchError::jail,
                          .detail = std::string{to_string(process.error().error)} + " " +
                                    to_string(process.error().step) + " " + process.error().detail,
                          .sys_errno = process.error().sys_errno});
    }
    board->_process.emplace(std::move(*process));
    return board;
}

auto host_fault_for(const BoardRestarted& r) -> helm::mailbox::HostFault {
    return helm::mailbox::HostFault{.code = helm::mailbox::FaultCode::device_lost,
                                    .slot = r.slot,
                                    .detail = static_cast<std::uint32_t>(r.wait_status)};
}

BoardSupervisor::BoardSupervisor(std::vector<BoardRule> boards, BoardLauncher& launcher,
                                 std::chrono::milliseconds retry)
    : _launcher{&launcher}, _retry{retry} {
    std::ranges::sort(boards, {}, &BoardRule::board);
    for (auto& b : boards) {
        _boards.push_back(
            Board{.rule = std::move(b), .process = {}, .restarts = 0, .retry_at = {}});
    }
}

auto BoardSupervisor::stop() -> void {
    _stopped = true;
    for (auto& b : _boards) {
        if (b.process) {
            b.process->kill();
            (void)b.process->wait();
            b.process.reset();
        }
    }
}

auto BoardSupervisor::poll() -> bool {
    if (_stopped) {
        return false;
    }
    bool changed = false;
    const auto now = _now();
    for (auto& b : _boards) {
        if (b.process && exited(b.process->pidfd())) {
            const auto status = b.process->wait();
            b.process.reset();
            ++b.restarts;
            ++_stats.exits;
            _events.push_back(BoardRestarted{.board = b.rule.board,
                                             .slot = b.rule.slot,
                                             .restarts = b.restarts,
                                             .wait_status = status.value_or(-1)});
            changed = true;
        }
        if (b.process || (b.retry_at && now < *b.retry_at)) {
            continue;
        }
        auto p = _launcher->launch(b.rule);
        if (!p) {
            ++_stats.launch_failures;
            b.retry_at = now + _retry;
            continue;
        }
        b.retry_at.reset();
        b.process = std::move(*p);
        ++_stats.launched;
        changed = true;
    }
    return changed;
}

auto BoardSupervisor::running(proto::SoftwareBoard board) const noexcept -> bool {
    return std::ranges::any_of(
        _boards, [&](const Board& b) { return b.rule.board == board && b.process != nullptr; });
}

auto BoardSupervisor::exit_fds() const -> std::vector<int> {
    std::vector<int> fds;
    for (const auto& b : _boards) {
        if (b.process) {
            fds.push_back(b.process->pidfd());
        }
    }
    return fds;
}

auto BoardSupervisor::take_events() -> std::vector<BoardRestarted> {
    std::vector<BoardRestarted> out{_events.begin(), _events.end()};
    _events.clear();
    return out;
}

auto BoardSupervisor::status() const -> std::vector<proto::SoftwareBoardStatus> {
    std::vector<proto::SoftwareBoardStatus> out;
    for (const auto& b : _boards) {
        out.push_back({.board = b.rule.board, .restarts = b.restarts});
    }
    return out;
}

}  // namespace ak::hull
