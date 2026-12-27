// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Software boards under hull (.kiro/specs/helm-kvm-guests/ task 4,
// Requirements 3.3, 4.3, 10.7; design "Software boards"). On `kvm` there
// is no card to run oar-net and oar-blk, so hull runs them on the host,
// beside the helm group, as vfio-user servers whose functions tenants get
// by Cloud Hypervisor's --user-device.
//
// - Each board runs from a binary inside hull's UKI, in the same jail as
//   a Cloud Hypervisor (jail.hpp: its own UID and namespaces, Landlock,
//   no capabilities), in its own cgroup with the exclusive CPUs and the
//   memory limit hull.conf gives it. It may touch only its binary, its run
//   directory <dir>/<board> (where it makes its sockets), /dev/urandom,
//   and, for oar-net with a vfio uplink, /dev/vfio and /sys read-only. It
//   owns no 1 GiB page (hugetlb.1GB.max 0): it maps tenant memory the
//   tenants' VMMs have already faulted in (tenants on kvm are prefaulted).
// - Its command line is the board's program, then `--sideband <dir>/
//   <board>/sideband.sock` and one `--function <dir>/<board>/
//   function-<n>.sock` per function (vfio_user_socket()); for oar-net,
//   `--uplink` as resolve_board_uplinks() found it and, when the control
//   port is a VLAN on the uplink, `--control-vlan <n> --control-function
//   <dir>/oar-net/control.sock` (task 9); then hull.conf's `args`.
// - A VFIO uplink's IOMMU group is the board's while it runs (its
//   /dev/vfio/<group> chowned to the board's UID, back to root after).
// - The run directory is 0711 and the board's own, so tenants' VMMs can
//   reach a function socket only once hull has made that socket theirs
//   (VmmHandle::grant_socket), function by function, as with VFIO groups.
// - When a board exits, BoardSupervisor restarts it alone, after a pause
//   between attempts, and queues a BoardRestarted: the agent then sends
//   HOST_FAULT (device_lost, the board's slot, the wait status) and asks
//   VmSupervisor to unplug and re-plug the board's functions in every
//   tenant holding one. helm is not stopped.

#include <chrono>
#include <cstdint>
#include <deque>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/jail.hpp"
#include "hull/kvm_config.hpp"
#include "hull/vm_cgroup.hpp"
#include "hull/vmm_launcher.hpp"
#include "proto/report.hpp"

namespace ak::hull {

// Boards take UIDs from the same pool as VMMs, under these IDs, apart from
// every tenant's and every helm guest's.
inline constexpr VmId board_id_base = 0xFFFF'FFFF'FFFF'FE00U;
[[nodiscard]] constexpr auto board_id(proto::SoftwareBoard board) noexcept -> VmId {
    return board_id_base | static_cast<std::uint8_t>(board);
}

struct BoardLaunchConfig {
    std::filesystem::path dir{"/run/hull/boards"};
    std::filesystem::path oar_net{"/usr/sbin/ak-oar-net"};
    std::filesystem::path oar_blk{"/usr/sbin/ak-oar-blk"};
    int cgroup_parent_fd{-1};  // -1: no cgroup (tests)
    std::uint32_t pids_max{256};
    std::vector<PathRule> extra_paths;  // e.g. shared libraries of a dynamic build
    int stderr_fd{-1};
    std::filesystem::path vfio_dir{"/dev/vfio"};  // where uplink groups are given
};

// The board's program, as configured.
[[nodiscard]] auto board_program(const BoardRule& rule, const BoardLaunchConfig& config)
    -> std::filesystem::path;
// Its full command line (see above).
[[nodiscard]] auto board_argv(const BoardRule& rule, const BoardLaunchConfig& config)
    -> std::vector<std::string>;
// The paths its jail allows.
[[nodiscard]] auto board_paths(const BoardRule& rule, const BoardLaunchConfig& config)
    -> std::vector<PathRule>;
// Its cgroup: its CPUs, its memory as memory.max, no huge pages.
[[nodiscard]] auto board_limits(const BoardRule& rule, std::uint32_t pids_max) -> CgroupLimits;
// Its sideband socket: <dir>/<board>/sideband.sock.
[[nodiscard]] auto board_sideband(const std::filesystem::path& dir, proto::SoftwareBoard board)
    -> std::filesystem::path;
// oar-net's control-port function socket: <dir>/oar-net/control.sock.
[[nodiscard]] auto board_control_socket(const std::filesystem::path& dir) -> std::filesystem::path;
// Storage VM `number`'s network function on oar-net (storage-vm-nvme
// task 5), served when the VM's network is a VLAN on the uplink.
[[nodiscard]] auto board_storage_socket(const std::filesystem::path& dir, std::uint8_t number)
    -> std::filesystem::path;

// Fills oar-net's `uplink` and `uplink_group` from sysfs (task 8): a VFIO
// uplink must be alone in its IOMMU group and is `vfio:BDF` when it is a
// virtio-net function (vendor 0x1af4), `dpdk:BDF` otherwise; an xdp
// uplink is the netdev its kernel driver made. Other boards are left.
[[nodiscard]] auto resolve_board_uplinks(std::vector<BoardRule>& boards,
                                         const std::filesystem::path& sysfs)
    -> std::expected<void, std::string>;

// One running board.
class BoardProcess {
public:
    BoardProcess() = default;
    BoardProcess(const BoardProcess&) = delete;
    auto operator=(const BoardProcess&) -> BoardProcess& = delete;
    BoardProcess(BoardProcess&&) = delete;
    auto operator=(BoardProcess&&) -> BoardProcess& = delete;
    // Kills and reaps a board still running, then releases its launch.
    virtual ~BoardProcess() = default;

    [[nodiscard]] virtual auto pidfd() const noexcept -> int = 0;
    virtual auto kill() -> void = 0;
    [[nodiscard]] virtual auto wait() -> std::expected<int, int> = 0;
};

class BoardLauncher {
public:
    BoardLauncher() = default;
    BoardLauncher(const BoardLauncher&) = delete;
    auto operator=(const BoardLauncher&) -> BoardLauncher& = delete;
    BoardLauncher(BoardLauncher&&) = delete;
    auto operator=(BoardLauncher&&) -> BoardLauncher& = delete;
    virtual ~BoardLauncher() = default;

    [[nodiscard]] virtual auto launch(const BoardRule& rule)
        -> std::expected<std::unique_ptr<BoardProcess>, LaunchFailure> = 0;
};

class JailedBoardLauncher final : public BoardLauncher {
public:
    // The jail also opens the host's shared library paths: the boards are
    // dynamic builds.
    JailedBoardLauncher(BoardLaunchConfig config, UidPool& uids)
        : _config{std::move(config)}, _uids{&uids}, _library_paths{shared_library_paths()} {}

    [[nodiscard]] auto launch(const BoardRule& rule)
        -> std::expected<std::unique_ptr<BoardProcess>, LaunchFailure> override;

private:
    BoardLaunchConfig _config;
    UidPool* _uids;
    std::vector<std::filesystem::path> _library_paths;
};

// A board exited and was started again (or is waiting to be).
struct BoardRestarted {
    proto::SoftwareBoard board{proto::SoftwareBoard::oar_net};
    std::uint8_t slot{0};
    std::uint32_t restarts{0};  // this boot, this one included
    int wait_status{0};
};

// The HOST_FAULT hull sends for it.
[[nodiscard]] auto host_fault_for(const BoardRestarted& r) -> helm::mailbox::HostFault;

struct BoardSupervisorStats {
    std::uint64_t launched{0};
    std::uint64_t launch_failures{0};
    std::uint64_t exits{0};
};

class BoardSupervisor {
public:
    using Clock = std::chrono::steady_clock;

    BoardSupervisor(std::vector<BoardRule> boards, BoardLauncher& launcher,
                    std::chrono::milliseconds retry = std::chrono::seconds{1});
    BoardSupervisor(const BoardSupervisor&) = delete;
    auto operator=(const BoardSupervisor&) -> BoardSupervisor& = delete;
    BoardSupervisor(BoardSupervisor&&) = delete;
    auto operator=(BoardSupervisor&&) -> BoardSupervisor& = delete;
    ~BoardSupervisor() = default;

    // Reaps every board that exited (a BoardRestarted each) and starts
    // every board not running whose pause is over. True if anything
    // changed.
    auto poll() -> bool;

    // Kills and reaps every board and starts none again, before the host
    // powers off or reboots (helm-kvm-guests task 11). Reaped this way, a
    // board is not counted as a restart.
    auto stop() -> void;
    [[nodiscard]] auto stopped() const noexcept -> bool { return _stopped; }

    [[nodiscard]] auto running(proto::SoftwareBoard board) const noexcept -> bool;
    [[nodiscard]] auto exit_fds() const -> std::vector<int>;
    [[nodiscard]] auto take_events() -> std::vector<BoardRestarted>;
    // For helm_group_status: each board and its restarts, in board order.
    [[nodiscard]] auto status() const -> std::vector<proto::SoftwareBoardStatus>;
    [[nodiscard]] auto stats() const noexcept -> const BoardSupervisorStats& { return _stats; }

    auto set_clock(std::function<Clock::time_point()> now) -> void { _now = std::move(now); }

private:
    struct Board {
        BoardRule rule;
        std::unique_ptr<BoardProcess> process;
        std::uint32_t restarts{0};
        std::optional<Clock::time_point> retry_at;
    };

    std::vector<Board> _boards;
    BoardLauncher* _launcher;
    std::chrono::milliseconds _retry;
    bool _stopped{false};
    std::deque<BoardRestarted> _events;
    BoardSupervisorStats _stats;
    std::function<Clock::time_point()> _now{[] { return Clock::now(); }};
};

}  // namespace ak::hull
