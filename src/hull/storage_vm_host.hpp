// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// StorageVmHost: the storage VMs' part of hull-agent's loop
// (.kiro/specs/storage-vm-nvme/ tasks 5 and 19; design "Placement",
// "Restart", "The storage VM on a BlueField-2 server"). KvmHost steps it
// beside the helm group and the tenants on `kvm`; on `bluefield2` the
// agent's own loop does:
//
//   - StorageVmSupervisor starts each storage VM, restarts it when it
//     exits and keeps its windows; its events (up, lost) go to
//     StorageAttach, which joins the relay's controllers to the storage
//     VM and takes them down again.
//   - helm reaches storage VM n's oar-blk role through hull, by a
//     StorageSidebandEnd (cardless-host-option task 6): on `kvm` the
//     active helm guest's vsock (GuestSidebands, hull/guest_sidebands.hpp,
//     built only with both options), on `bluefield2` the host port's
//     sideband frames (HostPortSidebands, hull/host_port_sidebands.hpp).
//     The end is told when each storage VM comes up (with its vsock
//     socket) and goes down, and is stepped and polled with the host.
//   - Heartbeats (task 11): while storage VM n is up hull listens on its
//     "<vsock>_2051" for the storage VM's heartbeat connection and gives
//     each beat to the supervisor, which fences a VM that stops.
//   - Faults: each time a storage VM goes down (exit, fence or planned
//     restart) take_faults() has a HOST_FAULT device_lost naming its
//     hull.conf slot, detail = reason << 32 | the VMM's wait status, for
//     the agent to send helm (Requirement 7.6). A restarted VM is
//     `recovering` until every controller the relay holds for it has its
//     stream again (helm has prepared and keyed them all).
//
// Not thread-safe: the agent's loop owns it.

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/storage_attach.hpp"
#include "hull/storage_vm_supervisor.hpp"

namespace ak::hull {

// helm's end of the storage VMs' sidebands. Each call comes from
// StorageVmHost::step(), on the agent's loop.
class StorageSidebandEnd {
public:
    StorageSidebandEnd() = default;
    StorageSidebandEnd(const StorageSidebandEnd&) = delete;
    auto operator=(const StorageSidebandEnd&) -> StorageSidebandEnd& = delete;
    StorageSidebandEnd(StorageSidebandEnd&&) = delete;
    auto operator=(StorageSidebandEnd&&) -> StorageSidebandEnd& = delete;
    virtual ~StorageSidebandEnd() = default;

    // Storage VM `number` is up, its vsock socket `vsock` (hybrid vsock,
    // the agent's own); its sideband port is proto::storage_vm_sideband_port.
    virtual auto storage_vm_up(std::uint8_t number, const std::filesystem::path& vsock) -> void = 0;
    // It went down: nothing of it may stay joined to helm.
    virtual auto storage_vm_down(std::uint8_t number) -> void = 0;
    // Moves what is waiting, without blocking.
    virtual auto step() -> void = 0;
    [[nodiscard]] virtual auto fds() const -> std::vector<int> = 0;
};

// How often step() runs while a detached function waits for its storage
// VM to let go of the tenant's windows (StorageAttach::releasing).
inline constexpr std::chrono::milliseconds release_poll_interval{100};

struct StorageVmHostConfig {
    std::vector<std::uint8_t> numbers;  // the storage VMs in hull.conf
    // Bound on the CONNECT to a storage VM's sideband port.
    std::chrono::milliseconds connect_timeout{std::chrono::seconds{2}};
    // One line per storage VM event: up, its first heartbeat after each
    // boot, recovered, lost (hull-agent's log; harbor waits on them).
    std::function<void(const std::string&)> log{};
};

struct StorageVmHostStats {
    std::uint64_t claim_failures{0};  // the storage VM's vsock socket could not be taken
    std::uint64_t heartbeat_connections{0};
    std::uint64_t heartbeat_failures{0};  // its listener could not be made
};

class StorageVmHost {
public:
    using Clock = std::chrono::steady_clock;

    StorageVmHost(StorageVmHostConfig config, StorageVmSupervisor& vms, StorageAttach& attach);
    StorageVmHost(const StorageVmHost&) = delete;
    auto operator=(const StorageVmHost&) -> StorageVmHost& = delete;
    StorageVmHost(StorageVmHost&&) = delete;
    auto operator=(StorageVmHost&&) -> StorageVmHost& = delete;
    ~StorageVmHost() = default;

    // Where helm's sidebands go; null (the default): nowhere. Outlives the
    // host.
    auto set_sidebands(StorageSidebandEnd* end) noexcept -> void { _sidebands = end; }

    // The storage VMs (launch, reap, restart), their events to the
    // relays, the relays, and the sidebands.
    auto step() -> void;

    [[nodiscard]] auto fds() const -> std::vector<int>;
    // How long the loop may sleep before step() is due: at most
    // release_poll_interval while StorageAttach has functions releasing.
    [[nodiscard]] auto timeout(std::chrono::milliseconds idle) const -> std::chrono::milliseconds;

    // What to tell helm: one device_lost per storage VM that went down.
    [[nodiscard]] auto take_faults() -> std::vector<helm::mailbox::HostFault>;

    // Storage VM `number`'s vsock socket while it is up.
    [[nodiscard]] auto vsock(std::uint8_t number) const -> std::optional<std::filesystem::path>;
    [[nodiscard]] auto stats() const noexcept -> const StorageVmHostStats& { return _stats; }

private:
    // A storage VM's heartbeat listener and its one connection.
    struct Heartbeat {
        Fd listener;
        Fd connection;
        bool beaten{false};  // a beat came since this boot
    };

    auto listen_heartbeat(std::uint8_t number, const std::filesystem::path& vsock) -> void;
    auto read_heartbeats() -> void;
    auto say(const std::string& line) const -> void;

    StorageVmHostConfig _config;
    StorageVmSupervisor* _vms;
    StorageAttach* _attach;
    std::map<std::uint8_t, std::filesystem::path> _up;  // vsock socket by number
    StorageSidebandEnd* _sidebands{nullptr};
    std::map<std::uint8_t, Heartbeat> _heartbeats;  // while up
    std::vector<helm::mailbox::HostFault> _faults;
    StorageVmHostStats _stats;
};

}  // namespace ak::hull
