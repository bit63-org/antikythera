// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// StorageVmHost: the storage VMs' part of hull-agent's loop on `kvm`
// (.kiro/specs/storage-vm-nvme/ task 5; design "Placement", "Restart").
// KvmHost steps it beside the helm group and the tenants:
//
//   - StorageVmSupervisor starts each storage VM, restarts it when it
//     exits and keeps its windows; its events (up, lost) go to
//     StorageAttach, which joins the relay's controllers to the storage
//     VM and takes them down again.
//   - helm reaches storage VM n's oar-blk role through hull, as it
//     reaches a software board: the active helm guest connects to vsock
//     port storage_vm_sideband_vsock_port(n) on the host, and hull
//     connects that stream to the storage VM's sideband port
//     (proto::storage_vm_sideband_port, 2050). hull listens for the
//     active guest only, as for the boards (on_promoted / drop_guest), so
//     a standby reaches no storage VM. A connection made while the
//     storage VM is down is closed at once; helm dials again, as after a
//     board restart. The storage VM going down ends its relays.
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
#include "helm/vsock_link.hpp"
#include "hull/sideband_relay.hpp"
#include "hull/storage_attach.hpp"
#include "hull/storage_vm_supervisor.hpp"

namespace ak::hull {

// The helm guest's vsock port for storage VM n's oar-blk sideband (helm's
// `slot <n> vsock:<port>`): past the boards' ports from 1025.
inline constexpr std::uint32_t storage_vm_sideband_vsock_base = 1040;
[[nodiscard]] constexpr auto storage_vm_sideband_vsock_port(std::uint8_t number) noexcept
    -> std::uint32_t {
    return storage_vm_sideband_vsock_base + number;
}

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
    std::uint64_t sideband_connections{0};
    std::uint64_t sideband_failures{0};  // the storage VM was down or did not answer
    std::uint64_t listen_failures{0};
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

    // A helm guest is active: listen on its vsock socket (`<vsock>_<port>`)
    // for each storage VM's sideband.
    auto on_promoted(const std::filesystem::path& helm_vsock) -> void;
    // The active guest is gone: its listeners and relays close.
    auto drop_guest() -> void;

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
    [[nodiscard]] auto relays() const noexcept -> std::size_t;
    [[nodiscard]] auto stats() const noexcept -> const StorageVmHostStats& { return _stats; }

private:
    struct Sideband {
        std::uint8_t number{0};
        std::unique_ptr<helm::VsockListener> listener;
        std::vector<std::unique_ptr<SidebandRelay>> relays;
    };

    // A storage VM's heartbeat listener and its one connection.
    struct Heartbeat {
        Fd listener;
        Fd connection;
        bool beaten{false};  // a beat came since this boot
    };

    auto accept(Sideband& s) -> void;
    auto listen_heartbeat(std::uint8_t number, const std::filesystem::path& vsock) -> void;
    auto read_heartbeats() -> void;
    auto say(const std::string& line) const -> void;

    StorageVmHostConfig _config;
    StorageVmSupervisor* _vms;
    StorageAttach* _attach;
    std::map<std::uint8_t, std::filesystem::path> _up;  // vsock socket by number
    std::vector<Sideband> _sidebands;                   // for the active guest only
    std::map<std::uint8_t, Heartbeat> _heartbeats;      // while up
    std::vector<helm::mailbox::HostFault> _faults;
    StorageVmHostStats _stats;
};

}  // namespace ak::hull
