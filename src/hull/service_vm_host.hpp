// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// ServiceVmHost: the service VMs' part of hull-agent's loop on `kvm`
// (.kiro/specs/hull-host-agent/ task 12b-2, Requirement 11.3, 11.5, 11.7).
// KvmHost steps it beside the helm group, the storage VMs and the
// tenants, as it steps StorageVmHost:
//
//   - ServiceVmSupervisor starts each service VM, restarts it, and stops
//     and starts it on command.
//   - Heartbeats: while a VM is up hull listens on its "<vsock>_2051"
//     (proto::service_vm_heartbeat_port) for its heartbeat connection and
//     gives each beat to the supervisor, which fences a VM that stops.
//   - khold's sideband: the active helm guest connects to vsock port
//     service_vm_sideband_vsock_port(khold) on the host and hull joins
//     that stream to the khold VM's port 2050, as for a storage VM. A
//     connection while the VM is down is closed at once (helm dials
//     again); the VM going down ends its relays. Nothing else of the
//     host reaches a service VM, and an S3 VM has no sideband at all
//     (Requirement 11.7).
//   - Faults: each loss (exit, fence or stop) is a HOST_FAULT
//     device_lost with no slot, detail = service_vm_fault_tag << 48 |
//     service << 40 | reason << 32 | the VMM's wait status, for the agent
//     to send helm (Requirement 11.5).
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
#include "hull/service_vm_supervisor.hpp"
#include "hull/sideband_relay.hpp"
#include "hull/storage_relay_host.hpp"

namespace ak::hull {

class ServiceVmCommands;

// The top 16 bits of a service VM fault's detail: "SV".
inline constexpr std::uint64_t service_vm_fault_tag = 0x5356;
[[nodiscard]] auto service_vm_fault(const ServiceVmLost& lost) -> helm::mailbox::HostFault;

struct ServiceVmHostConfig {
    std::chrono::milliseconds connect_timeout{std::chrono::seconds{2}};
    // One line per service VM event (hull-agent's log; harbor waits on them).
    std::function<void(const std::string&)> log{};
    // The host's socket split byte (proto/service_vm.hpp), in every
    // SERVICE_VM_STATE (task 12e).
    std::uint8_t split{0};
};

struct ServiceVmHostStats {
    std::uint64_t sideband_connections{0};
    std::uint64_t sideband_failures{0};
    std::uint64_t listen_failures{0};
    std::uint64_t claim_failures{0};
    std::uint64_t heartbeat_connections{0};
    std::uint64_t heartbeat_failures{0};
};

class ServiceVmHost {
public:
    using Clock = std::chrono::steady_clock;

    ServiceVmHost(ServiceVmHostConfig config, ServiceVmSupervisor& vms);
    ServiceVmHost(const ServiceVmHost&) = delete;
    auto operator=(const ServiceVmHost&) -> ServiceVmHost& = delete;
    ServiceVmHost(ServiceVmHost&&) = delete;
    auto operator=(ServiceVmHost&&) -> ServiceVmHost& = delete;
    ~ServiceVmHost() = default;

    auto on_promoted(const std::filesystem::path& helm_vsock) -> void;
    auto drop_guest() -> void;
    auto step() -> void;
    [[nodiscard]] auto fds() const -> std::vector<int>;
    [[nodiscard]] auto timeout(std::chrono::milliseconds idle) const -> std::chrono::milliseconds;
    [[nodiscard]] auto take_faults() -> std::vector<helm::mailbox::HostFault>;
    // SERVICE_VM's sanitizes (task 12c), advanced in step(); their
    // DRIVE_SANITIZED events come out of take_events(). Outlives this.
    auto set_commands(ServiceVmCommands* commands) noexcept -> void { _commands = commands; }
    [[nodiscard]] auto take_events() -> std::vector<helm::mailbox::DriveSanitized>;
    // SERVICE_VM_STATE (task 12e): one per VM whose state, restarts or
    // sanitize changed since the last take, and every VM's after
    // resend_states() (the mailbox connected).
    [[nodiscard]] auto take_states() -> std::vector<helm::mailbox::ServiceVmStateEvent>;
    auto resend_states() noexcept -> void { _sent.clear(); }
    [[nodiscard]] auto state_of(proto::ServiceKind s) const
        -> std::optional<helm::mailbox::ServiceVmStateEvent>;

    [[nodiscard]] auto supervisor() noexcept -> ServiceVmSupervisor& { return *_vms; }
    [[nodiscard]] auto vsock(proto::ServiceKind s) const -> std::optional<std::filesystem::path>;
    [[nodiscard]] auto relays() const noexcept -> std::size_t { return _relays.size(); }
    [[nodiscard]] auto stats() const noexcept -> const ServiceVmHostStats& { return _stats; }

private:
    struct Heartbeat {
        Fd listener;
        Fd connection;
        bool beaten{false};
    };

    auto accept_sideband() -> void;
    auto listen_heartbeat(proto::ServiceKind s, const std::filesystem::path& vsock) -> void;
    auto read_heartbeats() -> void;
    auto say(const std::string& line) const -> void;

    ServiceVmHostConfig _config;
    ServiceVmSupervisor* _vms;
    ServiceVmCommands* _commands{nullptr};
    std::vector<helm::mailbox::DriveSanitized> _events;
    std::map<proto::ServiceKind, helm::mailbox::ServiceVmStateEvent> _sent;
    std::map<proto::ServiceKind, std::filesystem::path> _up;
    std::map<proto::ServiceKind, Heartbeat> _heartbeats;
    std::unique_ptr<helm::VsockListener> _sideband;  // khold's, for the active guest
    std::vector<std::unique_ptr<SidebandRelay>> _relays;
    std::vector<helm::mailbox::HostFault> _faults;
    ServiceVmHostStats _stats;
};

}  // namespace ak::hull
