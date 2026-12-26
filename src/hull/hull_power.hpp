// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HullPower: hull's end of HOST_POWER on `kvm` (.kiro/specs/
// helm-kvm-guests/ Requirement 9.2, design "Power", task 11).
//
// On `kvm` helm runs inside one of hull's guests, so it cannot power the
// host itself: it relays the controller-signed host_power record, and
// MailboxClient verifies it (server, signature, sequence floor) before
// handing it here. HullPower then
//
//   1. refuses `on` and `hold`, which are helm's own (helm is running, so
//      the host is on; `hold` only keeps tenants away), with `unsupported`;
//   2. refuses `cycle` or `off` with tenant VMs running unless the order
//      says `force` (server-provisioning Requirement 3.2), with `conflict`;
//   3. answers `ok`, and from the agent's next poll() stops the tenants and
//      the software boards at once and, once `helm_grace` has passed since
//      the answer, the helm group; then flushes the filesystems and
//      reboots or powers off.
//
// The answer goes before anything stops because the active helm guest is
// one of the things that stops: helm records the outcome for the
// controller and flushes its sealed store when the answer arrives, and
// `helm_grace` is the time it has to do so. Tenants and boards go first
// because nothing should be serving a tenant when its helm disappears.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>

#include "helm/mailbox.hpp"
#include "hull/mailbox_client.hpp"
#include "proto/host_lifecycle.hpp"

namespace ak::hull {

class BoardSupervisor;
class HelmSupervisor;
class VmSupervisor;

// The last step: flush and switch. SystemPowerSwitch makes the syscalls.
class PowerSwitch {
public:
    PowerSwitch() = default;
    PowerSwitch(const PowerSwitch&) = delete;
    auto operator=(const PowerSwitch&) -> PowerSwitch& = delete;
    PowerSwitch(PowerSwitch&&) = delete;
    auto operator=(PowerSwitch&&) -> PowerSwitch& = delete;
    virtual ~PowerSwitch() = default;

    virtual auto flush() -> void = 0;
    // `cycle` reboots, `off` powers off. Returns only if it failed.
    [[nodiscard]] virtual auto switch_power(proto::HostPowerAction action) -> bool = 0;
};

// sync(2), then reboot(2) with RB_AUTOBOOT or RB_POWER_OFF. The agent
// needs CAP_SYS_BOOT; the kernel does the rest (hull-init, PID 1, is not
// asked: nothing it runs is worth keeping once the guests are gone).
class SystemPowerSwitch final : public PowerSwitch {
public:
    auto flush() -> void override;
    [[nodiscard]] auto switch_power(proto::HostPowerAction action) -> bool override;
};

// What HullPower stops, in the order it stops them.
class PowerTargets {
public:
    PowerTargets() = default;
    PowerTargets(const PowerTargets&) = delete;
    auto operator=(const PowerTargets&) -> PowerTargets& = delete;
    PowerTargets(PowerTargets&&) = delete;
    auto operator=(PowerTargets&&) -> PowerTargets& = delete;
    virtual ~PowerTargets() = default;

    [[nodiscard]] virtual auto tenant_count() const -> std::size_t = 0;
    virtual auto stop_tenants() -> void = 0;
    virtual auto stop_boards() -> void = 0;
    virtual auto stop_helm_group() -> void = 0;
};

// The agent's supervisors as PowerTargets. Any may be null (a host with
// no software boards, or a test).
class SupervisorPowerTargets final : public PowerTargets {
public:
    SupervisorPowerTargets(VmSupervisor* tenants, BoardSupervisor* boards,
                           HelmSupervisor* helm) noexcept
        : _tenants{tenants}, _boards{boards}, _helm{helm} {}

    [[nodiscard]] auto tenant_count() const -> std::size_t override;
    auto stop_tenants() -> void override;
    auto stop_boards() -> void override;
    auto stop_helm_group() -> void override;

private:
    VmSupervisor* _tenants;
    BoardSupervisor* _boards;
    HelmSupervisor* _helm;
};

struct HullPowerConfig {
    // From the answer to the helm group's end: helm's time to record the
    // outcome and flush its store.
    std::chrono::milliseconds helm_grace{std::chrono::seconds{5}};
    // Between attempts when reboot(2) fails (it should not).
    std::chrono::milliseconds retry{std::chrono::seconds{1}};
};

struct HullPowerStats {
    std::uint64_t accepted{0};
    std::uint64_t refused_tenants{0};  // conflict: tenants running, no force
    std::uint64_t refused_action{0};   // on or hold
    std::uint64_t refused_busy{0};     // a power order is already under way
    std::uint64_t switch_failures{0};
};

class HullPower final : public HostPowerHandler {
public:
    using Clock = std::chrono::steady_clock;

    HullPower(HullPowerConfig config, PowerTargets& targets, PowerSwitch& power) noexcept
        : _config{config}, _targets{&targets}, _power{&power} {}

    [[nodiscard]] auto apply_power(const proto::HostPower& order) -> helm::mailbox::Status override;

    // One step of an accepted order; true if it did something. Call it
    // after MailboxClient::service(), so the answer is out first.
    auto poll() -> bool;

    // The accepted order, if any.
    [[nodiscard]] auto pending() const noexcept -> std::optional<proto::HostPowerAction> {
        return _pending;
    }
    // When poll() next has something to do, for the agent's timer.
    [[nodiscard]] auto deadline() const -> std::optional<Clock::time_point>;

    [[nodiscard]] auto stats() const noexcept -> const HullPowerStats& { return _stats; }

    auto set_clock(std::function<Clock::time_point()> now) -> void { _now = std::move(now); }

private:
    HullPowerConfig _config;
    PowerTargets* _targets;
    PowerSwitch* _power;
    std::optional<proto::HostPowerAction> _pending;
    bool _tenants_stopped{false};
    bool _helm_stopped{false};
    Clock::time_point _switch_at{};
    HullPowerStats _stats;
    std::function<Clock::time_point()> _now{[] { return Clock::now(); }};
};

}  // namespace ak::hull
