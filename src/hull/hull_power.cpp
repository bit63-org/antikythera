// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/hull_power.hpp"

#include <sys/reboot.h>
#include <unistd.h>

#include "hull/helm_supervisor.hpp"
#include "hull/software_board.hpp"
#include "hull/vm_supervisor.hpp"

namespace ak::hull {

namespace mb = helm::mailbox;

auto SystemPowerSwitch::flush() -> void {
    ::sync();
}

auto SystemPowerSwitch::switch_power(proto::HostPowerAction action) -> bool {
    const int how = action == proto::HostPowerAction::off ? RB_POWER_OFF : RB_AUTOBOOT;
    return ::reboot(how) == 0;  // returns only on failure
}

auto SupervisorPowerTargets::tenant_count() const -> std::size_t {
    return _tenants != nullptr ? _tenants->vm_count() : 0;
}

auto SupervisorPowerTargets::stop_tenants() -> void {
    if (_tenants != nullptr) {
        (void)_tenants->stop_all();
    }
}

auto SupervisorPowerTargets::stop_boards() -> void {
    if (_boards != nullptr) {
        _boards->stop();
    }
}

auto SupervisorPowerTargets::stop_helm_group() -> void {
    if (_helm != nullptr) {
        (void)_helm->stop();
    }
}

auto HullPower::apply_power(const proto::HostPower& order) -> mb::Status {
    if (order.action != proto::HostPowerAction::cycle &&
        order.action != proto::HostPowerAction::off) {
        // helm answers these itself and never relays them.
        ++_stats.refused_action;
        return mb::Status::unsupported;
    }
    if (_pending) {
        ++_stats.refused_busy;
        return mb::Status::conflict;
    }
    if (_targets->tenant_count() > 0 && !order.force) {
        ++_stats.refused_tenants;
        return mb::Status::conflict;
    }
    _pending = order.action;
    _switch_at = _now() + _config.helm_grace;
    ++_stats.accepted;
    return mb::Status::ok;
}

auto HullPower::deadline() const -> std::optional<Clock::time_point> {
    if (!_pending) {
        return std::nullopt;
    }
    return _tenants_stopped ? _switch_at : _now();
}

auto HullPower::poll() -> bool {
    if (!_pending) {
        return false;
    }
    bool acted = false;
    if (!_tenants_stopped) {
        _targets->stop_tenants();
        _targets->stop_boards();
        _tenants_stopped = true;
        acted = true;
    }
    const auto now = _now();
    if (now < _switch_at) {
        return acted;
    }
    if (!_helm_stopped) {
        _targets->stop_helm_group();
        _helm_stopped = true;
    }
    _power->flush();
    if (!_power->switch_power(*_pending)) {
        // Still pending: there is no helm left to tell, so try again.
        ++_stats.switch_failures;
        _switch_at = now + _config.retry;
    }
    return true;
}

}  // namespace ak::hull
