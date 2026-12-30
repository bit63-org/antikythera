// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The SERVICE_VM command (.kiro/specs/hull-host-agent/ task 12c,
// Requirement 11.6; design "Decisions made building task 12").
//
// A signed SERVICE_VM names one service and one operation:
//
//   status    the VM's state, restarts and drive count (ServiceVmState);
//   stop      the VM is reaped and stays down (ServiceVmSupervisor::stop);
//   start     a stopped VM launches again;
//   sanitize  the VM is stopped, then hull runs NVMe Sanitize on each of
//             its drives over its own admin queue (hull/nvme_admin.hpp):
//             crypto erase, then block erase, each where the drive has it,
//             overwrite only when it has neither (oar::blk::sanitize_plan).
//             Each drive's result is a DRIVE_SANITIZED event, by serial,
//             once it finishes; the VM stays stopped after the last.
//
// Every answer is immediate and carries the state after the operation:
// `sanitizing` until the last drive is done. While a sanitize runs, stop,
// start and another sanitize of that VM answer `conflict`. A service with
// no VM answers `unknown_device`.
//
// Not thread-safe: the agent's loop owns it.

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/drive_sanitize.hpp"
#include "hull/service_vm_supervisor.hpp"

namespace ak::hull {

class ServiceVmCommands {
public:
    // `sanitizer` outlives this. `serials` are the drives' serials by
    // their PCI address (what plan_service_vms matched).
    ServiceVmCommands(ServiceVmSupervisor& vms, DriveSanitizer& sanitizer,
                      std::vector<ServiceDrive> serials);

    [[nodiscard]] auto command(const helm::mailbox::ServiceVmCommand& cmd) -> CommandOutcome;
    // Advances every running sanitize. Whether any drive finished.
    auto poll() -> bool;
    [[nodiscard]] auto sanitizing() const noexcept -> bool { return !_runs.empty(); }
    [[nodiscard]] auto sanitizing(proto::ServiceKind s) const -> bool { return running(s); }
    [[nodiscard]] auto take_events() -> std::vector<helm::mailbox::DriveSanitized>;

private:
    struct Drive {
        std::string bdf;
        std::unique_ptr<DriveSanitize> run;  // null once done
    };
    struct Run {
        proto::ServiceKind service{proto::ServiceKind::khold};
        std::vector<Drive> drives;
    };

    [[nodiscard]] auto state_of(proto::ServiceKind s) const -> helm::mailbox::ServiceVmState;
    [[nodiscard]] auto running(proto::ServiceKind s) const -> bool;
    [[nodiscard]] auto serial_of(const std::string& bdf) const -> std::string;

    ServiceVmSupervisor* _vms;
    DriveSanitizer* _sanitizer;
    std::vector<ServiceDrive> _serials;
    std::vector<Run> _runs;
    std::deque<helm::mailbox::DriveSanitized> _events;
};

}  // namespace ak::hull
