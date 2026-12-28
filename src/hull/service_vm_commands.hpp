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
#include "hull/nvme_admin.hpp"
#include "hull/service_vm_supervisor.hpp"

namespace ak::hull {

struct DriveOutcome {
    helm::mailbox::SanitizeResult result{helm::mailbox::SanitizeResult::ok};
    std::uint8_t action{0};  // the last action run (2-4), 0 for none
    friend auto operator==(const DriveOutcome&, const DriveOutcome&) -> bool = default;
};

// One drive's sanitize in progress.
class DriveSanitize {
public:
    DriveSanitize() = default;
    DriveSanitize(const DriveSanitize&) = delete;
    auto operator=(const DriveSanitize&) -> DriveSanitize& = delete;
    DriveSanitize(DriveSanitize&&) = delete;
    auto operator=(DriveSanitize&&) -> DriveSanitize& = delete;
    virtual ~DriveSanitize() = default;

    // Advances it (starts the next action or reads the drive's status);
    // the outcome once it is over.
    [[nodiscard]] virtual auto poll() -> std::optional<DriveOutcome> = 0;
};

class DriveSanitizer {
public:
    DriveSanitizer() = default;
    DriveSanitizer(const DriveSanitizer&) = delete;
    auto operator=(const DriveSanitizer&) -> DriveSanitizer& = delete;
    DriveSanitizer(DriveSanitizer&&) = delete;
    auto operator=(DriveSanitizer&&) -> DriveSanitizer& = delete;
    virtual ~DriveSanitizer() = default;

    // Starts sanitizing the drive at `bdf`, whose VFIO group is root's.
    [[nodiscard]] virtual auto begin(const std::string& bdf) -> std::unique_ptr<DriveSanitize> = 0;
};

// The real one: the drive's VFIO function and hull's admin queue.
class NvmeDriveSanitizer final : public DriveSanitizer {
public:
    struct Options {
        std::string sysfs{"/sys"};
        std::string dev{"/dev"};
        NvmeAdmin::Options admin{};
        // A drive that has not finished by then is reported failed. An
        // overwrite of a large drive takes hours.
        std::chrono::milliseconds deadline{std::chrono::hours{12}};
    };
    NvmeDriveSanitizer() : NvmeDriveSanitizer(Options{}) {}
    explicit NvmeDriveSanitizer(Options options) : _options{std::move(options)} {}
    [[nodiscard]] auto begin(const std::string& bdf) -> std::unique_ptr<DriveSanitize> override;

private:
    Options _options;
};

// One drive over any HostFunction (what NvmeDriveSanitizer runs on the
// VFIO function; tests run it on a model controller). `now` is the clock.
[[nodiscard]] auto sanitize_over(std::unique_ptr<HostFunction> function, NvmeAdmin::Options admin,
                                 std::chrono::milliseconds deadline,
                                 std::function<std::chrono::steady_clock::time_point()> now)
    -> std::unique_ptr<DriveSanitize>;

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
