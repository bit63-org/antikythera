// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Sanitizing one NVMe drive over hull's own admin queue
// (hull/nvme_admin.hpp): crypto erase, then block erase, each where the
// drive has it, overwrite only when it has neither
// (oar::blk::sanitize_plan), each action followed in the Sanitize Status
// log until it finishes or the deadline passes.
//
// A service VM's drives (hull-host-agent task 12c, SERVICE_VM sanitize)
// and the direct drives (.kiro/specs/storage-vm-nvme/ Requirement 20.3,
// hull/direct_drives.hpp) both use it, so it is built in every
// configuration (.kiro/specs/cardless-host-option/ design "Direct drives
// and EC2's acceptance policy").
//
// Not thread-safe: the agent's loop owns it.

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "helm/mailbox.hpp"
#include "hull/nvme_admin.hpp"
#include "hull/pci_function.hpp"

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

}  // namespace ak::hull
