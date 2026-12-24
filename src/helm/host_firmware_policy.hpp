// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The host firmware policy (.kiro/specs/bluefield2-control-card/
// Requirement 3.2, design "Parked host"; task 3).
//
// On a BlueField-2 the host cannot be held in reset: a held host is a
// parked host, powered on and sitting in its own UEFI, so parking is only
// as safe as that firmware's settings. helm reads the host's BIOS
// attributes through the BMC's Redfish Bios resource at enrollment and on
// every card boot and compares them with the policy for the board:
//
//   host_firmware_policy  the expected attributes for a model, R640 first
//                         (attribute names to be confirmed on the bench,
//                         task 13). An attribute missing from the BMC's
//                         answer differs.
//   check_host_firmware   reads the attributes and lists the names that
//                         differ, sorted. Differences keep the host parked
//                         and are reported by name (report kind 42) with a
//                         host_firmware_policy host fault.
//   stage_host_firmware   on a signed host_firmware_apply at enrollment
//                         only: the differing attributes go to the BMC as
//                         a pending job for the host's next boot. helm
//                         never rewrites them on its own, because a change
//                         needs a host reboot and may be an attack.
//
// Not in the attribute table, and why:
//   - the setup password: Redfish never reads it back. Task 13 finds the
//     attribute that says one is set; helm never stages a password.
//   - Secure Boot's db holding only our certificate: the keys are not BIOS
//     attributes; SecureBootPolicy Custom is checked here and the db
//     contents through the BMC's SecureBoot resource in task 13.
//   - the iDRAC on its dedicated port: a Manager attribute, not a BIOS
//     one; checked with the Manager in task 13.
//   - AcPwrRcvryUserDelay: written from each power_policy (task 4).

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/host_power.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/report.hpp"

namespace ak::helm {

struct ExpectedAttribute {
    std::string name;
    std::vector<std::string> accepted;  // any of these values passes
    std::string stage;                  // what an apply writes (one of accepted)
    friend auto operator==(const ExpectedAttribute&, const ExpectedAttribute&) -> bool = default;
};

struct HostFirmwarePolicy {
    proto::HostFirmwareModel model{proto::HostFirmwareModel::r640};
    std::vector<ExpectedAttribute> attributes;  // sorted by name
};

struct HostFirmwareConfig {
    proto::HostFirmwareModel model{proto::HostFirmwareModel::r640};
    // The card's PF0 as the BIOS names the HTTP boot device's interface,
    // e.g. NIC.Slot.3-1-1.
    std::string http_interface;
    // The one UefiBootSeq entry allowed, e.g. NIC.HttpDevice.1-1.
    std::string boot_entry;
};

// nullopt if the model is unknown or a name is empty.
[[nodiscard]] auto host_firmware_policy(const HostFirmwareConfig& config)
    -> std::optional<HostFirmwarePolicy>;

// The names whose value the policy does not accept (or that are absent),
// sorted.
[[nodiscard]] auto policy_differences(const HostFirmwarePolicy& policy, const RedfishBios& bios)
    -> std::vector<std::string>;

struct FirmwareCheck {
    proto::HostFirmwareModel model{proto::HostFirmwareModel::r640};
    std::optional<PowerError> error;  // the Bios resource could not be read
    std::vector<std::string> differences;

    [[nodiscard]] auto ok() const noexcept -> bool { return !error && differences.empty(); }
    // The report for the controller: matches, differs or unreadable. At
    // most max_firmware_attributes names, the rest cut.
    [[nodiscard]] auto report() const -> proto::HostFirmwareReport;
    // A host_firmware_policy fault on helm's own board, unless ok().
    [[nodiscard]] auto fault() const -> std::optional<proto::HostFaultReport>;
};

[[nodiscard]] auto check_host_firmware(HostBios& bios, const HostFirmwarePolicy& policy)
    -> FirmwareCheck;

// Stages every differing attribute's policy value for the next boot. The
// report lists what was staged; nothing staged (already matching) is a
// matches report.
[[nodiscard]] auto stage_host_firmware(HostBios& bios, const HostFirmwarePolicy& policy,
                                       const FirmwareCheck& check)
    -> std::expected<proto::HostFirmwareReport, PowerError>;

}  // namespace ak::helm
