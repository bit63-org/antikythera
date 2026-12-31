// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 20d: the console lines hull prints
// about its direct drives (hull/drive_notes.hpp), which harbor's direct
// drive case (harbor/kvm.sh drives) reads: one per state change, never
// for a resend, the reason a drive is held, and each sanitize's result;
// nothing for another device's fault or a service VM's sanitize.

#define BOOST_TEST_MODULE drive_notes_test
#include <boost/test/unit_test.hpp>

#include <optional>
#include <string>

#include "helm/mailbox.hpp"
#include "hull/drive_notes.hpp"

namespace mb = ak::helm::mailbox;
using ak::hull::DriveNotes;

namespace {

auto drive(mb::DirectDriveState state) -> mb::DirectDriveEvent {
    return {.slot = 6,
            .state = state,
            .function = 0,
            .size_bytes = 3ULL << 30U,
            .serial = mb::drive_text_field<mb::drive_serial_size>("akdirect0"),
            .firmware = mb::drive_text_field<mb::drive_firmware_size>("10.2.4"),
            .model = mb::drive_text_field<mb::drive_model_size>("QEMU NVMe Ctrl")};
}

auto held(std::uint8_t slot, std::uint16_t fn, std::uint64_t reason) -> mb::HostFault {
    return {.code = mb::FaultCode::device_lost, .slot = slot, .detail = fn | (reason << 16U)};
}

}  // namespace

BOOST_AUTO_TEST_CASE(state_changes_print_once) {
    DriveNotes notes;
    BOOST_TEST(notes.note(drive(mb::DirectDriveState::ready)).value() ==
               "direct drive 6.0 (serial akdirect0, model QEMU NVMe Ctrl, firmware 10.2.4, "
               "3072 MiB): ready");
    // hull resends every drive's state at each connection and every 60 s.
    BOOST_TEST(!notes.note(drive(mb::DirectDriveState::ready)).has_value());
    BOOST_TEST(notes.note(drive(mb::DirectDriveState::in_use)).value().ends_with("): in use"));
    BOOST_TEST(
        notes.note(drive(mb::DirectDriveState::sanitizing)).value().ends_with("): sanitizing"));
    BOOST_TEST(notes.note(drive(mb::DirectDriveState::ready)).value().ends_with("): ready"));
}

BOOST_AUTO_TEST_CASE(held_drive_names_its_reason) {
    DriveNotes notes;
    // Another slot's loss before any drive is known says nothing.
    BOOST_TEST(!notes.note(held(6, 0, 5)).has_value());
    (void)notes.note(drive(mb::DirectDriveState::held));
    BOOST_TEST(notes.note(held(6, 0, 5)).value() == "direct drive 6.0 held: data present at boot");
    BOOST_TEST(notes.note(held(6, 0, 2)).value() == "direct drive 6.0 held: sanitize failed");
    BOOST_TEST(notes.note(held(6, 0, 9)).value() == "direct drive 6.0 held: reason 9");
    // Another function of the slot, or another fault code, is not this drive.
    BOOST_TEST(!notes.note(held(6, 1, 5)).has_value());
    BOOST_TEST(
        !notes.note(mb::HostFault{.code = mb::FaultCode::iommu_fault, .slot = 6, .detail = 0})
             .has_value());
}

BOOST_AUTO_TEST_CASE(fault_of_a_ready_drive_is_not_a_hold) {
    DriveNotes notes;
    (void)notes.note(drive(mb::DirectDriveState::ready));
    BOOST_TEST(!notes.note(held(6, 0, 5)).has_value());
}

BOOST_AUTO_TEST_CASE(sanitize_results) {
    DriveNotes notes;
    BOOST_TEST(notes
                   .note(mb::DriveSanitized{.service = mb::sanitized_direct_drive,
                                            .slot = 6,
                                            .result = mb::SanitizeResult::ok,
                                            .action = 2,
                                            .serial = mb::drive_serial_field("akdirect0")})
                   .value() == "direct drive slot 6 sanitized: ok (block erase, serial akdirect0)");
    BOOST_TEST(notes
                   .note(mb::DriveSanitized{.service = mb::sanitized_direct_drive,
                                            .slot = 6,
                                            .result = mb::SanitizeResult::unsupported,
                                            .action = 0,
                                            .serial = mb::drive_serial_field("x")})
                   .value() == "direct drive slot 6 sanitized: unsupported (action 0, serial x)");
    // A service VM's drive (service 1, khold) is not a direct drive.
    BOOST_TEST(!notes
                    .note(mb::DriveSanitized{.service = 1,
                                             .slot = 0,
                                             .result = mb::SanitizeResult::ok,
                                             .action = 2,
                                             .serial = mb::drive_serial_field("k")})
                    .has_value());
    BOOST_TEST(!notes.note(mb::ListVms{}).has_value());
}
