// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What the storage VM reads from its NVMe drives' admin queues
// (.kiro/specs/storage-vm-nvme/ task 8, Requirements 5.7 and 6.4):
//
//   - Identify Controller: serial, model and firmware for the capacity
//     report, and SANICAP, the Sanitize actions the drive supports;
//   - the SMART / Health Information log page (02h): critical warnings
//     for the capacity report's drive byte, wear and error counters;
//   - the Sanitize Status log page (81h): progress of a decommission
//     sanitize.
//
// The bytes come from a drive's firmware through SPDK's userspace driver,
// so they are decoded field by field with ak::wire and every value is
// kept as the drive gave it; nothing here trusts a length or an index
// from the drive. Layouts are NVM Express Base Specification 2.0 (the
// fields used here are the same back to 1.3). oar/blk/spdk/drive_admin.hpp
// sends the commands.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace ak::oar::blk {

// A log page this code reads is 512 bytes; Identify data is 4 KiB.
inline constexpr std::size_t nvme_log_page_bytes = 512;
inline constexpr std::size_t nvme_identify_bytes = 4096;

enum class DriveLogError : std::uint8_t {
    truncated,  // shorter than the page or the Identify data
    bad_state,  // Sanitize Status: SSTAT names no state the spec defines
};

// SMART critical warning bits (log page 02h byte 0). Any bit set means
// the drive wants replacing or is about to stop taking writes; the
// capacity report carries the byte as is.
namespace critical_warning {
inline constexpr std::uint8_t spare_below_threshold = 0x01;
inline constexpr std::uint8_t temperature = 0x02;
inline constexpr std::uint8_t reliability_degraded = 0x04;
inline constexpr std::uint8_t read_only = 0x08;
inline constexpr std::uint8_t volatile_backup_failed = 0x10;
inline constexpr std::uint8_t pmr_read_only = 0x20;
}  // namespace critical_warning

struct SmartLog {
    std::uint8_t critical_warning{0};
    std::uint16_t temperature_kelvin{0};  // composite temperature
    std::uint8_t available_spare{0};      // percent of spare left
    std::uint8_t spare_threshold{0};      // percent at which bit 0 sets
    std::uint8_t percentage_used{0};      // wear estimate; may pass 100
    // The spec's counters are 128-bit; these saturate at 2^64 - 1, which
    // no drive reaches (2^64 data units is 9.4 ZB).
    std::uint64_t data_units_read{0};     // thousands of 512-byte units
    std::uint64_t data_units_written{0};  // thousands of 512-byte units
    std::uint64_t power_on_hours{0};
    std::uint64_t unsafe_shutdowns{0};
    std::uint64_t media_errors{0};
    std::uint64_t error_log_entries{0};

    friend auto operator==(const SmartLog&, const SmartLog&) -> bool = default;
};

[[nodiscard]] auto decode_smart_log(std::span<const std::byte> page)
    -> std::expected<SmartLog, DriveLogError>;

// Sanitize actions (Sanitize command CDW10 SANACT).
enum class SanitizeAction : std::uint8_t {
    block_erase = 2,
    overwrite = 3,
    crypto_erase = 4,
};

struct SanitizeCaps {
    bool crypto_erase{false};
    bool block_erase{false};
    bool overwrite{false};

    friend auto operator==(const SanitizeCaps&, const SanitizeCaps&) -> bool = default;
};

struct ControllerIdentity {
    std::uint16_t pci_vendor{0};
    std::string serial;    // ASCII, trailing spaces trimmed, non-printables as '?'
    std::string model;     // the same
    std::string firmware;  // the same
    SanitizeCaps sanitize;
    // TNVMCAP (bytes 280-295), the NVM capacity in bytes: 0 when the drive
    // does not report it, saturated at 2^64 - 1.
    std::uint64_t total_bytes{0};

    friend auto operator==(const ControllerIdentity&, const ControllerIdentity&) -> bool = default;
};

[[nodiscard]] auto decode_controller_identity(std::span<const std::byte> data)
    -> std::expected<ControllerIdentity, DriveLogError>;

// Decommission (Requirement 5.7): crypto erase first, so the media keys
// are gone even if a later pass is cut short, then block erase, which
// returns every block to the deallocated state. Overwrite only when the
// drive has neither, since it is slow and wears the drive. Empty means
// the drive cannot sanitize, which decommission reports as a failure.
[[nodiscard]] auto sanitize_plan(const SanitizeCaps& caps) -> std::vector<SanitizeAction>;

enum class SanitizeState : std::uint8_t {
    never = 0,                    // no sanitize since manufacture
    succeeded = 1,                // last sanitize completed
    in_progress = 2,              // one is running: see progress
    failed = 3,                   // last sanitize failed
    succeeded_no_deallocate = 4,  // completed; blocks not deallocated
};

struct SanitizeStatus {
    // Fraction done of the running sanitize, in 65536ths (SPROG); 65535
    // when none is running.
    std::uint16_t progress{0};
    SanitizeState state{SanitizeState::never};
    bool global_data_erased{false};  // no user data written since
    // CDW10 of the sanitize this status is for, so a caller can tell its
    // own run from an earlier one.
    std::uint32_t command_dw10{0};

    [[nodiscard]] auto action() const -> std::uint8_t {
        return static_cast<std::uint8_t>(command_dw10 & 0x7U);
    }

    friend auto operator==(const SanitizeStatus&, const SanitizeStatus&) -> bool = default;
};

[[nodiscard]] auto decode_sanitize_status(std::span<const std::byte> page)
    -> std::expected<SanitizeStatus, DriveLogError>;

}  // namespace ak::oar::blk
