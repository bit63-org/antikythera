// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// NvmeAdmin: hull's own NVMe admin queue on a drive it holds through VFIO
// (.kiro/specs/hull-host-agent/ Requirement 11.1 and 11.6, task 12).
//
// A storage host's provisioning frame names a service VM's drives by
// serial, and hull's kernel has no block layer (CONFIG_BLOCK is forbidden
// in the strict kernel), so no nvme driver can tell hull which function
// is which drive. hull asks each allow-listed drive itself: enable the
// controller with a one-page admin queue pair in the function's DMA
// window, send Identify Controller, read the serial, disable it again.
// The same queue runs Sanitize and reads the Sanitize Status log page when
// a service VM's drives are sanitized (Requirement 11.6): hull does that
// itself, with the service VM stopped and the drive back with root, so
// the per-drive result comes from hull, not from the untrusted service VM
// (Requirement 11.7).
//
// The controller is the drive's firmware: every byte it writes is decoded
// field by field (oar/blk/drive_health.hpp), every wait is bounded, and
// nothing it says sizes a copy. Only the admin queue exists; no I/O queue
// is ever created. The window holds the submission queue, the completion
// queue and one data page, and the IOMMU maps nothing else, so a drive
// that misbehaves can reach only those three pages.
//
// Polled, never interrupt-driven. Single-threaded; one command at a time.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <span>
#include <string>

#include "hull/pci_function.hpp"
#include "oar/blk/drive_health.hpp"

namespace ak::hull {

namespace nvme {
// Controller registers (NVM Express Base Specification 2.0, 3.1).
inline constexpr std::uint64_t reg_cap = 0x00;
inline constexpr std::uint64_t reg_vs = 0x08;
inline constexpr std::uint64_t reg_cc = 0x14;
inline constexpr std::uint64_t reg_csts = 0x1C;
inline constexpr std::uint64_t reg_aqa = 0x24;
inline constexpr std::uint64_t reg_asq = 0x28;
inline constexpr std::uint64_t reg_acq = 0x30;
inline constexpr std::uint64_t doorbell_base = 0x1000;

inline constexpr std::uint32_t cc_enable = 0x1;
inline constexpr std::uint32_t csts_ready = 0x1;
inline constexpr std::uint32_t csts_fatal = 0x2;

inline constexpr std::uint8_t opcode_get_log_page = 0x02;
inline constexpr std::uint8_t opcode_identify = 0x06;
inline constexpr std::uint8_t opcode_sanitize = 0x84;
inline constexpr std::uint8_t log_sanitize_status = 0x81;
inline constexpr std::uint8_t log_firmware_slot = 0x03;

inline constexpr std::size_t page = 4096;
inline constexpr std::size_t sq_entry = 64;
inline constexpr std::size_t cq_entry = 16;
inline constexpr std::uint16_t queue_depth = 8;
// Submission queue, completion queue, data: one page each.
inline constexpr std::size_t window_bytes = 3 * page;
}  // namespace nvme

enum class NvmeAdminError : std::uint8_t {
    window,       // the DMA window is smaller than three pages or not page aligned
    registers,    // a register access failed
    not_nvme,     // CAP says no NVM command set, or a 4 KiB page is out of its range
    timeout,      // the controller did not become ready or idle, or a command did not complete
    fatal,        // CSTS.CFS: the controller reported a fatal status
    command,      // a command completed with an error status (status() has it)
    bad_data,     // the controller's data did not decode
    not_enabled,  // a command on a disabled admin queue
};

[[nodiscard]] auto to_string(NvmeAdminError e) noexcept -> const char*;

class NvmeAdmin {
public:
    using Clock = std::chrono::steady_clock;

    struct Options {
        // Bounds every single command; the controller's own CAP.TO
        // bounds enable and disable, capped at max_ready.
        std::chrono::milliseconds command_timeout{std::chrono::seconds{5}};
        std::chrono::milliseconds max_ready{std::chrono::seconds{30}};
        // Between polls; tests make it zero.
        std::chrono::microseconds poll{std::chrono::microseconds{200}};
    };

    // `function` (not owned) is a drive's VFIO function, its BAR 0 the
    // controller's registers. Nothing is touched until enable().
    explicit NvmeAdmin(HostFunction& function) : NvmeAdmin(function, Options{}) {}
    NvmeAdmin(HostFunction& function, Options options);
    NvmeAdmin(const NvmeAdmin&) = delete;
    auto operator=(const NvmeAdmin&) -> NvmeAdmin& = delete;
    NvmeAdmin(NvmeAdmin&&) = delete;
    auto operator=(NvmeAdmin&&) -> NvmeAdmin& = delete;
    // Disables the controller if this enabled it.
    ~NvmeAdmin();

    // Resets the controller (CC.EN = 0, wait for CSTS.RDY = 0), sets up the
    // admin queue pair in the window and enables it.
    [[nodiscard]] auto enable() -> std::expected<void, NvmeAdminError>;
    // CC.EN = 0 and wait for the controller to be idle. Idempotent.
    auto disable() -> std::expected<void, NvmeAdminError>;

    [[nodiscard]] auto identify_controller()
        -> std::expected<oar::blk::ControllerIdentity, NvmeAdminError>;
    // Starts one Sanitize action (no-deallocate-after off, one pass for
    // overwrite). It runs in the controller; sanitize_status() follows it.
    [[nodiscard]] auto start_sanitize(oar::blk::SanitizeAction action)
        -> std::expected<void, NvmeAdminError>;
    [[nodiscard]] auto sanitize_status() -> std::expected<oar::blk::SanitizeStatus, NvmeAdminError>;
    // The Firmware Slot Information log page's active slot (AFI bits 2:0,
    // 1 to 7), what a direct drive's release checks the tenant did not
    // change (storage-vm-nvme Requirement 20.3). bad_data for slot 0.
    [[nodiscard]] auto active_firmware_slot() -> std::expected<std::uint8_t, NvmeAdminError>;

    // The status field (SCT << 8 | SC) of the last command that failed.
    [[nodiscard]] auto status() const noexcept -> std::uint16_t { return _status; }

private:
    struct Command {
        std::uint8_t opcode{0};
        std::uint32_t nsid{0};
        bool data{false};  // PRP1 = the data page
        std::uint32_t cdw10{0};
        std::uint32_t cdw11{0};
    };
    auto run(const Command& c) -> std::expected<void, NvmeAdminError>;
    auto wait_ready(bool ready) -> std::expected<void, NvmeAdminError>;
    auto read32(std::uint64_t reg) -> std::expected<std::uint32_t, NvmeAdminError>;
    auto write32(std::uint64_t reg, std::uint32_t v) -> std::expected<void, NvmeAdminError>;
    auto write64(std::uint64_t reg, std::uint64_t v) -> std::expected<void, NvmeAdminError>;
    [[nodiscard]] auto data_page() const -> std::span<const std::byte>;

    HostFunction* _function;
    Options _options;
    DmaWindow _dma{};
    std::uint64_t _cap{0};
    std::chrono::milliseconds _ready_timeout{0};
    std::uint32_t _doorbell_stride{4};
    bool _enabled{false};
    std::uint16_t _sq_tail{0};
    std::uint16_t _cq_head{0};
    bool _phase{true};
    std::uint16_t _cid{0};
    std::uint16_t _status{0};
};

// The serial of the drive behind `function`: enable, Identify Controller,
// disable. What hull matches a provisioning frame's drive serials against.
[[nodiscard]] auto read_drive_serial(HostFunction& function, NvmeAdmin::Options options = {})
    -> std::expected<std::string, NvmeAdminError>;

}  // namespace ak::hull
