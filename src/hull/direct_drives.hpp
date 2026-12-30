// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Direct-attached drives (.kiro/specs/storage-vm-nvme/ Requirement 20,
// design "Direct-attached drives"; built only with CONFIG_AK_DIRECT_DRIVES,
// cardless-host-option Requirement 6): whole host NVMe drives that hull
// passes by VFIO straight to one tenant VM, as EC2's instance store.
//
// hull.conf's direct-drive lines name them (a slot of type nvme_drive,
// hull/host_setup.hpp). Each drive is in one of four states, which hull
// sends helm as a DIRECT_DRIVE event on every change and again for every
// drive at each mailbox connection and every `resend` interval, so a
// helm that restarted learns them without asking:
//
//   sanitizing  after a VM, once the VMM is gone and the group is back
//               with root, hull sanitizes the drive over its own admin
//               queue.
//   ready       empty (see below) and its firmware unchanged: CREATE_VM
//               may name it.
//   in_use      a VM holds it, from its CREATE_VM to its end.
//   held        its identity could not be read, it held data at boot, its
//               sanitize failed, its firmware revision or active slot is
//               not what hull read at boot (the tenant held its admin
//               queue, so it could have flashed it), or its reset failed.
//               It is never handed out again this boot, and hull raises a
//               device_lost host fault.
//
// At boot hull never wipes a drive. It reads the drive's identity (serial,
// model, firmware revision, active firmware slot, capacity) and its
// Sanitize Status log. A drive whose Global Data Erased bit says nothing
// was written since its last sanitize (or since manufacture) is ready. Any
// other drive is held: it may be a tenant's from before a crash, but it
// may as well be a storage VM's or khold's drive, or the host's boot disk,
// named in a direct-drive line by mistake, and only an operator can tell.
// So the only drives hull ever sanitizes are ones it handed out empty.
//
// Each sanitize's result is a DRIVE_SANITIZED event (service 0, the
// drive's slot, by serial). After a VM, DEVICE_RELEASED follows it: reset
// ok exactly when the drive went back to ready, failed when it is held,
// so helm faults it and keeps it out of its pool.
//
// The host fault's detail is the drive's function number in bits 0-15 and
// the reason (DriveHoldReason) in bits 16-23: below 2^32, so helm never
// takes it for a storage VM's loss.
//
// Not thread-safe: the agent's loop owns it.

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/device_inventory.hpp"
#include "hull/drive_sanitize.hpp"
#include "hull/vm_supervisor.hpp"

namespace ak::hull {

// What hull reads from a drive's controller.
struct DriveIdentity {
    std::string serial;
    std::string model;
    std::string firmware;           // the revision (Identify Controller FR)
    std::uint8_t firmware_slot{0};  // the active slot, 1 to 7
    std::uint64_t size_bytes{0};    // TNVMCAP; 0 when unreported
    // Sanitize Status's Global Data Erased bit: nothing written since the
    // last sanitize or since manufacture. False when the log is unread.
    bool erased{false};
    friend auto operator==(const DriveIdentity&, const DriveIdentity&) -> bool = default;
};

class DriveProbe {
public:
    DriveProbe() = default;
    DriveProbe(const DriveProbe&) = delete;
    auto operator=(const DriveProbe&) -> DriveProbe& = delete;
    DriveProbe(DriveProbe&&) = delete;
    auto operator=(DriveProbe&&) -> DriveProbe& = delete;
    virtual ~DriveProbe() = default;

    // The identity of the drive at `bdf`, whose VFIO group is root's.
    [[nodiscard]] virtual auto identify(const std::string& bdf)
        -> std::expected<DriveIdentity, std::string> = 0;
};

// The real one: the drive's VFIO function and hull's admin queue
// (enable, Identify Controller, the firmware slot log, disable).
class NvmeDriveProbe final : public DriveProbe {
public:
    struct Options {
        std::string sysfs{"/sys"};
        std::string dev{"/dev"};
        NvmeAdmin::Options admin{};
    };
    NvmeDriveProbe() : NvmeDriveProbe(Options{}) {}
    explicit NvmeDriveProbe(Options options) : _options{std::move(options)} {}
    [[nodiscard]] auto identify(const std::string& bdf)
        -> std::expected<DriveIdentity, std::string> override;

private:
    Options _options;
};

// The same over any HostFunction (tests run it on a model controller).
[[nodiscard]] auto identify_over(HostFunction& function, NvmeAdmin::Options admin)
    -> std::expected<DriveIdentity, std::string>;

// Why a drive is held. Values are the host fault's detail bits 16-23.
enum class DriveHoldReason : std::uint8_t {
    unreadable = 1,        // its identity could not be read
    sanitize_failed = 2,   // DRIVE_SANITIZED said so
    firmware_changed = 3,  // its revision or active slot is not the boot's
    reset_failed = 4,      // its function reset failed after the VM
    data_present = 5,      // at boot, it held data (not Global Data Erased)
};

class DirectDrives final : public DirectDriveHost {
public:
    using Clock = std::chrono::steady_clock;
    struct Options {
        // Every drive's state again after this long, for a helm that
        // restarted without a new mailbox connection.
        std::chrono::milliseconds resend{std::chrono::seconds{60}};
        std::function<Clock::time_point()> now{[] { return Clock::now(); }};
    };

    // `drives` are the inventory's nvme_drive entries. `sanitizer` and
    // `probe` outlive this. Nothing is touched until start().
    DirectDrives(std::vector<InventoryEntry> drives, DriveSanitizer& sanitizer, DriveProbe& probe)
        : DirectDrives(std::move(drives), sanitizer, probe, Options{}) {}
    DirectDrives(std::vector<InventoryEntry> drives, DriveSanitizer& sanitizer, DriveProbe& probe,
                 Options options);

    // Reads each drive's identity: an empty one is ready, any other held.
    auto start() -> void;

    [[nodiscard]] auto ready(const InventoryEntry& drive) const -> bool override;
    auto taken(const InventoryEntry& drive, std::uint64_t vm_id) -> void override;
    auto released(const InventoryEntry& drive, std::uint64_t vm_id, bool reset_ok) -> void override;
    auto poll() -> bool override;
    [[nodiscard]] auto take_events() -> std::vector<helm::mailbox::Body> override;
    auto resend_states() -> void override;

    [[nodiscard]] auto state(const helm::mailbox::DeviceRef& ref) const
        -> std::optional<helm::mailbox::DirectDriveState>;
    [[nodiscard]] auto count() const noexcept -> std::size_t { return _drives.size(); }

private:
    struct Drive {
        InventoryEntry entry;
        std::optional<DriveIdentity> boot;  // read at start(); none: unreadable
        helm::mailbox::DirectDriveState state{helm::mailbox::DirectDriveState::sanitizing};
        std::optional<std::uint64_t> vm;  // the VM it serves, or is being sanitized after
        std::unique_ptr<DriveSanitize> run;
    };

    auto find(const helm::mailbox::DeviceRef& ref) -> Drive*;
    [[nodiscard]] auto find(const helm::mailbox::DeviceRef& ref) const -> const Drive*;
    auto set_state(Drive& d, helm::mailbox::DirectDriveState s) -> void;
    // Holds `d`: host fault, and DEVICE_RELEASED failed after a VM.
    auto hold(Drive& d, DriveHoldReason why) -> void;
    // A sanitize finished: DRIVE_SANITIZED, the firmware check, then the
    // drive's next state and, after a VM, DEVICE_RELEASED.
    auto finish(Drive& d, const DriveOutcome& outcome) -> void;
    [[nodiscard]] auto event_of(const Drive& d) const -> helm::mailbox::DirectDriveEvent;

    std::vector<Drive> _drives;
    DriveSanitizer* _sanitizer;
    DriveProbe* _probe;
    Options _options;
    Clock::time_point _next_resend{};
    std::vector<helm::mailbox::Body> _events;
};

}  // namespace ak::hull
