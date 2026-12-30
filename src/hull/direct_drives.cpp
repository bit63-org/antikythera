// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/direct_drives.hpp"

#include <algorithm>
#include <utility>

#include "hull/vfio_pci_function.hpp"

namespace ak::hull {

namespace {

namespace mb = helm::mailbox;

}  // namespace

auto identify_over(HostFunction& function, NvmeAdmin::Options admin_options)
    -> std::expected<DriveIdentity, std::string> {
    NvmeAdmin admin{function, admin_options};
    if (auto e = admin.enable(); !e) {
        return std::unexpected(std::string{"enable: "} + to_string(e.error()));
    }
    auto id = admin.identify_controller();
    if (!id) {
        return std::unexpected(std::string{"identify: "} + to_string(id.error()));
    }
    auto slot = admin.active_firmware_slot();
    if (!slot) {
        return std::unexpected(std::string{"firmware slot log: "} + to_string(slot.error()));
    }
    // An unreadable log leaves `erased` false: the drive is then held, not
    // wiped.
    const auto status = admin.sanitize_status();
    const bool erased = status && status->global_data_erased &&
                        status->state != oar::blk::SanitizeState::in_progress;
    (void)admin.disable();
    if (id->serial.empty()) {
        return std::unexpected(std::string{"identify: no serial"});
    }
    return DriveIdentity{.serial = std::move(id->serial),
                         .model = std::move(id->model),
                         .firmware = std::move(id->firmware),
                         .firmware_slot = *slot,
                         .size_bytes = id->total_bytes,
                         .erased = erased};
}

auto NvmeDriveProbe::identify(const std::string& bdf) -> std::expected<DriveIdentity, std::string> {
    auto fn = VfioPciFunction::open(bdf, _options.sysfs, _options.dev, nvme::window_bytes);
    if (!fn) {
        return std::unexpected("open " + bdf);
    }
    return identify_over(**fn, _options.admin);
}

DirectDrives::DirectDrives(std::vector<InventoryEntry> drives, DriveSanitizer& sanitizer,
                           DriveProbe& probe, Options options)
    : _sanitizer{&sanitizer}, _probe{&probe}, _options{std::move(options)} {
    for (auto& e : drives) {
        if (e.ref.type == mb::DeviceType::nvme_drive && e.kind == FunctionKind::pci) {
            _drives.push_back(Drive{.entry = std::move(e),
                                    .boot = std::nullopt,
                                    .state = mb::DirectDriveState::sanitizing,
                                    .vm = std::nullopt,
                                    .run = nullptr});
        }
    }
}

auto DirectDrives::start() -> void {
    for (auto& d : _drives) {
        auto id = _probe->identify(d.entry.bdf);
        if (!id) {
            hold(d, DriveHoldReason::unreadable);
            continue;
        }
        const bool erased = id->erased;
        d.boot = std::move(*id);
        // Never a wipe at boot: a drive holding data may be another part's
        // named here by mistake (see the header).
        if (!erased) {
            hold(d, DriveHoldReason::data_present);
            continue;
        }
        set_state(d, mb::DirectDriveState::ready);
    }
    _next_resend = _options.now() + _options.resend;
}

auto DirectDrives::find(const mb::DeviceRef& ref) -> Drive* {
    const auto it =
        std::ranges::find_if(_drives, [&](const Drive& d) { return d.entry.ref == ref; });
    return it == _drives.end() ? nullptr : &*it;
}

auto DirectDrives::find(const mb::DeviceRef& ref) const -> const Drive* {
    const auto it =
        std::ranges::find_if(_drives, [&](const Drive& d) { return d.entry.ref == ref; });
    return it == _drives.end() ? nullptr : &*it;
}

auto DirectDrives::state(const mb::DeviceRef& ref) const -> std::optional<mb::DirectDriveState> {
    const auto* d = find(ref);
    if (d == nullptr) {
        return std::nullopt;
    }
    return d->state;
}

auto DirectDrives::ready(const InventoryEntry& drive) const -> bool {
    const auto* d = find(drive.ref);
    return d != nullptr && d->state == mb::DirectDriveState::ready;
}

auto DirectDrives::taken(const InventoryEntry& drive, std::uint64_t vm_id) -> void {
    auto* d = find(drive.ref);
    if (d == nullptr || d->state != mb::DirectDriveState::ready) {
        return;
    }
    d->vm = vm_id;
    set_state(*d, mb::DirectDriveState::in_use);
}

auto DirectDrives::released(const InventoryEntry& drive, std::uint64_t vm_id, bool reset_ok)
    -> void {
    auto* d = find(drive.ref);
    if (d == nullptr) {
        return;
    }
    d->vm = vm_id;
    if (!reset_ok) {
        hold(*d, DriveHoldReason::reset_failed);
        return;
    }
    d->run = _sanitizer->begin(d->entry.bdf);
    set_state(*d, mb::DirectDriveState::sanitizing);
}

auto DirectDrives::poll() -> bool {
    bool any = false;
    for (auto& d : _drives) {
        if (!d.run) {
            continue;
        }
        if (auto outcome = d.run->poll()) {
            d.run.reset();
            finish(d, *outcome);
            any = true;
        }
    }
    if (const auto now = _options.now(); now >= _next_resend) {
        resend_states();
        _next_resend = now + _options.resend;
    }
    return any;
}

auto DirectDrives::finish(Drive& d, const DriveOutcome& outcome) -> void {
    _events.emplace_back(
        mb::DriveSanitized{.service = mb::sanitized_direct_drive,
                           .slot = d.entry.ref.slot,
                           .result = outcome.result,
                           .action = outcome.action,
                           .serial = mb::drive_serial_field(d.boot ? d.boot->serial : "")});
    if (outcome.result != mb::SanitizeResult::ok) {
        hold(d, DriveHoldReason::sanitize_failed);
        return;
    }
    // The tenant held the drive's admin queue: a firmware download and
    // commit would show here as a new revision or another active slot.
    const auto now = _probe->identify(d.entry.bdf);
    if (!now || !d.boot || now->firmware != d.boot->firmware ||
        now->firmware_slot != d.boot->firmware_slot) {
        hold(d, now ? DriveHoldReason::firmware_changed : DriveHoldReason::unreadable);
        return;
    }
    set_state(d, mb::DirectDriveState::ready);
    if (d.vm) {
        _events.emplace_back(mb::DeviceReleased{
            .vm_id = *d.vm, .device = d.entry.ref, .reset = mb::ResetResult::ok});
        d.vm.reset();
    }
}

auto DirectDrives::hold(Drive& d, DriveHoldReason why) -> void {
    d.run.reset();
    set_state(d, mb::DirectDriveState::held);
    _events.emplace_back(mb::HostFault{.code = mb::FaultCode::device_lost,
                                       .slot = d.entry.ref.slot,
                                       .detail = std::uint64_t{d.entry.ref.function} |
                                                 (std::uint64_t{std::to_underlying(why)} << 16U)});
    if (d.vm) {
        _events.emplace_back(mb::DeviceReleased{
            .vm_id = *d.vm, .device = d.entry.ref, .reset = mb::ResetResult::failed});
        d.vm.reset();
    }
}

auto DirectDrives::set_state(Drive& d, mb::DirectDriveState s) -> void {
    d.state = s;
    _events.emplace_back(event_of(d));
}

auto DirectDrives::event_of(const Drive& d) const -> mb::DirectDriveEvent {
    const DriveIdentity none{};
    const auto& id = d.boot ? *d.boot : none;
    return mb::DirectDriveEvent{
        .slot = d.entry.ref.slot,
        .state = d.state,
        .function = d.entry.ref.function,
        .size_bytes = id.size_bytes,
        .serial = mb::drive_text_field<mb::drive_serial_size>(id.serial),
        .firmware = mb::drive_text_field<mb::drive_firmware_size>(id.firmware),
        .model = mb::drive_text_field<mb::drive_model_size>(id.model)};
}

auto DirectDrives::resend_states() -> void {
    for (const auto& d : _drives) {
        _events.emplace_back(event_of(d));
    }
}

auto DirectDrives::take_events() -> std::vector<mb::Body> {
    return std::exchange(_events, {});
}

}  // namespace ak::hull
