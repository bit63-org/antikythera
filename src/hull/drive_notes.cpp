// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/drive_notes.hpp"

#include <span>
#include <string_view>
#include <variant>

namespace ak::hull {

namespace {

namespace mb = helm::mailbox;

// An NVMe text field without its padding spaces.
auto text(std::span<const std::byte> field) -> std::string {
    std::string out;
    for (const auto b : field) {
        out.push_back(static_cast<char>(b));
    }
    while (!out.empty() && (out.back() == ' ' || out.back() == '\0')) {
        out.pop_back();
    }
    return out;
}

auto state_name(mb::DirectDriveState s) -> std::string_view {
    switch (s) {
        case mb::DirectDriveState::ready:
            return "ready";
        case mb::DirectDriveState::in_use:
            return "in use";
        case mb::DirectDriveState::sanitizing:
            return "sanitizing";
        case mb::DirectDriveState::held:
            return "held";
    }
    return "unknown state";
}

// DriveHoldReason (hull/direct_drives.hpp), in the host fault's bits 16-23.
auto hold_reason(std::uint64_t detail) -> std::string {
    switch ((detail >> 16U) & 0xFFU) {
        case 1:
            return "identity unreadable";
        case 2:
            return "sanitize failed";
        case 3:
            return "firmware changed";
        case 4:
            return "reset failed";
        case 5:
            return "data present at boot";
        default:
            return "reason " + std::to_string((detail >> 16U) & 0xFFU);
    }
}

auto result_name(mb::SanitizeResult r) -> std::string_view {
    switch (r) {
        case mb::SanitizeResult::ok:
            return "ok";
        case mb::SanitizeResult::failed:
            return "failed";
        case mb::SanitizeResult::unsupported:
            return "unsupported";
        case mb::SanitizeResult::unreachable:
            return "unreachable";
    }
    return "unknown result";
}

// SANACT values (oar/blk/drive_health.hpp's SanitizeAction).
auto action_name(std::uint8_t a) -> std::string {
    switch (a) {
        case 2:
            return "block erase";
        case 3:
            return "overwrite";
        case 4:
            return "crypto erase";
        default:
            return "action " + std::to_string(a);
    }
}

auto drive_name(std::uint8_t slot, std::uint16_t function) -> std::string {
    return "direct drive " + std::to_string(slot) + "." + std::to_string(function);
}

}  // namespace

auto DriveNotes::note(const mb::Body& event) -> std::optional<std::string> {
    if (const auto* d = std::get_if<mb::DirectDriveEvent>(&event)) {
        const auto key = std::pair{d->slot, d->function};
        const auto it = _states.find(key);
        if (it != _states.end() && it->second == d->state) {
            return std::nullopt;
        }
        _states[key] = d->state;
        return drive_name(d->slot, d->function) + " (serial " + text(d->serial) + ", model " +
               text(d->model) + ", firmware " + text(d->firmware) + ", " +
               std::to_string(d->size_bytes >> 20U) + " MiB): " + std::string{state_name(d->state)};
    }
    if (const auto* f = std::get_if<mb::HostFault>(&event)) {
        // A direct drive's loss: its slot is one of the drives' (each
        // drive's DIRECT_DRIVE held comes first).
        const auto function = static_cast<std::uint16_t>(f->detail & 0xFFFFU);
        const auto it = _states.find(std::pair{f->slot, function});
        if (f->code != mb::FaultCode::device_lost || it == _states.end() ||
            it->second != mb::DirectDriveState::held) {
            return std::nullopt;
        }
        return drive_name(f->slot, function) + " held: " + hold_reason(f->detail);
    }
    if (const auto* s = std::get_if<mb::DriveSanitized>(&event)) {
        if (s->service != mb::sanitized_direct_drive) {
            return std::nullopt;
        }
        return "direct drive slot " + std::to_string(s->slot) +
               " sanitized: " + std::string{result_name(s->result)} + " (" +
               action_name(s->action) + ", serial " + text(s->serial) + ")";
    }
    return std::nullopt;
}

}  // namespace ak::hull
