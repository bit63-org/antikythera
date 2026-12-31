// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The console lines hull prints about its direct drives (.kiro/specs/
// storage-vm-nvme/ Requirement 20, hull/direct_drives.hpp): one when a
// drive's state changes, why it was held, and each sanitize's result, so
// an operator (and harbor's direct drive case) sees a drive's life on
// the host's console without helm. hull sends the same events to helm.
//
//   direct drive 6.0 (serial S, model M, firmware F, N MiB): ready
//   direct drive 6.0 held: data present at boot
//   direct drive slot 6 sanitized: ok (block erase)
//
// A DIRECT_DRIVE event that repeats a drive's last state (hull resends
// every drive's state at each mailbox connection and every 60 s) prints
// nothing. Not thread-safe: the agent's loop owns it.

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>

#include "helm/mailbox.hpp"

namespace ak::hull {

class DriveNotes {
public:
    // The line for `event`, if it is a direct drive's and says something
    // new.
    [[nodiscard]] auto note(const helm::mailbox::Body& event) -> std::optional<std::string>;

private:
    // Each drive's last state, by (slot, function).
    std::map<std::pair<std::uint8_t, std::uint16_t>, helm::mailbox::DirectDriveState> _states;
};

}  // namespace ak::hull
