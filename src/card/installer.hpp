// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The parts of the factory installer (ak-card-install; .kiro/specs/
// bluefield2-control-card/ Requirement 5, design "Factory install and
// recovery"; task 7) that do not need the card: the slot boot entries
// and the reinstall rule for the sealed store.

#include <cstdint>
#include <expected>
#include <utility>

#include "card/gpt.hpp"
#include "helm/efi_vars.hpp"

namespace ak::card {

inline constexpr std::string_view esp_path_a = "\\EFI\\ak\\card-a.efi";
inline constexpr std::string_view esp_path_b = "\\EFI\\ak\\card-b.efi";

struct BootEntries {
    std::uint16_t a{0};
    std::uint16_t b{0};
};

// Writes Boot#### for ak-card-a and ak-card-b, pointing at the UKIs on
// the layout's ESP, and puts them first in BootOrder: A, then B, then
// every other entry as it was, so the card UEFI's own out-of-band HTTP
// Boot stays last and catches a card whose slots both fail (Requirement
// 5.4). Earlier ak-card entries (a reinstall) are reused, not
// duplicated; new ones take the lowest free numbers.
[[nodiscard]] auto install_boot_entries(helm::EfiVariables& vars, const GptLayout& layout)
    -> std::expected<BootEntries, helm::EfiError>;

enum class KeepStoreError : std::uint8_t {
    no_table,     // the disk has no table of ours to keep the store from
    no_store,     // the old table has no ak-store
    moved,        // the planned ak-store does not have the old one's extent
    no_state,     // the old table has no ak-state
    state_moved,  // the planned ak-state does not have the old one's extent
};

[[nodiscard]] auto to_string(KeepStoreError e) noexcept -> const char*;

// A reinstall the controller asked to keep the sealed store (Requirement
// 5.5): the new plan takes the old ak-store's and ak-state's extents and
// GUIDs, so the store's bytes and helm's files (the store is sealed under
// the key they hold) are neither moved nor wiped. Without that request the
// installer wipes the store, and the controller has decommissioned the
// server first.
[[nodiscard]] auto keep_store(GptLayout& plan, const GptLayout& old)
    -> std::expected<void, KeepStoreError>;

}  // namespace ak::card
