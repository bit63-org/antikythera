// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The parts of the factory installers that do not need the hardware:
// the slot boot entries and the reinstall rule for the sealed store.
// ak-card-install writes a BlueField card's eMMC (.kiro/specs/
// bluefield2-control-card/ Requirement 5, design "Factory install and
// recovery"; task 7), ak-host-install a kvm host's helm disk
// (.kiro/specs/helm-kvm-guests/ Requirement 8.6-8.7; task 10b). Each
// has an InstallProfile naming its partitions and entries.

#include <cstdint>
#include <expected>
#include <string_view>
#include <utility>

#include "card/gpt.hpp"
#include "helm/card_slots.hpp"
#include "helm/efi_vars.hpp"
#include "helm/helm_disk.hpp"

namespace ak::card {

inline constexpr std::string_view esp_path_a = "\\EFI\\ak\\card-a.efi";
inline constexpr std::string_view esp_path_b = "\\EFI\\ak\\card-b.efi";
inline constexpr std::string_view helm_esp_path_a = "\\EFI\\ak\\hull-a.efi";
inline constexpr std::string_view helm_esp_path_b = "\\EFI\\ak\\hull-b.efi";

// What an installer's layout calls things.
struct InstallProfile {
    std::string_view esp;
    std::string_view entry_a;
    std::string_view entry_b;
    std::string_view path_a;  // the slot's UKI on the ESP, as UEFI writes paths
    std::string_view path_b;
    std::string_view store;
    std::string_view state;
};

inline constexpr InstallProfile card_profile{.esp = helm::card_esp_label,
                                             .entry_a = helm::card_entry_a,
                                             .entry_b = helm::card_entry_b,
                                             .path_a = esp_path_a,
                                             .path_b = esp_path_b,
                                             .store = helm::card_store_label,
                                             .state = helm::card_state_label};
inline constexpr InstallProfile helm_disk_profile{.esp = helm::helm_esp_label,
                                                  .entry_a = helm::helm_entry_a,
                                                  .entry_b = helm::helm_entry_b,
                                                  .path_a = helm_esp_path_a,
                                                  .path_b = helm_esp_path_b,
                                                  .store = helm::helm_store_label,
                                                  .state = helm::helm_state_label};

struct BootEntries {
    std::uint16_t a{0};
    std::uint16_t b{0};
};

// Writes Boot#### for the profile's two slot entries, pointing at the
// UKIs on the layout's ESP, and puts them first in BootOrder: A, then B,
// then every other entry as it was, so the firmware's own HTTP Boot
// stays last and catches a card or host whose slots both fail
// (bluefield2-control-card Requirement 5.4, helm-kvm-guests 8.6).
// Earlier entries of the profile's (a reinstall) are reused, not
// duplicated; new ones take the lowest free numbers.
[[nodiscard]] auto install_boot_entries(helm::EfiVariables& vars, const GptLayout& layout,
                                        const InstallProfile& profile = card_profile)
    -> std::expected<BootEntries, helm::EfiError>;

enum class KeepStoreError : std::uint8_t {
    no_table,     // the disk has no table of ours to keep the store from
    no_store,     // the old table has no sealed store partition
    moved,        // the planned store does not have the old one's extent
    no_state,     // the old table has no state partition
    state_moved,  // the planned state does not have the old one's extent
};

[[nodiscard]] auto to_string(KeepStoreError e) noexcept -> const char*;

// A reinstall the controller asked to keep the sealed store (Requirement
// 5.5): the new plan takes the old ak-store's and ak-state's extents and
// GUIDs, so the store's bytes and helm's files (the store is sealed under
// the key they hold) are neither moved nor wiped. Without that request the
// installer wipes the store, and the controller has decommissioned the
// server first.
[[nodiscard]] auto keep_store(GptLayout& plan, const GptLayout& old,
                              const InstallProfile& profile = card_profile)
    -> std::expected<void, KeepStoreError>;

}  // namespace ak::card
