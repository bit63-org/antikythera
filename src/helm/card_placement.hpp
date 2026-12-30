// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// How a card runs, combined or as one half of the split placement
// (.kiro/specs/bluefield2-control-card/ Requirements 7.1-7.6, design
// "Combined and split placement"; task 9).
//
// The card image is the same in every placement; only what ak-card-init
// starts differs. Init reads the card's part from the UEFI variable
// AkPlacement (our vendor GUID, the word combined, control or data), set
// for the next boot:
//
//   combined  every service (helm and the data roles on one card)
//   control   helm only: the data roles run on the data card
//   data      the data roles only, no helm: they enroll with the control
//             card's helm over the card sideband
//   host-storage
//             helm and oar-net, no oar-blk: storage runs in VMs hull
//             starts on the host, whose oar-blk reaches helm over the host
//             port (.kiro/specs/storage-vm-nvme/ Requirement 19; a build
//             without AK_HOST_STORAGE_VM refuses the record)
//
// A card without the variable runs combined, so a new card works alone
// (Requirement 7.2). CardPlacementKeeper is helm's half: it verifies a
// card_placement record (link type 26), keeps the newest in the sealed
// store, and writes this card's part to AkPlacement, so it applies at the
// next card boot and never under a running host. The record applies to
// whichever card it names: the control card becomes control, and a card
// named as the data card (which runs helm until then, combined) becomes
// data. A record naming neither card is refused.

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "helm/efi_vars.hpp"
#include "helm/power_on.hpp"
#include "helm/sealed_store.hpp"
#include "proto/card_placement.hpp"

namespace ak::helm {

inline constexpr std::string_view ak_vendor_guid = "3c5e1a7d-8b42-4f6e-a1d9-5b0c7e2f9a14";
inline constexpr std::string_view placement_variable =
    "AkPlacement-3c5e1a7d-8b42-4f6e-a1d9-5b0c7e2f9a14";
inline constexpr std::string_view card_placement_object = "helm.card-placement";
// helm.sideband-pin.N: the data card's sideband key pinned for slot N
// (task 12). Keeping a new placement forgets them all.
inline constexpr std::string_view sideband_pin_prefix = "helm.sideband-pin.";

enum class CardRunAs : std::uint8_t {
    combined,
    control,
    data,
    host_storage,
};

[[nodiscard]] auto to_string(CardRunAs r) noexcept -> std::string_view;
[[nodiscard]] auto parse_run_as(std::string_view word) noexcept -> std::optional<CardRunAs>;

// AkPlacement's value: the word, unterminated.
[[nodiscard]] auto read_run_as(EfiVariables& vars) -> std::optional<CardRunAs>;
[[nodiscard]] auto write_run_as(EfiVariables& vars, CardRunAs r) -> bool;

// This card's part in a placement: control or data when it is named so in
// a split record, host_storage or combined when it is the control card of
// a host_storage or combined one; nullopt when the record does not name
// it.
[[nodiscard]] auto run_as_for(const proto::CardPlacement& p, const proto::IdentityText& own_serial)
    -> std::optional<CardRunAs>;

class CardPlacementKeeper {
public:
    // None of the pointers is owned; `store` may be null (memory only),
    // `verifier` null refuses every record, `vars` null keeps the record
    // without setting the next boot (harbor without UEFI).
    CardPlacementKeeper(std::uint64_t server_id, proto::IdentityText own_serial, SealedStore* store,
                        const RecordVerifier* verifier, EfiVariables* vars) noexcept;

    // Loads the stored record, if any. Call once at start.
    auto load() -> PolicyVerdict;
    // A card_placement record from the controller and its exact encoding.
    auto offer(const proto::CardPlacement& p, std::span<const std::byte> frame) -> PolicyVerdict;

    [[nodiscard]] auto current() const noexcept -> const std::optional<proto::CardPlacement>& {
        return _current;
    }
    // This card's part from the next boot on, as the record kept says.
    [[nodiscard]] auto next_boot() const noexcept -> std::optional<CardRunAs> { return _next; }
    [[nodiscard]] auto variable_failures() const noexcept -> std::uint64_t { return _var_failures; }

private:
    std::uint64_t _server_id;
    proto::IdentityText _own_serial;
    SealedStore* _store;
    const RecordVerifier* _verifier;
    EfiVariables* _vars;
    std::optional<proto::CardPlacement> _current;
    std::optional<CardRunAs> _next;
    std::uint64_t _var_failures{0};
};

}  // namespace ak::helm
