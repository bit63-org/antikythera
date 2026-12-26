// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The helm disk's boot entries seen from a `kvm` helm guest
// (.kiro/specs/helm-kvm-guests/ task 5b): a guest cannot reach its host's
// UEFI variables, so hull sets them for helm (mailbox HELM_DISK_BOOT,
// hull/helm_disk_boot.hpp) and this SlotBootControl stands in for
// CardBootControl under HelmDiskUpdater.
//
// The updater calls it synchronously, while hull answers over the
// mailbox later, so:
// - read() returns the entries as hull last reported them; until hull
//   has answered once there are none (`efi`), and the updater has not
//   booted;
// - arm_next() and make_primary() queue the request and succeed once it
//   is queued. hull's answer replaces the entries; a refusal is counted,
//   and leaves the host as it was: an unarmed slot is simply not tried,
//   an unpromoted one falls back at the next boot, as on a card whose
//   variable write failed after the fact.

#include "helm/card_slots.hpp"
#include "helm/mailbox.hpp"

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <utility>

namespace ak::helm {

struct RelayedBootStats {
    std::uint64_t answers{0};  // ok answers from hull
    std::uint64_t refused{0};  // any other answer, a timeout included
};

class RelayedBootControl final : public SlotBootControl {
public:
    // Queues one request to hull. False if it could not be queued.
    using Post = std::function<bool(const mailbox::HelmDiskBoot&)>;

    // `post` may be set later (set_post): the daemon owns the router.
    explicit RelayedBootControl(Post post = {}) : _post{std::move(post)} {}
    auto set_post(Post post) -> void { _post = std::move(post); }

    [[nodiscard]] auto read() -> std::expected<CardBootState, BootControlError> override;
    auto arm_next(const CardBootState& state, proto::CardSlot slot)
        -> std::expected<void, BootControlError> override;
    auto make_primary(CardBootState& state, proto::CardSlot slot)
        -> std::expected<void, BootControlError> override;

    // hull's answer to any request: its status and, on ok, the entries.
    auto answered(mailbox::Status status, const std::optional<mailbox::HelmDiskBootState>& state)
        -> void;
    // hull restarted: nothing is known until it answers again.
    auto forget() -> void { _state.reset(); }

    [[nodiscard]] auto known() const noexcept -> bool { return _state.has_value(); }
    [[nodiscard]] auto state() const noexcept -> const std::optional<mailbox::HelmDiskBootState>& {
        return _state;
    }
    [[nodiscard]] auto stats() const noexcept -> const RelayedBootStats& { return _stats; }

private:
    Post _post;
    std::optional<mailbox::HelmDiskBootState> _state;
    RelayedBootStats _stats;
};

}  // namespace ak::helm
