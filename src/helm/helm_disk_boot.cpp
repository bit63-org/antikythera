// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/helm_disk_boot.hpp"

#include <utility>

namespace ak::helm {

auto RelayedBootControl::read() -> std::expected<CardBootState, BootControlError> {
    if (!_state) {
        return std::unexpected(BootControlError::efi);
    }
    CardBootState out;
    out.running = static_cast<proto::CardSlot>(_state->running);
    out.primary = static_cast<proto::CardSlot>(_state->primary);
    return out;
}

auto RelayedBootControl::arm_next(const CardBootState& /*state*/, proto::CardSlot slot)
    -> std::expected<void, BootControlError> {
    if (!_post ||
        !_post({.op = mailbox::HelmDiskBootOp::arm_next, .slot = std::to_underlying(slot)})) {
        return std::unexpected(BootControlError::efi);
    }
    return {};
}

auto RelayedBootControl::make_primary(CardBootState& state, proto::CardSlot slot)
    -> std::expected<void, BootControlError> {
    if (state.primary == slot) {
        return {};
    }
    if (!_post ||
        !_post({.op = mailbox::HelmDiskBootOp::make_primary, .slot = std::to_underlying(slot)})) {
        return std::unexpected(BootControlError::efi);
    }
    state.primary = slot;
    return {};
}

auto RelayedBootControl::answered(mailbox::Status status,
                                  const std::optional<mailbox::HelmDiskBootState>& state) -> void {
    if (status != mailbox::Status::ok || !state) {
        ++_stats.refused;
        return;
    }
    ++_stats.answers;
    _state = *state;
}

}  // namespace ak::helm
