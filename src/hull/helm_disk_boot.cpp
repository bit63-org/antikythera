// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/helm_disk_boot.hpp"

#include "helm/helm_disk.hpp"

#include <utility>

namespace ak::hull {

namespace mb = helm::mailbox;

namespace {

auto failed() -> CommandOutcome {
    return {.status = mb::Status::internal_error, .payload = {}};
}

}  // namespace

HelmDiskBoot::HelmDiskBoot(helm::EfiVariables& vars) noexcept
    : _vars{&vars}, _boot{vars, helm::helm_slot_entries} {}

auto HelmDiskBoot::helm_disk_boot(const mb::HelmDiskBoot& request) -> CommandOutcome {
    auto state = _boot.read();
    if (!state) {
        ++_stats.failed;
        return failed();
    }
    const auto slot = static_cast<proto::CardSlot>(request.slot);
    switch (request.op) {
        case mb::HelmDiskBootOp::read:
            ++_stats.reads;
            break;
        case mb::HelmDiskBootOp::arm_next:
            if (!_boot.arm_next(*state, slot)) {
                ++_stats.failed;
                return failed();
            }
            ++_stats.armed;
            break;
        case mb::HelmDiskBootOp::make_primary:
            if (!_boot.make_primary(*state, slot)) {
                ++_stats.failed;
                return failed();
            }
            ++_stats.promoted;
            break;
    }
    // BootNext as it is now: one of the two entries, or none (absent, or
    // naming something else, which helm leaves alone).
    std::uint8_t next = mb::helm_disk_no_next;
    const auto next_bytes = _vars->read("BootNext");
    if (!next_bytes) {
        ++_stats.failed;
        return failed();
    }
    if (*next_bytes) {
        if (const auto n = helm::parse_boot_number(**next_bytes)) {
            if (*n == state->entry_a) {
                next = std::to_underlying(proto::CardSlot::a);
            } else if (*n == state->entry_b) {
                next = std::to_underlying(proto::CardSlot::b);
            }
        }
    }
    const auto payload =
        mb::encode_helm_disk_boot_state({.running = std::to_underlying(state->running),
                                         .primary = std::to_underlying(state->primary),
                                         .next = next});
    return {.status = mb::Status::ok, .payload = {payload.begin(), payload.end()}};
}

}  // namespace ak::hull
