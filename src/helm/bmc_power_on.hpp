// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The cold-start stagger on a BlueField-2 (.kiro/specs/bluefield2-control-
// card/ Requirement 3.5, design "Cold start"; task 4).
//
// cold-start Requirement 3 has helm hold the host for tier_delay + slot x
// slot_interval + jitter after helm's own power returns. On a BlueField-2
// helm's power returns only after the host's, so the wait moves into the
// BMC: helm writes the BMC's AC recovery delay from each power_policy, and
// the BMC powers the host (and so the card) on that long after AC returns.
//
//   bmc_jitter_ms      the jitter, drawn once per record: a hash of the
//                      record's signature, so every card boot of the same
//                      record writes the same number and the BMC's setting
//                      does not churn.
//   plan_bmc_delay     the BMC's delay in whole seconds, clamped to what
//                      the BMC accepts (the R640's user delay is 60-600 s
//                      on 14th-generation servers; task 13 confirms), and
//                      the remainder helm waits itself with the host
//                      parked: the sub-second part, and whatever exceeds
//                      the BMC's maximum. A wait below the minimum runs
//                      long, which only staggers more.
//   power_recovery_settings  the R640 attributes: AcPwrRcvry On,
//                      AcPwrRcvryDelay User, AcPwrRcvryUserDelay.
//   sync_power_recovery  stages them when the BIOS holds other values. They
//                      are BIOS attributes, so they take effect at the
//                      host's next boot: a new policy staggers the cold
//                      start after the next one.
//   plan_bmc_power_on  what helm waits on this card boot. cold-start
//                      Requirement 3.6 (only after helm lost power) reads,
//                      on a card, as "only on a card boot that followed an
//                      AC loss", which the BMC's LastResetCause says. A BMC
//                      that does not say counts as an AC loss: waiting when
//                      not needed is the safe mistake.

#include <chrono>
#include <cstdint>
#include <expected>
#include <vector>

#include "helm/host_power.hpp"
#include "helm/power_on.hpp"
#include "proto/power_policy.hpp"

namespace ak::helm {

struct BmcDelayRange {
    std::uint32_t min_s{60};
    std::uint32_t max_s{600};
};

struct BmcDelayPlan {
    std::uint32_t bmc_delay_s{0};
    std::chrono::milliseconds remainder{0};  // helm's own wait after power returns
    friend auto operator==(const BmcDelayPlan&, const BmcDelayPlan&) -> bool = default;
};

[[nodiscard]] auto bmc_jitter_ms(const proto::PowerPolicy& policy) noexcept -> std::uint32_t;

[[nodiscard]] auto plan_bmc_delay(const proto::PowerPolicy& policy, BmcDelayRange range) noexcept
    -> BmcDelayPlan;

[[nodiscard]] auto power_recovery_settings(const BmcDelayPlan& plan) -> std::vector<BiosSetting>;

enum class RecoverySync : std::uint8_t {
    current,  // the BIOS already holds the policy's delay
    staged,   // staged for the next host boot
};

[[nodiscard]] auto sync_power_recovery(HostBios& bios, const proto::PowerPolicy& policy,
                                       BmcDelayRange range)
    -> std::expected<RecoverySync, PowerError>;

struct BmcPowerOnPlan {
    PowerOnPlan plan;       // the remainder to wait, or a hold
    bool bmc_delay{false};  // the BMC held the stagger (cold_start flag)
    friend auto operator==(const BmcPowerOnPlan&, const BmcPowerOnPlan&) -> bool = default;
};

// `override_` as plan_power_on: `on` starts at once, `hold` keeps the host
// parked.
[[nodiscard]] auto plan_bmc_power_on(const proto::PowerPolicy& policy, PowerOnReason reason,
                                     HostPowerOverride override_, BmcDelayRange range) noexcept
    -> BmcPowerOnPlan;

}  // namespace ak::helm
