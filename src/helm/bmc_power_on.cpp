// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/bmc_power_on.hpp"

#include <algorithm>
#include <cstddef>
#include <string>

namespace ak::helm {

auto bmc_jitter_ms(const proto::PowerPolicy& policy) noexcept -> std::uint32_t {
    if (policy.max_jitter_ms == 0) {
        return 0;
    }
    // FNV-1a over the signature: fixed for a record, spread across
    // servers (each record is signed for one server).
    std::uint64_t h = 0xcbf2'9ce4'8422'2325ULL;
    for (const auto b : policy.signature) {
        h ^= std::to_integer<std::uint8_t>(b);
        h *= 0x0000'0100'0000'01b3ULL;
    }
    return static_cast<std::uint32_t>(h % (std::uint64_t{policy.max_jitter_ms} + 1));
}

auto plan_bmc_delay(const proto::PowerPolicy& policy, BmcDelayRange range) noexcept
    -> BmcDelayPlan {
    const std::uint64_t total =
        std::min(proto::power_wait_ms(policy), proto::max_power_wait_ms) + bmc_jitter_ms(policy);
    const std::uint64_t whole_s = total / 1000;
    const auto s =
        std::clamp<std::uint64_t>(whole_s, range.min_s, std::max(range.min_s, range.max_s));
    // What the BMC does not cover; nothing when the BMC already waits at
    // least as long.
    const std::uint64_t covered_ms = s * 1000;
    const std::uint64_t remainder = total > covered_ms ? total - covered_ms : 0;
    return {.bmc_delay_s = static_cast<std::uint32_t>(s),
            .remainder =
                std::chrono::milliseconds{static_cast<std::chrono::milliseconds::rep>(remainder)}};
}

auto power_recovery_settings(const BmcDelayPlan& plan) -> std::vector<BiosSetting> {
    return {
        {.name = "AcPwrRcvry", .value = "On", .number = false},
        {.name = "AcPwrRcvryDelay", .value = "User", .number = false},
        {.name = "AcPwrRcvryUserDelay", .value = std::to_string(plan.bmc_delay_s), .number = true}};
}

auto sync_power_recovery(HostBios& bios, const proto::PowerPolicy& policy, BmcDelayRange range)
    -> std::expected<RecoverySync, PowerError> {
    auto read = bios.read_bios();
    if (!read) {
        return std::unexpected(read.error());
    }
    std::vector<BiosSetting> stage;
    for (auto& s : power_recovery_settings(plan_bmc_delay(policy, range))) {
        const auto it = read->attributes.find(s.name);
        if (it == read->attributes.end() || it->second != s.value) {
            stage.push_back(std::move(s));
        }
    }
    if (stage.empty()) {
        return RecoverySync::current;
    }
    if (auto ok = bios.stage_bios(stage); !ok) {
        return std::unexpected(ok.error());
    }
    return RecoverySync::staged;
}

auto plan_bmc_power_on(const proto::PowerPolicy& policy, PowerOnReason reason,
                       HostPowerOverride override_, BmcDelayRange range) noexcept
    -> BmcPowerOnPlan {
    switch (override_) {
        case HostPowerOverride::on:
            return {};
        case HostPowerOverride::hold:
            return {.plan = {.wait = std::chrono::milliseconds{0}, .hold = true},
                    .bmc_delay = false};
        case HostPowerOverride::none:
            break;
    }
    if (reason == PowerOnReason::other) {
        return {};
    }
    return {.plan = {.wait = plan_bmc_delay(policy, range).remainder, .hold = false},
            .bmc_delay = true};
}

}  // namespace ak::helm
