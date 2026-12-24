// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 4 (Requirement 3.5): the
// cold-start stagger held by the BMC's AC recovery delay, the remainder
// helm waits with the host parked, the recovery attributes staged from a
// power_policy, and AC loss read from the BMC's LastResetCause.

#define BOOST_TEST_MODULE bmc_power_on_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/bmc_power_on.hpp"
#include "helm/host_power.hpp"
#include "helm/redfish.hpp"
#include "proto/power_policy.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

auto policy(std::uint16_t tier_delay_s, std::uint16_t slot, std::uint16_t jitter = 0)
    -> proto::PowerPolicy {
    proto::PowerPolicy p{};
    p.server_id = 7;
    p.key_id = 1;
    p.policy_version = 1;
    p.tier = 2;
    p.slot = slot;
    p.tier_delay_s = tier_delay_s;
    p.slot_interval_ms = 5000;
    p.max_jitter_ms = jitter;
    p.signature.fill(std::byte{0x33});
    return p;
}

struct FakeBios final : helm::HostBios {
    helm::RedfishBios bios;
    std::vector<std::vector<helm::BiosSetting>> staged;
    bool unreadable{false};
    auto read_bios() -> std::expected<helm::RedfishBios, helm::PowerError> override {
        if (unreadable) {
            return std::unexpected(helm::PowerError::unreachable);
        }
        return bios;
    }
    auto stage_bios(std::span<const helm::BiosSetting> s)
        -> std::expected<void, helm::PowerError> override {
        staged.emplace_back(s.begin(), s.end());
        return {};
    }
    auto power_on_reason() -> helm::PowerOnReason override { return helm::PowerOnReason::unknown; }
};

struct ScriptedBmc final : helm::HttpsTransport {
    std::deque<std::string> replies;
    auto exchange(std::string_view /*request*/)
        -> std::expected<std::vector<std::byte>, helm::PowerError> override {
        if (replies.empty()) {
            return std::unexpected(helm::PowerError::unreachable);
        }
        const auto r = std::move(replies.front());
        replies.pop_front();
        const auto b = std::as_bytes(std::span{r.data(), r.size()});
        return std::vector<std::byte>{b.begin(), b.end()};
    }
};

auto ok_json(std::string_view body) -> std::string {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
           std::string{body};
}

auto reason_for(std::optional<std::string_view> cause) -> helm::PowerOnReason {
    auto t = std::make_unique<ScriptedBmc>();
    std::string body = R"({"PowerState":"On")";
    if (cause) {
        body += R"(,"LastResetCause":")" + std::string{*cause} + "\"";
    }
    body += "}";
    t->replies = {ok_json(body)};
    helm::RedfishPower p{{.host = "bmc", .system = "/redfish/v1/Systems/1", .http_boot = true},
                         helm::BmcCredentials{"root", "calvin"},
                         std::move(t)};
    return p.power_on_reason();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(bmc_power_on, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(jitter_is_fixed_per_record) {
    auto p = policy(180, 3, 2000);
    const auto j = helm::bmc_jitter_ms(p);
    BOOST_TEST(j <= 2000U);
    BOOST_TEST(helm::bmc_jitter_ms(p) == j);  // the same record, the same number
    std::size_t differ = 0;
    for (int i = 0; i < 16; ++i) {
        p.signature[0] = static_cast<std::byte>(i);
        differ += helm::bmc_jitter_ms(p) != j ? 1U : 0U;
    }
    BOOST_TEST(differ > 8U);  // other records spread
    BOOST_TEST(helm::bmc_jitter_ms(policy(180, 3, 0)) == 0U);
}

BOOST_AUTO_TEST_CASE(the_bmc_holds_whole_seconds_within_its_range) {
    const helm::BmcDelayRange r640{.min_s = 60, .max_s = 600};
    // 180 s + 3 x 5 s = 195 s: all in the BMC.
    BOOST_TEST((helm::plan_bmc_delay(policy(180, 3), r640) ==
                helm::BmcDelayPlan{.bmc_delay_s = 195, .remainder = 0ms}));
    // 60 s + 1 x 5.5 s: the half second is helm's.
    auto p = policy(60, 1);
    p.slot_interval_ms = 5500;
    BOOST_TEST((helm::plan_bmc_delay(p, r640) ==
                helm::BmcDelayPlan{.bmc_delay_s = 65, .remainder = 500ms}));
    // Below the minimum runs long; helm waits nothing more.
    BOOST_TEST((helm::plan_bmc_delay(policy(0, 2), r640) ==
                helm::BmcDelayPlan{.bmc_delay_s = 60, .remainder = 0ms}));
    // Beyond the maximum, helm waits the rest with the host parked.
    BOOST_TEST((helm::plan_bmc_delay(policy(600, 40), r640) ==
                helm::BmcDelayPlan{.bmc_delay_s = 600, .remainder = 200s}));
}

BOOST_AUTO_TEST_CASE(recovery_attributes_are_staged_only_when_they_differ) {
    const helm::BmcDelayRange r640{};
    FakeBios bios;
    bios.bios.attributes = {
        {"AcPwrRcvry", "Last"}, {"AcPwrRcvryDelay", "Immediate"}, {"AcPwrRcvryUserDelay", "60"}};
    auto sync = helm::sync_power_recovery(bios, policy(180, 3), r640);
    BOOST_REQUIRE(sync.has_value());
    BOOST_TEST((*sync == helm::RecoverySync::staged));
    BOOST_REQUIRE(bios.staged.size() == 1U);
    const std::vector<helm::BiosSetting> want{
        {.name = "AcPwrRcvry", .value = "On", .number = false},
        {.name = "AcPwrRcvryDelay", .value = "User", .number = false},
        {.name = "AcPwrRcvryUserDelay", .value = "195", .number = true}};
    BOOST_TEST((bios.staged[0] == want));
    // The body the BMC gets carries the delay as a number.
    BOOST_TEST(helm::bios_settings_body(want).find(R"("AcPwrRcvryUserDelay":195)") !=
               std::string::npos);

    bios.bios.attributes = {
        {"AcPwrRcvry", "On"}, {"AcPwrRcvryDelay", "User"}, {"AcPwrRcvryUserDelay", "195"}};
    sync = helm::sync_power_recovery(bios, policy(180, 3), r640);
    BOOST_TEST((*sync == helm::RecoverySync::current));
    BOOST_TEST(bios.staged.size() == 1U);

    bios.unreadable = true;
    BOOST_TEST(!helm::sync_power_recovery(bios, policy(180, 3), r640).has_value());
}

BOOST_AUTO_TEST_CASE(ac_loss_comes_from_the_reset_cause) {
    BOOST_TEST((reason_for("PowerRestorePolicy") == helm::PowerOnReason::ac_restore));
    BOOST_TEST((reason_for("PowerButtonPress") == helm::PowerOnReason::other));
    BOOST_TEST((reason_for("ManagementCommand") == helm::PowerOnReason::other));
    BOOST_TEST((reason_for("Unknown") == helm::PowerOnReason::unknown));
    BOOST_TEST((reason_for(std::nullopt) == helm::PowerOnReason::unknown));
}

BOOST_AUTO_TEST_CASE(the_plan_waits_the_remainder_after_an_ac_loss_only) {
    const helm::BmcDelayRange r640{};
    const auto p = policy(600, 40);
    using helm::HostPowerOverride;
    using helm::PowerOnReason;
    const auto ac =
        helm::plan_bmc_power_on(p, PowerOnReason::ac_restore, HostPowerOverride::none, r640);
    BOOST_TEST(ac.bmc_delay);
    BOOST_TEST((ac.plan.wait == 200s));
    BOOST_TEST(!ac.plan.hold);
    // A BMC that does not say waits too: the safe mistake.
    BOOST_TEST(
        (helm::plan_bmc_power_on(p, PowerOnReason::unknown, HostPowerOverride::none, r640) == ac));
    // Started by a button or the controller: no stagger at all.
    const auto other =
        helm::plan_bmc_power_on(p, PowerOnReason::other, HostPowerOverride::none, r640);
    BOOST_TEST(!other.bmc_delay);
    BOOST_TEST((other.plan.wait == 0ms));
    BOOST_TEST(helm::plan_bmc_power_on(p, PowerOnReason::ac_restore, HostPowerOverride::hold, r640)
                   .plan.hold);
    BOOST_TEST((helm::plan_bmc_power_on(p, PowerOnReason::ac_restore, HostPowerOverride::on, r640)
                    .plan.wait == 0ms));
}

BOOST_AUTO_TEST_SUITE_END()
