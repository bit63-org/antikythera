// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ Requirement 9.2, task 11: HullPower, hull's
// end of a relayed host_power order on `kvm`. It answers before anything
// stops, stops tenants and boards first and the helm group only after
// helm's grace, and refuses what helm handles itself or what would kill
// tenants without `force`.

#define BOOST_TEST_MODULE hull_power_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstddef>
#include <string>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/hull_power.hpp"
#include "proto/host_lifecycle.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
namespace mb = ak::helm::mailbox;
using ak::hull::HullPower;
using ak::test::unit_timeout_seconds;
using Action = proto::HostPowerAction;

namespace {

struct Log {
    std::vector<std::string> steps;
};

class FakeTargets final : public ak::hull::PowerTargets {
public:
    explicit FakeTargets(Log& log) : _log{&log} {}
    std::size_t tenants{0};
    [[nodiscard]] auto tenant_count() const -> std::size_t override { return tenants; }
    auto stop_tenants() -> void override {
        _log->steps.emplace_back("tenants");
        tenants = 0;
    }
    auto stop_boards() -> void override { _log->steps.emplace_back("boards"); }
    auto stop_helm_group() -> void override { _log->steps.emplace_back("helm"); }

private:
    Log* _log;
};

class FakeSwitch final : public ak::hull::PowerSwitch {
public:
    explicit FakeSwitch(Log& log) : _log{&log} {}
    int fail{0};
    auto flush() -> void override { _log->steps.emplace_back("flush"); }
    [[nodiscard]] auto switch_power(Action a) -> bool override {
        _log->steps.emplace_back(a == Action::off ? "off" : "reboot");
        if (fail > 0) {
            --fail;
            return false;
        }
        return true;
    }

private:
    Log* _log;
};

struct Harness {
    Harness() : targets{log}, power{log}, hull{{}, targets, power} {
        hull.set_clock([this] { return now; });
    }
    static auto order(Action a, bool force = false) -> proto::HostPower {
        return {
            .key_id = 1, .server_id = 7, .seq = 9, .action = a, .force = force, .signature = {}};
    }
    Log log;
    FakeTargets targets;
    FakeSwitch power;
    HullPower::Clock::time_point now{};
    HullPower hull;
};

}  // namespace

BOOST_AUTO_TEST_CASE(cycle_answers_then_stops_in_order,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(!h.hull.poll());
    BOOST_TEST(!h.hull.deadline().has_value());
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::cycle)) == mb::Status::ok));
    // Nothing stops inside the answer.
    BOOST_TEST(h.log.steps.empty());
    BOOST_TEST((h.hull.pending() == Action::cycle));
    BOOST_TEST((h.hull.deadline() == h.now));

    BOOST_TEST(h.hull.poll());
    BOOST_TEST(h.log.steps == (std::vector<std::string>{"tenants", "boards"}),
               boost::test_tools::per_element());
    // helm keeps running for its grace.
    BOOST_TEST((h.hull.deadline() == h.now + std::chrono::seconds{5}));
    h.now += std::chrono::seconds{4};
    BOOST_TEST(!h.hull.poll());
    h.now += std::chrono::seconds{1};
    BOOST_TEST(h.hull.poll());
    BOOST_TEST(
        h.log.steps == (std::vector<std::string>{"tenants", "boards", "helm", "flush", "reboot"}),
        boost::test_tools::per_element());
    BOOST_TEST(h.hull.stats().accepted == 1U);
}

BOOST_AUTO_TEST_CASE(off_powers_off, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::off)) == mb::Status::ok));
    h.hull.poll();
    h.now += std::chrono::seconds{5};
    h.hull.poll();
    BOOST_TEST(h.log.steps.back() == "off");
}

BOOST_AUTO_TEST_CASE(tenants_need_force, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.targets.tenants = 2;
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::cycle)) == mb::Status::conflict));
    BOOST_TEST(!h.hull.pending().has_value());
    BOOST_TEST(h.hull.stats().refused_tenants == 1U);
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::off, true)) == mb::Status::ok));
    h.hull.poll();
    BOOST_TEST(h.targets.tenants == 0U);
}

BOOST_AUTO_TEST_CASE(on_hold_and_a_second_order_are_refused,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::on)) == mb::Status::unsupported));
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::hold)) == mb::Status::unsupported));
    BOOST_TEST(h.hull.stats().refused_action == 2U);
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::cycle)) == mb::Status::ok));
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::off)) == mb::Status::conflict));
    BOOST_TEST((h.hull.pending() == Action::cycle));
    BOOST_TEST(h.hull.stats().refused_busy == 1U);
}

BOOST_AUTO_TEST_CASE(a_failed_switch_is_tried_again,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.power.fail = 1;
    BOOST_TEST((h.hull.apply_power(Harness::order(Action::cycle)) == mb::Status::ok));
    h.hull.poll();
    h.now += std::chrono::seconds{5};
    BOOST_TEST(h.hull.poll());
    BOOST_TEST(h.hull.stats().switch_failures == 1U);
    BOOST_TEST(!h.hull.poll());  // waits out the retry
    h.now += std::chrono::seconds{1};
    BOOST_TEST(h.hull.poll());
    // The helm group stops once; flush and switch run again.
    BOOST_TEST(h.log.steps == (std::vector<std::string>{"tenants", "boards", "helm", "flush",
                                                        "reboot", "flush", "reboot"}),
               boost::test_tools::per_element());
}
