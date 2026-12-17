// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ Requirement 10.2 (task 8): helm reads
// each host network role's NAT gateway meters every 10 seconds and reports
// what changed, or carries the pressure mark, as nat_usage reports; a role
// restart (new epoch) is reported whole.

#define BOOST_TEST_MODULE nat_usage_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <variant>
#include <vector>

#include "helm/nat_usage.hpp"
#include "proto/report.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace oar = ak::helm::oar;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using helm::LinkError;
using namespace std::chrono_literals;

namespace {

struct FakeNet final : helm::OarPort {
    proto::NatUsage reading{.slot = 0, .epoch = 0x1111, .entries = {}};
    bool fail_read = false;
    bool unsupported = false;
    int reads = 0;

    auto prepare_function(const oar::PrepareFunction& /*r*/)
        -> std::expected<void, LinkError> override {
        return {};
    }
    auto clean_function(const oar::CleanFunction& /*r*/)
        -> std::expected<void, LinkError> override {
        return {};
    }
    auto deliver_key(oar::FunctionNumber /*fn*/, helm::VolumeId /*volume*/, helm::ScopedKey /*key*/,
                     std::optional<helm::ScopedKey> /*image_key*/)
        -> std::expected<void, LinkError> override {
        return {};
    }
    auto drop_key(const oar::DropKey& /*r*/) -> std::expected<void, LinkError> override {
        return {};
    }
    auto create_volume(const oar::CreateVolume& /*r*/) -> std::expected<void, LinkError> override {
        return {};
    }
    auto delete_volume(const oar::DeleteVolume& /*r*/) -> std::expected<void, LinkError> override {
        return {};
    }
    auto rewrap_volume(const oar::RewrapVolume& /*r*/) -> std::expected<void, LinkError> override {
        return {};
    }
    auto nat_usage() -> std::expected<proto::NatUsage, LinkError> override {
        ++reads;
        if (unsupported) {
            return std::unexpected(
                LinkError{.code = helm::LinkErrc::refused, .status = oar::Status::unsupported});
        }
        if (fail_read) {
            return std::unexpected(LinkError{.code = helm::LinkErrc::timed_out});
        }
        // Like the role: a read clears the pressure marks.
        auto out = reading;
        for (auto& e : reading.entries) {
            e.pressure = false;
        }
        return out;
    }
};

struct Reports final : helm::ReportSink {
    std::vector<proto::NatUsage> sent;
    auto report(proto::ReportBody body) -> void override {
        auto* usage = std::get_if<proto::NatUsage>(&body);
        BOOST_REQUIRE(usage != nullptr);
        BOOST_TEST(proto::detail::check_body(*usage).has_value());
        sent.push_back(std::move(*usage));
    }
};

struct Fixture {
    helm::NatUsageConfig::Clock::time_point t{};
    Reports reports;
    helm::NatUsageReporter reporter{{.interval = 10s, .clock = [this] { return t; }}, reports};
    FakeNet net1;
    FakeNet net2;
};

auto entry(std::uint64_t gateway, std::uint32_t flows = 0, std::uint64_t drops = 0)
    -> proto::NatUsageEntry {
    return {.gateway_id = gateway,
            .vni = 7,
            .blocks_held = 2,
            .pressure = false,
            .flows_in_use = flows,
            .busiest_ports = flows / 2,
            .drop_nat_ports = drops,
            .drop_nat_protocol = 1};
}

}  // namespace

BOOST_FIXTURE_TEST_CASE(reports_what_changed_each_interval, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.reading.entries = {entry(0x10, 4), entry(0x20, 8)};
    net2.reading.epoch = 0x2222;
    net2.reading.entries = {entry(0x30, 2)};
    reporter.add_slot(2, net2);
    reporter.add_slot(1, net1);

    reporter.poll();                           // the first poll reads at once
    BOOST_REQUIRE(reports.sent.size() == 2U);  // one report per role
    BOOST_TEST(reports.sent[0].slot == 1U);
    BOOST_TEST(reports.sent[0].epoch == 0x1111U);
    BOOST_REQUIRE(reports.sent[0].entries.size() == 2U);
    BOOST_TEST((reports.sent[0].entries[1] == entry(0x20, 8)));
    BOOST_TEST(reports.sent[1].slot == 2U);
    BOOST_TEST(reports.sent[1].epoch == 0x2222U);

    // Not due yet: nothing is read.
    t += 9s;
    reporter.poll();
    BOOST_TEST(net1.reads == 1);

    // Due, and only 0x10 moved.
    t += 1s;
    net1.reading.entries[0].flows_in_use = 6;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 3U);
    BOOST_REQUIRE(reports.sent[2].entries.size() == 1U);
    BOOST_TEST(reports.sent[2].entries[0].gateway_id == 0x10U);
    BOOST_TEST(reports.sent[2].entries[0].flows_in_use == 6U);

    // Nothing moved: no report at all.
    t += 10s;
    reporter.poll();
    BOOST_TEST(reports.sent.size() == 3U);
    BOOST_TEST(reporter.stats().reads == 6U);
    BOOST_TEST(reporter.stats().reports == 3U);
    BOOST_TEST(reporter.stats().entries_reported == 4U);
}

BOOST_FIXTURE_TEST_CASE(pressure_is_reported_even_if_nothing_moved, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.reading.entries = {entry(0x10, 4)};
    reporter.add_slot(1, net1);
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 1U);

    // A failed allocation marks pressure; the counters happen to match.
    net1.reading.entries[0].pressure = true;
    t += 10s;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 2U);
    BOOST_TEST(reports.sent[1].entries[0].pressure);

    // Marked again on the next read: reported again.
    net1.reading.entries[0].pressure = true;
    t += 10s;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 3U);
    BOOST_TEST(reports.sent[2].entries[0].pressure);
}

BOOST_FIXTURE_TEST_CASE(a_restart_is_reported_whole_and_gone_gateways_forgotten, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.reading.entries = {entry(0x10, 4, 9), entry(0x20, 8)};
    reporter.add_slot(1, net1);
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 1U);

    // The controller removed 0x20: it leaves the reading and nothing is
    // reported for it.
    net1.reading.entries.pop_back();
    t += 10s;
    reporter.poll();
    BOOST_TEST(reports.sent.size() == 1U);

    // The role restarted: a new epoch, so the same readings are new series.
    net1.reading.epoch = 0x3333;
    net1.reading.entries.push_back(entry(0x20, 8));
    t += 10s;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 2U);
    BOOST_TEST(reports.sent[1].epoch == 0x3333U);
    BOOST_TEST(reports.sent[1].entries.size() == 2U);
    BOOST_TEST(reporter.stats().restarts == 1U);

    // A slot removed and added again starts over too, without counting a
    // restart.
    reporter.remove_slot(1);
    reporter.add_slot(1, net1);
    t += 10s;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 3U);
    BOOST_TEST(reports.sent[2].entries.size() == 2U);
    BOOST_TEST(reporter.stats().restarts == 1U);
}

BOOST_FIXTURE_TEST_CASE(failing_unsupported_and_idle_roles, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.unsupported = true;
    net2.fail_read = true;
    reporter.add_slot(1, net1);
    reporter.add_slot(2, net2);
    reporter.poll();
    BOOST_TEST(reports.sent.empty());
    BOOST_TEST(reporter.stats().unsupported == 1U);
    BOOST_TEST(reporter.stats().read_failures == 1U);

    // A role with no NAT gateways reads fine and reports nothing.
    net1.unsupported = false;
    net2.fail_read = false;
    t += 10s;
    reporter.poll();
    BOOST_TEST(reports.sent.empty());
    BOOST_TEST(reporter.stats().reads == 2U);

    // The failed role's first good read is reported whole.
    net2.reading.entries = {entry(0x40, 1)};
    t += 10s;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 1U);
    BOOST_TEST(reports.sent[0].slot == 2U);
}

BOOST_FIXTURE_TEST_CASE(many_gateways_split_into_several_reports, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::size_t n = proto::max_nat_usage_entries + 5;
    for (std::size_t i = 1; i <= n; ++i) {
        net1.reading.entries.push_back(entry(i, 2));
    }
    reporter.add_slot(1, net1);
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 2U);
    BOOST_TEST(reports.sent[0].entries.size() == proto::max_nat_usage_entries);
    BOOST_TEST(reports.sent[1].entries.size() == 5U);
    BOOST_TEST(reports.sent[1].entries.front().gateway_id == proto::max_nat_usage_entries + 1);
}
