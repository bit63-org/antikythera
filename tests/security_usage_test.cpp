// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-security-groups/ Requirement 4.5 (task 9): helm reads
// each network role's security meters and reports what changed as
// security_usage reports, a detached NIC's final reading once.

#define BOOST_TEST_MODULE security_usage_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <variant>
#include <vector>

#include "helm/security_usage.hpp"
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
    std::vector<oar::SecurityUsageEntry> meters;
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
    auto security_usage()
        -> std::expected<std::vector<oar::SecurityUsageEntry>, LinkError> override {
        ++reads;
        if (unsupported) {
            return std::unexpected(
                LinkError{.code = helm::LinkErrc::refused, .status = oar::Status::unsupported});
        }
        if (fail_read) {
            return std::unexpected(LinkError{.code = helm::LinkErrc::timed_out});
        }
        // Like the role's pager: a detached reading is handed over once.
        auto out = meters;
        std::erase_if(meters, [](const oar::SecurityUsageEntry& e) { return e.detached; });
        return out;
    }
};

struct Reports final : helm::ReportSink {
    std::vector<proto::SecurityUsage> sent;
    auto report(proto::ReportBody body) -> void override {
        auto* usage = std::get_if<proto::SecurityUsage>(&body);
        BOOST_REQUIRE(usage != nullptr);
        sent.push_back(std::move(*usage));
    }
    [[nodiscard]] auto entries() const -> std::vector<proto::SecurityUsageEntry> {
        std::vector<proto::SecurityUsageEntry> out;
        for (const auto& r : sent) {
            out.insert(out.end(), r.entries.begin(), r.entries.end());
        }
        return out;
    }
};

struct Fixture {
    helm::SecurityUsageConfig::Clock::time_point t{};
    Reports reports;
    helm::SecurityUsageReporter reporter{{.interval = 60s, .clock = [this] { return t; }}, reports};
    FakeNet net1;
    FakeNet net2;
};

auto entry(std::uint64_t nic, std::uint64_t attachment, std::uint64_t allowed = 0,
           bool detached = false) -> oar::SecurityUsageEntry {
    return {.nic_id = nic,
            .vni = 7,
            .detached = detached,
            .attachment = attachment,
            .allowed_out = allowed,
            .allowed_in = allowed * 2,
            .drop_out_rule = 1,
            .drop_in_rule = 2,
            .drop_no_group = 3,
            .drop_fragment = 4,
            .drop_flow_limit = 5,
            .drop_flow_budget = 6,
            .flows_evicted = 7,
            .flows_in_use = 8};
}

}  // namespace

BOOST_FIXTURE_TEST_CASE(reports_what_changed_each_interval, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.meters = {entry(0x20, 2, 5), entry(0x10, 1, 3)};
    net2.meters = {entry(0x30, 1, 0)};
    reporter.add_slot(2, net2);
    reporter.add_slot(1, net1);

    reporter.poll();  // the first poll reads at once
    BOOST_REQUIRE(reports.sent.size() == 1U);
    const auto first = reports.entries();
    BOOST_REQUIRE(first.size() == 3U);
    // (slot, nic_id, attachment) order, every field carried over.
    BOOST_TEST(first[0].slot == 1U);
    BOOST_TEST(first[0].nic_id == 0x10U);
    BOOST_TEST(first[1].nic_id == 0x20U);
    BOOST_TEST(first[2].slot == 2U);
    BOOST_TEST(first[1].allowed_out == 5U);
    BOOST_TEST(first[1].allowed_in == 10U);
    BOOST_TEST(first[1].vni == 7U);
    BOOST_TEST(first[1].drop_flow_limit == 5U);
    BOOST_TEST(first[1].drop_flow_budget == 6U);
    BOOST_TEST(first[1].flows_evicted == 7U);
    BOOST_TEST(first[1].flows_in_use == 8U);

    // Not due yet: nothing is read.
    t += 59s;
    reporter.poll();
    BOOST_TEST(net1.reads == 1);

    // Due, and only 0x10's counters moved.
    t += 1s;
    net1.meters[1].allowed_out = 4;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 2U);
    BOOST_REQUIRE(reports.sent[1].entries.size() == 1U);
    BOOST_TEST(reports.sent[1].entries[0].nic_id == 0x10U);
    BOOST_TEST(reports.sent[1].entries[0].allowed_out == 4U);

    // Nothing moved: no report at all.
    t += 60s;
    reporter.poll();
    BOOST_TEST(reports.sent.size() == 2U);
    BOOST_TEST(reporter.stats().reads == 6U);
    BOOST_TEST(reporter.stats().reports == 2U);
    BOOST_TEST(reporter.stats().entries_reported == 4U);
}

BOOST_FIXTURE_TEST_CASE(a_detach_reads_the_final_meter_at_once, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.meters = {entry(0x10, 1, 3)};
    reporter.add_slot(1, net1);
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 1U);

    // The NIC detaches with counters unchanged since the last report: its
    // final reading is reported anyway, on the next poll, not a minute on.
    net1.meters[0].detached = true;
    t += 1s;
    reporter.nic_detached();
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 2U);
    BOOST_REQUIRE(reports.sent[1].entries.size() == 1U);
    BOOST_TEST(reports.sent[1].entries[0].detached);
    BOOST_TEST(reports.sent[1].entries[0].allowed_out == 3U);

    // A re-attach is a new series, reported from its first reading even
    // though its counters equal what the old series last reported.
    net1.meters = {entry(0x10, 2, 3)};
    t += 60s;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 3U);
    BOOST_TEST(reports.sent[2].entries[0].attachment == 2U);
    BOOST_TEST(!reports.sent[2].entries[0].detached);
}

BOOST_FIXTURE_TEST_CASE(failing_and_unsupported_roles_are_told_apart, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.meters = {entry(0x10, 1, 3)};
    net1.fail_read = true;
    net2.unsupported = true;
    reporter.add_slot(1, net1);
    reporter.add_slot(2, net2);
    reporter.poll();
    BOOST_TEST(reports.sent.empty());
    BOOST_TEST(reporter.stats().read_failures == 1U);
    BOOST_TEST(reporter.stats().unsupported == 1U);
    BOOST_TEST(reporter.stats().reads == 0U);

    // The role recovers: its meters arrive on the next read.
    net1.fail_read = false;
    t += 60s;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 1U);
    BOOST_TEST(reports.sent[0].entries[0].nic_id == 0x10U);
    BOOST_TEST(reporter.stats().unsupported == 2U);
}

BOOST_FIXTURE_TEST_CASE(a_removed_slot_starts_over, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.meters = {entry(0x10, 1, 3)};
    reporter.add_slot(1, net1);
    reporter.poll();
    reporter.remove_slot(1);
    t += 60s;
    reporter.poll();
    BOOST_TEST(net1.reads == 1);  // no longer read
    BOOST_TEST(reports.sent.size() == 1U);

    // Added again (a restarted role): unchanged counters are reported, as
    // what was reported for the slot was forgotten.
    reporter.add_slot(1, net1);
    t += 60s;
    reporter.poll();
    BOOST_TEST(reports.sent.size() == 2U);
}

BOOST_FIXTURE_TEST_CASE(large_changes_split_into_full_reports, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::size_t n = proto::max_security_usage_entries + 5;
    for (std::size_t i = 0; i < n; ++i) {
        net1.meters.push_back(entry(n - i, 1, 1));  // reverse order
    }
    reporter.add_slot(1, net1);
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 2U);
    BOOST_TEST(reports.sent[0].entries.size() == proto::max_security_usage_entries);
    BOOST_TEST(reports.sent[1].entries.size() == 5U);
    BOOST_TEST(reports.sent[0].entries.front().nic_id == 1U);
    BOOST_TEST(reports.sent[1].entries.back().nic_id == n);
    // Each report encodes within the report limit.
    for (const auto& r : reports.sent) {
        BOOST_TEST(proto::detail::check_body(r).has_value());
    }
}
