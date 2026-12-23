// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/fleet-scale-networking/ Requirement 9 (task 9): helm reads
// each network role's stream_status every second and reports a reading
// that changed as stream_status reports, paged past
// proto::max_stream_status_entries VNIs.

#define BOOST_TEST_MODULE stream_status_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <variant>
#include <vector>

#include "helm/stream_status.hpp"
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
    proto::StreamStatus reading{};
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
    auto stream_status() -> std::expected<proto::StreamStatus, LinkError> override {
        ++reads;
        if (unsupported) {
            return std::unexpected(
                LinkError{.code = helm::LinkErrc::refused, .status = oar::Status::unsupported});
        }
        if (fail_read) {
            return std::unexpected(LinkError{.code = helm::LinkErrc::timed_out});
        }
        return reading;
    }
};

struct Reports final : helm::ReportSink {
    std::vector<proto::StreamStatus> sent;
    auto report(proto::ReportBody body) -> void override {
        auto* status = std::get_if<proto::StreamStatus>(&body);
        BOOST_REQUIRE(status != nullptr);
        BOOST_TEST(proto::detail::check_body(*status).has_value());
        sent.push_back(std::move(*status));
    }
};

struct Fixture {
    helm::StreamStatusConfig::Clock::time_point t{};
    Reports reports;
    helm::StreamStatusReporter reporter{{.interval = 1s, .clock = [this] { return t; }}, reports};
    FakeNet net1;
    FakeNet net2;
};

auto vni(std::uint32_t v, std::uint64_t sequence) -> proto::StreamVniStatus {
    return {.vni = v,
            .incarnation = 1,
            .sequence = sequence,
            .flags = proto::stream_vni_serving,
            .oldest_hold_ms = 0};
}

}  // namespace

BOOST_FIXTURE_TEST_CASE(reports_a_changed_reading_once_a_second, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.reading.role.nic_entries = {.use = 2, .budget = 1'048'576};
    net1.reading.vnis = {vni(10, 5), vni(11, 7)};
    net2.reading.vnis = {vni(12, 1)};
    reporter.add_slot(2, net2);
    reporter.add_slot(1, net1);

    reporter.poll();  // the first poll reads at once
    BOOST_REQUIRE(reports.sent.size() == 2U);
    BOOST_TEST(reports.sent[0].slot == 1U);
    BOOST_TEST(reports.sent[0].pages == 1U);
    BOOST_TEST(reports.sent[0].vnis.size() == 2U);
    BOOST_TEST(reports.sent[1].slot == 2U);
    BOOST_REQUIRE(reporter.reading(1) != nullptr);
    BOOST_TEST(reporter.reading(1)->role.nic_entries.budget == 1'048'576U);

    // Within the interval nothing is read; then an unchanged role is not
    // reported, and a changed one is reported whole.
    t += 500ms;
    reporter.poll();
    BOOST_TEST(net1.reads == 1);
    t += 600ms;
    net1.reading.vnis[1].sequence = 8;
    reporter.poll();
    BOOST_TEST(net1.reads == 2);
    BOOST_REQUIRE(reports.sent.size() == 3U);
    BOOST_TEST(reports.sent[2].slot == 1U);
    BOOST_TEST(reports.sent[2].vnis[1].sequence == 8U);
    BOOST_TEST(reporter.stats().readings_reported == 3U);

    // A head change alone counts too.
    t += 1s;
    ++net2.reading.role.refused;
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 4U);
    BOOST_TEST(reports.sent[3].slot == 2U);
}

BOOST_FIXTURE_TEST_CASE(skips_unsupported_and_failing_roles, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    net1.unsupported = true;
    net2.fail_read = true;
    reporter.add_slot(1, net1);
    reporter.add_slot(2, net2);
    reporter.poll();
    BOOST_TEST(reports.sent.empty());
    BOOST_TEST(reporter.stats().unsupported == 1U);
    BOOST_TEST(reporter.stats().read_failures == 1U);
    BOOST_TEST(reporter.reading(2) == nullptr);

    // A role that comes back after going away is reported whole again.
    net2.fail_read = false;
    t += 1s;
    reporter.poll();
    BOOST_TEST(reports.sent.size() == 1U);
    reporter.remove_slot(2);
    reporter.add_slot(2, net2);
    t += 1s;
    reporter.poll();
    BOOST_TEST(reports.sent.size() == 2U);
}

BOOST_FIXTURE_TEST_CASE(pages_past_the_report_limit, Fixture,
                        *boost::unit_test::timeout(unit_timeout_seconds)) {
    for (std::uint32_t v = 1; v <= proto::max_stream_status_entries + 5; ++v) {
        net1.reading.vnis.push_back(vni(v, v));
    }
    net1.reading.role.held_deltas = {.use = 3, .budget = 4096};
    reporter.add_slot(4, net1);
    reporter.poll();
    BOOST_REQUIRE(reports.sent.size() == 2U);
    for (std::uint16_t p = 0; p < 2; ++p) {
        BOOST_TEST(reports.sent[p].slot == 4U);
        BOOST_TEST(reports.sent[p].page == p);
        BOOST_TEST(reports.sent[p].pages == 2U);
        BOOST_TEST(reports.sent[p].role.held_deltas.use == 3U);  // the same head
    }
    BOOST_TEST(reports.sent[0].vnis.size() == proto::max_stream_status_entries);
    BOOST_TEST(reports.sent[1].vnis.size() == 5U);
    BOOST_TEST(reports.sent[1].vnis.front().vni == proto::max_stream_status_entries + 1);
}
