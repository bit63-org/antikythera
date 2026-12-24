// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 6: helm on an edge server
// forwards the controller's edge table to its edge roles, catches a
// restarted role up from the kept snapshot and deltas, and reports each
// role's status (edge_applied) and meters (edge_usage).

#define BOOST_TEST_MODULE edge_feed_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <variant>
#include <vector>

#include "helm/edge_feed.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/report.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace oar = ak::helm::oar;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using helm::LinkError;
using namespace std::chrono_literals;

namespace {

using Frame = std::vector<std::byte>;

struct FakeEdge final : helm::OarPort {
    std::vector<Frame> frames;
    oar::EdgeStatus status{.epoch = 7,
                           .snapshot_id = 0,
                           .applied_sequence = 0,
                           .entries = 0,
                           .capacity = 100,
                           .gap = false,
                           .overflow = false};
    std::vector<proto::EdgeUsageEntry> meters;
    bool fail = false;
    int status_reads = 0;
    int usage_reads = 0;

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
    auto edge_mapping(std::span<const std::byte> frame) -> std::expected<void, LinkError> override {
        if (fail) {
            return std::unexpected(LinkError{.code = helm::LinkErrc::timed_out});
        }
        frames.emplace_back(frame.begin(), frame.end());
        return {};
    }
    auto edge_status() -> std::expected<oar::EdgeStatus, LinkError> override {
        ++status_reads;
        if (fail) {
            return std::unexpected(LinkError{.code = helm::LinkErrc::timed_out});
        }
        return status;
    }
    auto edge_usage() -> std::expected<std::vector<proto::EdgeUsageEntry>, LinkError> override {
        ++usage_reads;
        if (fail) {
            return std::unexpected(LinkError{.code = helm::LinkErrc::timed_out});
        }
        return meters;
    }
};

struct Reports final : helm::ReportSink {
    std::vector<proto::EdgeApplied> applied;
    std::vector<proto::EdgeUsage> usage;
    auto report(proto::ReportBody body) -> void override {
        if (auto* a = std::get_if<proto::EdgeApplied>(&body)) {
            applied.push_back(*a);
            return;
        }
        auto* u = std::get_if<proto::EdgeUsage>(&body);
        BOOST_REQUIRE(u != nullptr);
        usage.push_back(std::move(*u));
    }
};

struct Fixture {
    helm::EdgeFeedConfig::Clock::time_point t{};
    Reports reports;
    helm::EdgeFeed feed{{.status_interval = 1s,
                         .usage_interval = 60s,
                         .max_delta_bytes = 64,
                         .clock = [this] { return t; }},
                        reports};
    FakeEdge e1;
    FakeEdge e2;
};

// The feed never parses a frame: a tag byte stands in for its encoding.
auto frame(int tag, std::size_t size = 8) -> Frame {
    return Frame(size, std::byte(tag));
}

auto part(std::uint64_t id, std::uint16_t n, std::uint16_t count, std::uint64_t to)
    -> proto::EdgeMapping {
    return {.server_id = 1,
            .key_id = 1,
            .kind = proto::EdgeMappingKind::snapshot,
            .part = n,
            .part_count = count,
            .snapshot_id = id,
            .from_sequence = 0,
            .to_sequence = to};
}

auto delta(std::uint64_t from, std::uint64_t to) -> proto::EdgeMapping {
    return {.server_id = 1,
            .key_id = 1,
            .kind = proto::EdgeMappingKind::delta,
            .part = 0,
            .part_count = 1,
            .snapshot_id = 0,
            .from_sequence = from,
            .to_sequence = to};
}

auto meter(std::uint8_t last, std::uint64_t packets) -> proto::EdgeUsageEntry {
    proto::EdgeUsageEntry e;
    e.family = proto::edge_usage_ipv4;
    e.address[0] = std::byte{198};
    e.address[1] = std::byte{51};
    e.address[2] = std::byte{100};
    e.address[3] = std::byte{last};
    e.packets_out = packets;
    return e;
}

auto send(helm::EdgeFeed& feed, const proto::EdgeMapping& m, const Frame& f) -> void {
    feed.on_edge_mapping(m, f);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(edge_feed, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_FIXTURE_TEST_CASE(frames_reach_every_role_unmodified, Fixture) {
    feed.add_slot(1, e1);
    feed.add_slot(2, e2);
    send(feed, part(5, 0, 1, 10), frame(1));
    send(feed, delta(11, 12), frame(2));
    const std::vector<Frame> want{frame(1), frame(2)};
    BOOST_TEST((e1.frames == want));
    BOOST_TEST((e2.frames == want));
    BOOST_TEST(feed.stats().frames_forwarded == 4U);
    // A role that refuses one is counted; the others still get it.
    e2.fail = true;
    send(feed, delta(13, 13), frame(3));
    BOOST_TEST(e1.frames.size() == 3U);
    BOOST_TEST(feed.stats().forward_failures == 1U);
    // A removed role gets nothing more.
    feed.remove_slot(1);
    send(feed, delta(14, 14), frame(4));
    BOOST_TEST(e1.frames.size() == 3U);
}

BOOST_FIXTURE_TEST_CASE(a_new_role_gets_the_snapshot_then_the_deltas, Fixture) {
    // Parts in any order; the snapshot completes on the last one.
    send(feed, part(5, 1, 2, 10), frame(11));
    send(feed, delta(11, 11), frame(20));  // before the snapshot completes: kept
    send(feed, part(5, 0, 2, 10), frame(10));
    BOOST_TEST(feed.stats().snapshots_completed == 1U);
    send(feed, delta(12, 13), frame(21));
    send(feed, delta(9, 10), frame(22));  // at or below the snapshot: stale
    BOOST_TEST(feed.stats().deltas_stale == 1U);
    feed.add_slot(3, e1);
    // The parts by part number, then the deltas in arrival order.
    const std::vector<Frame> want{frame(10), frame(11), frame(20), frame(21)};
    BOOST_TEST((e1.frames == want));
    BOOST_TEST(feed.stats().replays == 1U);

    // A newer snapshot replaces it and drops the deltas it covers.
    send(feed, part(6, 0, 1, 12), frame(30));
    BOOST_TEST(feed.delta_bytes() == 8U);  // only 12..13 is left
    feed.add_slot(4, e2);
    BOOST_TEST((e2.frames == std::vector<Frame>{frame(30), frame(21)}));
}

BOOST_FIXTURE_TEST_CASE(an_interrupted_snapshot_is_abandoned, Fixture) {
    send(feed, part(5, 0, 1, 10), frame(1));
    send(feed, part(6, 0, 2, 20), frame(2));
    // Snapshot 7 starts before 6 completes: 6's part is dropped.
    send(feed, part(7, 0, 2, 30), frame(3));
    send(feed, part(6, 1, 2, 20), frame(4));  // starts 6 over with only part 1
    BOOST_TEST(feed.stats().snapshots_completed == 1U);
    send(feed, part(5, 0, 1, 4), frame(5));  // older than the kept one: not kept
    feed.add_slot(1, e1);
    BOOST_TEST((e1.frames == std::vector<Frame>{frame(1)}));
    // A repeated part counts once.
    send(feed, part(6, 1, 2, 20), frame(4));
    send(feed, part(6, 0, 2, 20), frame(2));
    BOOST_TEST(feed.stats().snapshots_completed == 2U);
}

BOOST_FIXTURE_TEST_CASE(overflow_drops_the_deltas_until_a_snapshot, Fixture) {
    send(feed, part(5, 0, 1, 10), frame(1));
    feed.add_slot(1, e1);
    for (std::uint64_t s = 11; s < 19; ++s) {
        send(feed, delta(s, s), frame(2));  // 8 x 8 bytes: exactly the buffer
    }
    BOOST_TEST(!feed.need_snapshot());
    BOOST_TEST(feed.delta_bytes() == 64U);
    send(feed, delta(19, 19), frame(3));
    BOOST_TEST(feed.need_snapshot());
    BOOST_TEST(feed.delta_bytes() == 0U);
    send(feed, delta(20, 20), frame(4));
    BOOST_TEST(feed.stats().deltas_overflowed == 2U);
    // The live role still got every frame.
    BOOST_TEST(e1.frames.size() == 11U);
    // The gap is reported so the controller sends a snapshot.
    feed.poll();
    BOOST_REQUIRE(reports.applied.size() == 1U);
    BOOST_TEST(reports.applied[0].gap);
    send(feed, part(6, 0, 1, 20), frame(5));
    BOOST_TEST(!feed.need_snapshot());
    t += 1s;
    feed.poll();
    BOOST_REQUIRE(reports.applied.size() == 2U);
    BOOST_TEST(!reports.applied[1].gap);
}

// fleet-scale-networking task 19: a noticed frame reaches the roles over
// their bulk channels and never passes through helm, so the feed lets go
// of what it kept (it could no longer catch a restarted role up), keeps
// no delta until an inline snapshot at or past the notice arrives, and
// stops asking for a snapshot it could keep.
BOOST_FIXTURE_TEST_CASE(a_notice_ends_the_kept_replay, Fixture) {
    send(feed, part(5, 0, 1, 10), frame(1));
    send(feed, delta(11, 11), frame(2));
    for (std::uint64_t s = 12; s < 20; ++s) {
        send(feed, delta(s, s), frame(3));  // past the buffer: need_snapshot
    }
    BOOST_TEST(feed.need_snapshot());
    feed.on_notice(30);  // snapshot 6 at 30, fetched by the roles
    BOOST_TEST(!feed.need_snapshot());
    BOOST_TEST(feed.delta_bytes() == 0U);
    BOOST_TEST(feed.stats().notices == 1U);
    send(feed, delta(31, 31), frame(4));  // follows the noticed frame
    BOOST_TEST(feed.stats().deltas_not_kept == 1U);
    BOOST_TEST(feed.delta_bytes() == 0U);
    feed.add_slot(1, e1);
    BOOST_TEST(e1.frames.empty());  // nothing to replay
    // An inline snapshot older than the notice is forwarded, not kept.
    send(feed, part(4, 0, 1, 29), frame(5));
    BOOST_TEST(e1.frames.size() == 1U);
    feed.add_slot(2, e2);
    BOOST_TEST(e2.frames.empty());
    // One at or past it is kept again, with the deltas after it.
    send(feed, part(7, 0, 1, 32), frame(6));
    send(feed, delta(33, 33), frame(7));
    FakeEdge e3;
    feed.add_slot(3, e3);
    BOOST_TEST((e3.frames == std::vector<Frame>{frame(6), frame(7)}));
}

BOOST_FIXTURE_TEST_CASE(status_is_reported_when_it_changes, Fixture) {
    feed.add_slot(2, e1);
    feed.poll();
    BOOST_REQUIRE(reports.applied.size() == 1U);
    const auto& a = reports.applied[0];
    BOOST_TEST(a.slot == 2U);
    BOOST_TEST(a.epoch == 7U);
    BOOST_TEST(a.capacity == 100U);
    // Not before the interval, and not when nothing changed.
    e1.status.applied_sequence = 4;
    t += 500ms;
    feed.poll();
    BOOST_TEST(e1.status_reads == 1);
    t += 500ms;
    feed.poll();
    BOOST_TEST(reports.applied.size() == 2U);
    BOOST_TEST(reports.applied[1].applied_sequence == 4U);
    t += 1s;
    feed.poll();
    BOOST_TEST(reports.applied.size() == 2U);
    // A restarted role (new epoch) reports at once; a failed read reports
    // nothing.
    e1.status.epoch = 8;
    t += 1s;
    feed.poll();
    BOOST_TEST(reports.applied.size() == 3U);
    BOOST_TEST(reports.applied[2].epoch == 8U);
    e1.fail = true;
    t += 1s;
    feed.poll();
    BOOST_TEST(reports.applied.size() == 3U);
    BOOST_TEST(feed.stats().status_failures == 1U);
}

BOOST_FIXTURE_TEST_CASE(meters_that_moved_are_reported, Fixture) {
    feed.add_slot(1, e1);
    e1.meters = {meter(1, 10), meter(2, 0), meter(3, 5)};
    feed.poll();  // status only: usage waits its interval
    BOOST_TEST(e1.usage_reads == 0);
    BOOST_TEST(reports.usage.empty());
    t += 60s;
    feed.poll();
    BOOST_REQUIRE(reports.usage.size() == 1U);
    BOOST_TEST(reports.usage[0].slot == 1U);
    BOOST_TEST(reports.usage[0].epoch == 7U);
    BOOST_TEST(reports.usage[0].entries.size() == 3U);
    // Only what moved, on demand.
    e1.meters[1].packets_out = 3;
    feed.usage_now();
    feed.poll();
    BOOST_REQUIRE(reports.usage.size() == 2U);
    BOOST_TEST((reports.usage[1].entries == std::vector{meter(2, 3)}));
    // Nothing moved: nothing reported.
    feed.usage_now();
    feed.poll();
    BOOST_TEST(reports.usage.size() == 2U);
    // A new epoch reports everything again under it.
    e1.status.epoch = 9;
    feed.usage_now();
    feed.poll();
    BOOST_REQUIRE(reports.usage.size() == 3U);
    BOOST_TEST(reports.usage[2].epoch == 9U);
    BOOST_TEST(reports.usage[2].entries.size() == 3U);
}

BOOST_FIXTURE_TEST_CASE(usage_waits_for_an_epoch_and_splits_large_reads, Fixture) {
    e1.fail = true;
    feed.add_slot(1, e1);
    feed.usage_now();
    feed.poll();
    BOOST_TEST(e1.usage_reads == 0);  // no status yet, so no epoch
    e1.fail = false;
    const auto count = proto::max_edge_usage_entries + 5;
    for (std::size_t i = 0; i < count; ++i) {
        auto m = meter(static_cast<std::uint8_t>((i % 250) + 1), i + 1);
        m.address[2] = std::byte(i / 250);
        e1.meters.push_back(m);
    }
    std::ranges::sort(e1.meters, {}, [](const auto& m) { return m.address; });
    feed.usage_now();
    feed.poll();
    BOOST_REQUIRE(reports.usage.size() == 2U);
    BOOST_TEST(reports.usage[0].entries.size() == proto::max_edge_usage_entries);
    BOOST_TEST(reports.usage[1].entries.size() == 5U);
    BOOST_TEST(feed.stats().usage_entries == count);
    // Every report is one the wire accepts.
    for (const auto& u : reports.usage) {
        BOOST_TEST(proto::detail::check_body(u).has_value());
    }
}

BOOST_AUTO_TEST_SUITE_END()
