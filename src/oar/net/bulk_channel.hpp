// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// BulkChannel: a role's side of the bulk channel (.kiro/specs/
// fleet-scale-networking/ Requirement 6, design "Bulk channel", tasks 12,
// 12a and 19), shared by the host role (NetRole) and the edge role
// (EdgeRole).
//
// It holds what the channel needs between helm's frame notices and the
// frames they announce:
//
//   - the configuration (frame stores, retry policy, per-kind verify) and
//     the role certificate's client configuration; the BulkWorker starts
//     once both are present, and a renewed certificate goes to the next
//     connection;
//   - the notices that must come over OarLink instead (none fetched yet
//     because there is no channel, or the fetcher gave up), oldest first,
//     at most max_pending_notices;
//   - whether the channel is up: a fallback counts it down, and from then
//     on only a probe (the last notice that fell back, every
//     probe_interval) goes to it until a fetch succeeds, when the notices
//     still needed are handed to it again;
//   - fetched frames its owner did not consume, oldest first, at most
//     max_pending_notices.
//
// The owner supplies three hooks: `deliver` gives it each fetched frame
// (true: consumed, as if helm had sent it in chunks; false: kept for
// take_fetched()); `superseded` says whether a pending notice's frame has
// arrived another way, so prune() can let it go; `started` runs once a
// worker this class made has started (NetRole starts its lookup worker
// on the same stores then).
//
// Not thread-safe: the role's thread calls everything; the worker's
// thread only fetches.

#include <poll.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include "helm/oar_protocol.hpp"
#include "oar/net/bulk_fetch.hpp"
#include "proto/frame_notice.hpp"
#include "tls/tls.hpp"

namespace ak::oar::net {

// The channel's counters. RoleCounters and EdgeRoleCounters derive from
// it, so a role reports them under the same names.
struct BulkChannelCounters {
    // Frame notices (task 11): taken, refused when they do not decode,
    // and dropped (oldest first) past max_pending_notices.
    std::uint64_t frame_notices{0};
    std::uint64_t frame_notices_refused{0};
    std::uint64_t frame_notices_dropped{0};
    // Task 12: frames fetched and verified, notices handed back for
    // OarLink delivery (the fetcher gave up, or its queue was full),
    // frames whose digest matched but verify refused, fetched frames
    // dropped unconsumed (oldest first) past max_pending_notices, and
    // channels that could not start (a bad role certificate).
    std::uint64_t bulk_fetched{0};
    std::uint64_t bulk_fallbacks{0};
    std::uint64_t bulk_rejected{0};
    std::uint64_t bulk_fetched_dropped{0};
    std::uint64_t bulk_setup_failed{0};
    // Task 12a: the channel counted down after a fallback and up again
    // after a fetch succeeded, probes of a down channel, and pending
    // notices let go because their frame got there another way.
    std::uint64_t bulk_down{0};
    std::uint64_t bulk_up_again{0};
    std::uint64_t bulk_probes{0};
    std::uint64_t notices_superseded{0};
};

class BulkChannel {
public:
    using Clock = std::chrono::steady_clock;

    struct Hooks {
        std::function<bool(const FetchResult&)> deliver;
        std::function<bool(const proto::FrameNotice&)> superseded;
        std::function<void()> started;
        // Empty: steady_clock::now.
        std::function<Clock::time_point()> clock;
    };

    static constexpr std::size_t max_pending_notices = 1024;

    // `counters` must outlive the channel.
    BulkChannel(BulkChannelCounters& counters, Hooks hooks);

    // A notice from helm: decoded (bad_request if it does not), then
    // submitted to the channel or kept for OarLink delivery.
    auto notice(std::span<const std::byte> body) -> helm::oar::Status;
    // Submits a decoded notice, or keeps it for OarLink delivery.
    auto route(const proto::FrameNotice& n) -> void;

    auto set_config(BulkFetchConfig config) -> void;
    auto set_tls(const tls::Config& config) -> void;
    // Uses `worker` as the channel instead (tests, with a fake source).
    auto set_worker(std::unique_ptr<BulkWorker> worker,
                    std::chrono::milliseconds probe_interval = std::chrono::seconds{60}) -> void;

    [[nodiscard]] auto worker() noexcept -> BulkWorker* { return _worker.get(); }
    [[nodiscard]] auto worker() const noexcept -> const BulkWorker* { return _worker.get(); }
    [[nodiscard]] auto config() const noexcept -> const std::optional<BulkFetchConfig>& {
        return _config;
    }
    [[nodiscard]] auto tls() const noexcept -> const std::optional<tls::Config>& { return _tls; }
    // True while the channel is configured and its last fetch did not
    // fall back (stream_status' bulk flag).
    [[nodiscard]] auto up() const noexcept -> bool { return _worker && _healthy; }
    [[nodiscard]] auto pending() const noexcept -> const std::deque<proto::FrameNotice>& {
        return _notices;
    }
    // Lets go of pending notices the `superseded` hook says arrived
    // another way.
    auto prune() -> void;
    // Takes the worker's finished results: delivers fetched frames, counts
    // fallbacks and rejections, and hands pending notices back to a
    // channel that came up again.
    auto poll() -> void;
    // Probes a down channel when due.
    auto probe(Clock::time_point now) -> void;
    // Appends the worker's eventfd.
    auto poll_fds(std::vector<pollfd>& out) const -> void;
    [[nodiscard]] auto take_fetched() -> std::vector<FetchResult>;

private:
    auto start() -> void;
    auto keep(const proto::FrameNotice& n) -> void;
    [[nodiscard]] auto now() const -> Clock::time_point;

    BulkChannelCounters* _counters;
    Hooks _hooks;
    std::deque<proto::FrameNotice> _notices;
    std::optional<tls::Config> _tls;
    std::optional<BulkFetchConfig> _config;
    std::unique_ptr<BulkWorker> _worker;
    TlsFrameSource* _source{nullptr};  // owned by _worker, when start() made it
    bool _healthy{true};
    std::optional<proto::FrameNotice> _probe;  // the last notice that fell back
    bool _probe_in_flight{false};
    std::optional<Clock::time_point> _next_probe;
    std::chrono::milliseconds _probe_interval{std::chrono::seconds{60}};
    std::deque<FetchResult> _fetched;
};

}  // namespace ak::oar::net
