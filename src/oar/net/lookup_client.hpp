// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The network role's lookup client (.kiro/specs/fleet-scale-networking/
// Requirement 7, design "Lookups for very large VPCs", task 13): asks the
// frame stores who owns a destination of a `lookup` VNI and returns the
// store's raw answer. The role decodes it and verifies its signature;
// the store and the path are not trusted.
//
// It runs on its own thread, apart from the bulk worker, because a
// lookup holds a guest's packets: it must not wait behind a large
// frame's transfer. Each request is tried on the next store in turn, up
// to `attempts` stores, each attempt with its own short deadline; a
// request already queued is not queued twice.

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "oar/net/bulk_fetch.hpp"
#include "proto/lookup_entry.hpp"

namespace ak::oar::net {

struct LookupClientConfig {
    std::vector<FrameEndpoint> endpoints;
    std::size_t attempts{2};  // stores tried per request
    std::chrono::milliseconds attempt_timeout{std::chrono::milliseconds{500}};
};

struct LookupCounters {
    std::uint64_t requests{0};  // requests taken off the queue
    std::uint64_t answered{0};  // a body came back (not yet verified)
    std::uint64_t failed{0};    // every attempt failed
    std::uint64_t attempts{0};
    std::array<std::uint64_t, fetch_failure_count> failures{};
};

struct LookupResult {
    proto::LookupPath request;
    std::optional<std::vector<std::byte>> answer;  // empty: every attempt failed
    std::optional<FetchFailure> last_failure;
};

class LookupWorker {
public:
    [[nodiscard]] static auto create(std::unique_ptr<FrameSource> source, LookupClientConfig config)
        -> std::expected<std::unique_ptr<LookupWorker>, std::string>;
    LookupWorker(const LookupWorker&) = delete;
    auto operator=(const LookupWorker&) -> LookupWorker& = delete;
    LookupWorker(LookupWorker&&) = delete;
    auto operator=(LookupWorker&&) -> LookupWorker& = delete;
    // Stops after the attempt in progress; queued requests are dropped.
    ~LookupWorker();

    // Queues a request; false past max_queued, true (and nothing queued
    // again) for one already waiting.
    auto submit(const proto::LookupPath& request) -> bool;
    // Every finished result, oldest first.
    [[nodiscard]] auto take() -> std::vector<LookupResult>;
    // An eventfd, readable while results wait.
    [[nodiscard]] auto fd() const noexcept -> int { return _event_fd; }
    [[nodiscard]] auto counters() const -> LookupCounters;

    static constexpr std::size_t max_queued = 1024;

private:
    LookupWorker(std::unique_ptr<FrameSource> source, LookupClientConfig config, int event_fd);
    auto run(const std::stop_token& stop) -> void;
    auto ask(const proto::LookupPath& request) -> LookupResult;

    std::unique_ptr<FrameSource> _source;
    LookupClientConfig _config;
    std::size_t _next_endpoint{0};  // worker thread only
    int _event_fd{-1};
    mutable std::mutex _mutex;
    std::condition_variable_any _wake;
    std::deque<proto::LookupPath> _queue;  // guarded by _mutex
    std::vector<LookupResult> _done;       // guarded by _mutex
    LookupCounters _counters;              // guarded by _mutex
    std::jthread _thread;                  // last: started once the rest exists
};

}  // namespace ak::oar::net
