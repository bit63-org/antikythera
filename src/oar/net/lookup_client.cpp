// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/lookup_client.hpp"

#include <sys/eventfd.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <format>
#include <utility>

namespace ak::oar::net {

auto LookupWorker::create(std::unique_ptr<FrameSource> source, LookupClientConfig config)
    -> std::expected<std::unique_ptr<LookupWorker>, std::string> {
    if (!source) {
        return std::unexpected("no frame source");
    }
    const int fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(std::format("eventfd: {}", std::strerror(errno)));
    }
    config.attempts = std::max<std::size_t>(config.attempts, 1);
    return std::unique_ptr<LookupWorker>{
        new LookupWorker{std::move(source), std::move(config), fd}};
}

LookupWorker::LookupWorker(std::unique_ptr<FrameSource> source, LookupClientConfig config,
                           int event_fd)
    : _source{std::move(source)},
      _config{std::move(config)},
      _event_fd{event_fd},
      _thread{[this](const std::stop_token& stop) { run(stop); }} {}

LookupWorker::~LookupWorker() {
    _thread.request_stop();
    _wake.notify_all();
    if (_thread.joinable()) {
        _thread.join();
    }
    ::close(_event_fd);
}

auto LookupWorker::submit(const proto::LookupPath& request) -> bool {
    {
        const std::scoped_lock lock{_mutex};
        if (std::ranges::find(_queue, request) != _queue.end()) {
            return true;
        }
        if (_queue.size() >= max_queued) {
            return false;
        }
        _queue.push_back(request);
    }
    _wake.notify_one();
    return true;
}

auto LookupWorker::take() -> std::vector<LookupResult> {
    std::uint64_t drained = 0;
    [[maybe_unused]] const auto got = ::read(_event_fd, &drained, sizeof drained);  // EAGAIN: none
    const std::scoped_lock lock{_mutex};
    return std::exchange(_done, {});
}

auto LookupWorker::counters() const -> LookupCounters {
    const std::scoped_lock lock{_mutex};
    return _counters;
}

auto LookupWorker::ask(const proto::LookupPath& request) -> LookupResult {
    LookupResult out{.request = request, .answer = std::nullopt, .last_failure = std::nullopt};
    const auto path = proto::lookup_path(request);
    const auto& endpoints = _config.endpoints;
    const std::size_t tries = std::min(_config.attempts, endpoints.size());
    for (std::size_t i = 0; i < tries; ++i) {
        const auto& endpoint = endpoints[_next_endpoint % endpoints.size()];
        ++_next_endpoint;
        {
            const std::scoped_lock lock{_mutex};
            ++_counters.attempts;
        }
        auto got = _source->lookup(endpoint, path, proto::max_lookup_entry_size,
                                   tls::Clock::now() + _config.attempt_timeout);
        if (got) {
            out.answer = std::move(*got);
            out.last_failure.reset();
            return out;
        }
        out.last_failure = got.error();
        const std::scoped_lock lock{_mutex};
        ++_counters.failures.at(static_cast<std::size_t>(got.error()));
    }
    return out;
}

auto LookupWorker::run(const std::stop_token& stop) -> void {
    while (true) {
        proto::LookupPath request;
        {
            std::unique_lock lock{_mutex};
            if (!_wake.wait(lock, stop, [this] { return !_queue.empty(); })) {
                return;
            }
            request = _queue.front();
            _queue.pop_front();
            ++_counters.requests;
        }
        auto result = ask(request);
        {
            const std::scoped_lock lock{_mutex};
            ++(result.answer ? _counters.answered : _counters.failed);
            _done.push_back(std::move(result));
        }
        const std::uint64_t one = 1;
        [[maybe_unused]] const auto put = ::write(_event_fd, &one, sizeof one);
    }
}

}  // namespace ak::oar::net
