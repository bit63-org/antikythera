// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/bulk_channel.hpp"

#include <algorithm>
#include <utility>

namespace ak::oar::net {

namespace oar = helm::oar;

BulkChannel::BulkChannel(BulkChannelCounters& counters, Hooks hooks)
    : _counters{&counters}, _hooks{std::move(hooks)} {}

auto BulkChannel::now() const -> Clock::time_point {
    return _hooks.clock ? _hooks.clock() : Clock::now();
}

auto BulkChannel::notice(std::span<const std::byte> body) -> oar::Status {
    const auto n = proto::decode_frame_notice(body);
    if (!n) {
        ++_counters->frame_notices_refused;
        return oar::Status::bad_request;
    }
    ++_counters->frame_notices;
    route(*n);
    return oar::Status::ok;
}

auto BulkChannel::route(const proto::FrameNotice& n) -> void {
    // A channel counted down takes only its probe: the rest wait for
    // OarLink, or for the channel to come back.
    if (up() && _worker->submit(n)) {
        return;
    }
    if (up()) {
        ++_counters->bulk_fallbacks;  // the worker's queue is full
    }
    keep(n);
}

auto BulkChannel::keep(const proto::FrameNotice& n) -> void {
    if (_notices.size() >= max_pending_notices) {
        _notices.pop_front();
        ++_counters->frame_notices_dropped;
    }
    _notices.push_back(n);
}

auto BulkChannel::set_tls(const tls::Config& config) -> void {
    _tls = config;
    start();
}

auto BulkChannel::set_config(BulkFetchConfig config) -> void {
    _config = std::move(config);
    start();
}

auto BulkChannel::start() -> void {
    if (!_config || !_tls) {
        return;
    }
    if (_source != nullptr) {
        if (!_source->set_config(*_tls)) {
            ++_counters->bulk_setup_failed;  // keeps the certificate it had
        }
        return;
    }
    if (_worker) {
        return;  // a worker the caller supplied
    }
    auto source = TlsFrameSource::create(*_tls);
    if (!source) {
        ++_counters->bulk_setup_failed;
        return;
    }
    auto* raw = source->get();
    auto worker = BulkWorker::create(std::move(*source), *_config);
    if (!worker) {
        ++_counters->bulk_setup_failed;
        return;
    }
    set_worker(std::move(*worker), _config->probe_interval);
    _source = raw;
    if (_hooks.started) {
        _hooks.started();
    }
}

auto BulkChannel::set_worker(std::unique_ptr<BulkWorker> worker,
                             std::chrono::milliseconds probe_interval) -> void {
    _probe_interval = probe_interval;
    _source = nullptr;
    _worker = std::move(worker);
    _healthy = true;
    _probe.reset();
    _probe_in_flight = false;
    _next_probe.reset();
    if (!_worker) {
        return;
    }
    prune();
    auto waiting = std::exchange(_notices, {});
    for (const auto& n : waiting) {
        route(n);
    }
}

auto BulkChannel::prune() -> void {
    if (!_hooks.superseded) {
        return;
    }
    std::erase_if(_notices, [this](const proto::FrameNotice& n) {
        if (!_hooks.superseded(n)) {
            return false;
        }
        ++_counters->notices_superseded;
        return true;
    });
}

auto BulkChannel::probe(Clock::time_point now) -> void {
    if (!_worker || _healthy || !_probe || _probe_in_flight) {
        return;
    }
    if (!_next_probe) {
        _next_probe = now + _probe_interval;
        return;
    }
    if (now < *_next_probe) {
        return;
    }
    _next_probe = now + _probe_interval;
    if (_worker->submit(*_probe)) {
        _probe_in_flight = true;
        ++_counters->bulk_probes;
    }
}

auto BulkChannel::poll_fds(std::vector<pollfd>& out) const -> void {
    if (_worker) {
        out.push_back({.fd = _worker->fd(), .events = POLLIN, .revents = 0});
    }
}

auto BulkChannel::poll() -> void {
    if (!_worker) {
        return;
    }
    bool back_up = false;
    for (auto& r : _worker->take()) {
        if (_probe_in_flight && _probe && r.notice == *_probe) {
            _probe_in_flight = false;
        }
        switch (r.outcome) {
            case FetchOutcome::fetched:
                ++_counters->bulk_fetched;
                if (!_healthy) {
                    _healthy = true;
                    _probe.reset();
                    _next_probe.reset();
                    ++_counters->bulk_up_again;
                    back_up = true;
                }
                if (_hooks.deliver && _hooks.deliver(r)) {
                    break;  // taken as if helm had sent it in chunks
                }
                if (_fetched.size() >= max_pending_notices) {
                    _fetched.pop_front();
                    ++_counters->bulk_fetched_dropped;
                }
                _fetched.push_back(std::move(r));
                break;
            case FetchOutcome::fallback:
                ++_counters->bulk_fallbacks;
                if (_healthy) {
                    _healthy = false;
                    ++_counters->bulk_down;
                }
                _probe = r.notice;
                _next_probe = now() + _probe_interval;
                if (std::ranges::find(_notices, r.notice) == _notices.end()) {
                    keep(r.notice);  // a probe's notice is pending already
                }
                break;
            case FetchOutcome::rejected:
                ++_counters->bulk_rejected;
                break;
        }
    }
    if (back_up) {
        // The notices still needed go to the channel again.
        prune();
        auto waiting = std::exchange(_notices, {});
        for (const auto& n : waiting) {
            route(n);
        }
    }
}

auto BulkChannel::take_fetched() -> std::vector<FetchResult> {
    std::vector<FetchResult> out{std::make_move_iterator(_fetched.begin()),
                                 std::make_move_iterator(_fetched.end())};
    _fetched.clear();
    return out;
}

}  // namespace ak::oar::net
