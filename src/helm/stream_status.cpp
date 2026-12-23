// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/stream_status.hpp"

#include <algorithm>
#include <cstddef>
#include <utility>

namespace ak::helm {

StreamStatusReporter::StreamStatusReporter(StreamStatusConfig config, ReportSink& reports)
    : _config{std::move(config)}, _reports{&reports} {}

auto StreamStatusReporter::now() const -> Clock::time_point {
    return _config.clock ? _config.clock() : Clock::now();
}

auto StreamStatusReporter::add_slot(std::uint8_t slot, OarPort& port) -> void {
    _roles.insert_or_assign(slot, Role{.port = &port, .reported = std::nullopt});
}

auto StreamStatusReporter::remove_slot(std::uint8_t slot) -> void {
    _roles.erase(slot);
}

auto StreamStatusReporter::reading(std::uint8_t slot) const -> const proto::StreamStatus* {
    const auto it = _roles.find(slot);
    return it == _roles.end() || !it->second.reported ? nullptr : &*it->second.reported;
}

auto StreamStatusReporter::poll() -> void {
    const auto t = now();
    if (t < _next_read) {
        return;
    }
    _next_read = t + _config.interval;
    for (auto& [slot, role] : _roles) {
        read_and_report(slot, role);
    }
}

auto StreamStatusReporter::read_and_report(std::uint8_t slot, Role& role) -> void {
    auto status = role.port->stream_status();
    if (!status) {
        if (status.error().status == oar::Status::unsupported) {
            ++_stats.unsupported;
        } else {
            ++_stats.read_failures;
        }
        return;
    }
    ++_stats.reads;
    status->slot = slot;
    status->page = 0;
    status->pages = 1;
    if (role.reported && *role.reported == *status) {
        return;  // nothing moved
    }
    // The reading is in VNI order (OarLink checks it), as the report
    // requires; the pages keep it.
    const std::size_t per = proto::max_stream_status_entries;
    const std::size_t pages = std::max<std::size_t>(1, (status->vnis.size() + per - 1) / per);
    for (std::size_t p = 0; p < pages; ++p) {
        proto::StreamStatus body{.slot = slot,
                                 .page = static_cast<std::uint16_t>(p),
                                 .pages = static_cast<std::uint16_t>(pages),
                                 .role = status->role,
                                 .vnis = {}};
        const auto first = status->vnis.begin() + static_cast<std::ptrdiff_t>(p * per);
        const auto last = status->vnis.begin() +
                          static_cast<std::ptrdiff_t>(std::min(status->vnis.size(), (p + 1) * per));
        body.vnis.assign(first, last);
        ++_stats.reports;
        _reports->report(std::move(body));
    }
    ++_stats.readings_reported;
    role.reported = std::move(*status);
}

}  // namespace ak::helm
