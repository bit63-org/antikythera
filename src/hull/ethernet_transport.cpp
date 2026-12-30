// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/ethernet_transport.hpp"

#include "helm/sideband_frame.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <utility>
#include <vector>

namespace ak::hull {

namespace mf = helm::mailbox_frame;

EthernetTransport::EthernetTransport(helm::FrameLink& link, std::uint64_t epoch,
                                     std::chrono::milliseconds resend,
                                     std::function<Clock::time_point()> clock)
    : _link{&link},
      _epoch{static_cast<std::uint32_t>(epoch)},
      _resend{resend},
      _clock{std::move(clock)} {}

auto EthernetTransport::now() const -> Clock::time_point {
    return _clock ? _clock() : Clock::now();
}

auto EthernetTransport::send_frame(const mf::Frame& f) -> void {
    if (!_link->send(mf::encode(f))) {
        ++_stats.send_failures;  // the resend timer tries again
    }
}

auto EthernetTransport::send_hello() -> void {
    send_frame({.kind = mf::FrameKind::hello, .epoch = _epoch});
    _hello_sent = now();
}

auto EthernetTransport::attach() -> std::expected<void, AttachError> {
    // Anything already waiting was meant for an earlier agent.
    std::array<std::byte, mf::max_frame_size> buffer{};
    while (_link->receive(buffer)) {
    }
    _hello_acked = false;
    _doorbell = 0;
    _command = {};
    _responses = {};
    _events = {};
    _baseline_pending = true;
    send_hello();
    return {};
}

auto EthernetTransport::outbox(mf::FrameKind kind) -> Outbox& {
    return kind == mf::FrameKind::response ? _responses : _events;
}

auto EthernetTransport::send(HullSlot which, const helm::mailbox::Slot& slot) -> void {
    const auto kind = which == HullSlot::response ? mf::FrameKind::response : mf::FrameKind::event;
    Outbox& box = outbox(kind);
    if (box.waiting.size() >= max_unacked) {
        box.waiting.pop_front();
        ++_stats.dropped_unacked;
    }
    const std::uint32_t number = ++box.last_number;
    if (box.waiting.empty()) {
        box.oldest_sent = now();
    }
    box.waiting.push_back({.number = number, .slot = slot});
    send_frame({.kind = kind, .epoch = _epoch, .doorbell = number, .slot = slot});
}

auto EthernetTransport::send_provision_request(std::uint16_t chunk, std::uint32_t number) -> void {
    send_frame({.kind = mf::FrameKind::provision_request, .doorbell = number, .chunk = chunk});
}

auto EthernetTransport::take_provision_answers() -> std::vector<mf::Frame> {
    std::vector<mf::Frame> out{std::make_move_iterator(_provision_answers.begin()),
                               std::make_move_iterator(_provision_answers.end())};
    _provision_answers.clear();
    return out;
}

auto EthernetTransport::handle(const mf::Frame& f) -> void {
    // Before the epoch (mailbox_frame.hpp): epoch 0 on the wire, whatever
    // this transport's epoch is.
    if (f.kind == mf::FrameKind::provision) {
        if (_provision_answers.size() == max_provision_answers) {
            _provision_answers.pop_front();
        }
        _provision_answers.push_back(f);
        ++_stats.provision_answers;
        return;
    }
    if (f.epoch != _epoch) {
        ++_stats.wrong_epoch;
        return;
    }
    switch (f.kind) {
        case mf::FrameKind::command:
            if (!_hello_acked) {
                ++_stats.before_hello;
                return;
            }
            if (f.doorbell != _doorbell) {
                _doorbell = f.doorbell;
                _command = f.slot;
                ++_stats.commands;
            }
            send_frame({.kind = mf::FrameKind::ack,
                        .epoch = _epoch,
                        .doorbell = f.doorbell,
                        .acked = mf::FrameKind::command});
            return;
        case mf::FrameKind::ack:
            if (f.acked == mf::FrameKind::hello) {
                _hello_acked = true;
                return;
            }
            if (f.acked == mf::FrameKind::response || f.acked == mf::FrameKind::event) {
                Outbox& box = outbox(f.acked);
                const bool had = !box.waiting.empty();
                while (!box.waiting.empty() && !mf::after(box.waiting.front().number, f.doorbell)) {
                    box.waiting.pop_front();
                }
                if (had && !box.waiting.empty()) {
                    box.oldest_sent = now();  // the rest were sent no earlier
                }
                return;
            }
            break;
        case mf::FrameKind::heartbeat:
            ++_stats.heartbeats;
            _last_heartbeat = now();
            _heartbeat = f.doorbell;
            return;
        case mf::FrameKind::response:
        case mf::FrameKind::event:
        case mf::FrameKind::hello:
        case mf::FrameKind::provision_request:
        case mf::FrameKind::provision:  // taken above
            break;
    }
    ++_stats.unexpected;
}

auto EthernetTransport::resend(mf::FrameKind kind, Outbox& box, Clock::time_point t) -> void {
    if (box.waiting.empty() || t - box.oldest_sent < _resend) {
        return;
    }
    for (const auto& u : box.waiting) {
        ++_stats.resends;
        send_frame({.kind = kind, .epoch = _epoch, .doorbell = u.number, .slot = u.slot});
    }
    box.oldest_sent = t;
}

auto EthernetTransport::poll() -> void {
    // Room for helm's sideband frames too, which are longer.
    std::array<std::byte, std::max(mf::max_frame_size, helm::sideband_frame::max_frame_size)>
        buffer{};
    while (const auto n = _link->receive(buffer)) {
        ++_stats.frames_in;
        if (*n > buffer.size()) {
            ++_stats.bad_frames;
            continue;
        }
        const auto bytes = std::span{buffer}.first(*n);
        if (_sideband_sink && helm::sideband_frame::has_magic(bytes)) {
            ++_stats.sideband_frames;
            _sideband_sink(bytes);
            continue;
        }
        const auto frame = mf::decode(bytes);
        if (!frame) {
            ++_stats.bad_frames;
            continue;
        }
        handle(*frame);
    }
    const auto t = now();
    if (!_hello_acked && t - _hello_sent >= _resend) {
        ++_stats.resends;
        send_hello();
    }
    resend(mf::FrameKind::response, _responses, t);
    resend(mf::FrameKind::event, _events, t);
}

auto EthernetTransport::command_doorbell() -> std::uint32_t {
    // MailboxClient takes its baseline right after attach(). Polling then
    // could take helm's first command into the baseline and skip it, so
    // that read reports the empty mailbox as it stands.
    if (_baseline_pending) {
        _baseline_pending = false;
        return _doorbell;
    }
    poll();
    return _doorbell;
}

}  // namespace ak::hull
