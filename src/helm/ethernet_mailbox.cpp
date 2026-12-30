// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/ethernet_mailbox.hpp"

#include "helm/sideband_frame.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace ak::helm {

namespace mf = mailbox_frame;

EthernetMailbox::EthernetMailbox(FrameLink& link, std::uint32_t epoch, HostSlotHandler on_host_slot,
                                 std::chrono::milliseconds resend,
                                 std::function<Clock::time_point()> clock)
    : _link{&link},
      _on_host_slot{std::move(on_host_slot)},
      _resend{resend},
      _clock{std::move(clock)},
      _epoch{epoch} {}

auto EthernetMailbox::now() const -> Clock::time_point {
    return _clock ? _clock() : Clock::now();
}

auto EthernetMailbox::send_locked(const mf::Frame& f) -> bool {
    if (!_link->send(mf::encode(f))) {
        ++_stats.send_failures;
        return false;
    }
    return true;
}

auto EthernetMailbox::ack_locked(mf::FrameKind kind, std::uint32_t doorbell) -> void {
    (void)send_locked(
        {.kind = mf::FrameKind::ack, .epoch = _epoch, .doorbell = doorbell, .acked = kind});
}

auto EthernetMailbox::restart_locked() -> void {
    _pending.reset();
    _responses_seen = 0;
    _events_seen = 0;
    _responses_unknown = false;
    _events_unknown = false;
}

auto EthernetMailbox::post_command(const mailbox::Slot& slot, std::uint32_t doorbell) -> bool {
    const std::scoped_lock lock{_mutex};
    if (!send_locked({.kind = mf::FrameKind::command,
                      .epoch = _epoch,
                      .doorbell = doorbell,
                      .slot = slot})) {
        return false;
    }
    _pending = Pending{.slot = slot, .doorbell = doorbell, .sent = now()};
    return true;
}

auto EthernetMailbox::reset() -> void {
    const std::scoped_lock lock{_mutex};
    restart_locked();
}

auto EthernetMailbox::set_epoch(std::uint32_t epoch) -> void {
    const std::scoped_lock lock{_mutex};
    _epoch = epoch;
    restart_locked();
}

auto EthernetMailbox::resume_epoch(std::uint32_t epoch) -> void {
    const std::scoped_lock lock{_mutex};
    _epoch = epoch;
    restart_locked();
    _responses_unknown = true;
    _events_unknown = true;
}

auto EthernetMailbox::set_provisioning(std::vector<std::byte> content) -> void {
    const std::scoped_lock lock{_mutex};
    _provisioning = std::move(content);
}

auto EthernetMailbox::set_unprovisioned(bool unprovisioned) -> void {
    const std::scoped_lock lock{_mutex};
    _unprovisioned = unprovisioned;
}

auto EthernetMailbox::take_provision_asked() -> bool {
    const std::scoped_lock lock{_mutex};
    return std::exchange(_provision_asked, false);
}

auto EthernetMailbox::handle_locked(const mf::Frame& f) -> std::optional<Delivery> {
    if (f.kind == mf::FrameKind::provision_request) {
        // Before the epoch: answered whatever this boot's epoch is, with
        // the request's own number.
        if (_provisioning.empty() && _unprovisioned) {
            ++_stats.provision_unprovisioned;
            (void)send_locked(mf::Frame{.kind = mf::FrameKind::provision,
                                        .doorbell = f.doorbell,
                                        .status = mf::ProvisionStatus::unprovisioned});
            return std::nullopt;
        }
        if (_provisioning.empty()) {
            _provision_asked = true;
        }
        auto answer = mf::provision_answer(_provisioning, f.chunk, f.doorbell);
        if (!answer) {
            ++_stats.provision_refused;
            return std::nullopt;
        }
        ++_stats.provision_requests;
        (void)send_locked(*answer);
        return std::nullopt;
    }
    if (_follow_hello && f.kind == mf::FrameKind::hello && f.epoch != _epoch) {
        _epoch = f.epoch;  // restarted below, as any hello does
    }
    if (f.epoch != _epoch) {
        ++_stats.wrong_epoch;
        return std::nullopt;
    }
    switch (f.kind) {
        case mf::FrameKind::ack:
            if (f.acked == mf::FrameKind::command && _pending && _pending->doorbell == f.doorbell) {
                _pending.reset();
            } else if (f.acked != mf::FrameKind::command) {
                ++_stats.unexpected;
            }
            return std::nullopt;
        case mf::FrameKind::hello:
            ++_stats.hellos;
            restart_locked();
            ack_locked(mf::FrameKind::hello, 0);
            return std::nullopt;
        case mf::FrameKind::response:
        case mf::FrameKind::event: {
            const bool response = f.kind == mf::FrameKind::response;
            std::uint32_t& seen = response ? _responses_seen : _events_seen;
            bool& unknown = response ? _responses_unknown : _events_unknown;
            if (unknown) {
                // Resumed: hull resends from the oldest it has not had
                // acknowledged, so this is where helm picks up.
                unknown = false;
                seen = f.doorbell - 1;
            }
            if (f.doorbell == seen + 1) {
                seen = f.doorbell;
                ack_locked(f.kind, f.doorbell);
                return Delivery{.kind = response ? HostSlotKind::response : HostSlotKind::event,
                                .slot = f.slot};
            }
            if (!mf::after(f.doorbell, seen)) {
                ++_stats.duplicates;  // its ack was lost: acknowledge again
                ack_locked(f.kind, f.doorbell);
            } else {
                ++_stats.out_of_order;
            }
            return std::nullopt;
        }
        case mf::FrameKind::command:
        case mf::FrameKind::heartbeat:
        case mf::FrameKind::provision:
        case mf::FrameKind::provision_request:
            break;
    }
    ++_stats.unexpected;
    return std::nullopt;
}

auto EthernetMailbox::pump() -> void {
    std::array<std::byte, mf::max_frame_size> buffer{};
    for (;;) {
        std::optional<Delivery> delivery;
        {
            const std::scoped_lock lock{_mutex};
            const auto n = _link->receive(buffer);
            if (!n) {
                return;
            }
            ++_stats.frames_in;
            // host_storage: the storage VMs' sideband frames share the
            // link (and may be longer than a mailbox frame); their own
            // sockets take them.
            if (sideband_frame::has_magic(std::span{buffer}.first(std::min(*n, buffer.size())))) {
                ++_stats.sideband_frames;
                continue;
            }
            if (*n > buffer.size()) {
                ++_stats.bad_frames;
                continue;
            }
            const auto frame = mf::decode(std::span{buffer}.first(*n));
            if (!frame) {
                ++_stats.bad_frames;
                continue;
            }
            delivery = handle_locked(*frame);
        }
        if (delivery && _on_host_slot) {
            _on_host_slot(delivery->kind, delivery->slot);
        }
    }
}

auto EthernetMailbox::follow_hello_epoch() -> void {
    const std::scoped_lock lock{_mutex};
    _follow_hello = true;
}

auto EthernetMailbox::enable_heartbeat(std::chrono::milliseconds interval) -> void {
    const std::scoped_lock lock{_mutex};
    _heartbeat = interval;
    _last_heartbeat.reset();
}

auto EthernetMailbox::tick() -> void {
    const std::scoped_lock lock{_mutex};
    const auto t = now();
    if (_heartbeat && (!_last_heartbeat || t - *_last_heartbeat >= *_heartbeat)) {
        // Counted from 1; a wrap after 680 years at 5 s is harmless.
        ++_heartbeat_count;
        if (send_locked({.kind = mf::FrameKind::heartbeat,
                         .epoch = _epoch,
                         .doorbell = _heartbeat_count})) {
            ++_stats.heartbeats;
        }
        _last_heartbeat = t;
    }
    if (!_pending || t - _pending->sent < _resend) {
        return;
    }
    ++_stats.resends;
    (void)send_locked({.kind = mf::FrameKind::command,
                       .epoch = _epoch,
                       .doorbell = _pending->doorbell,
                       .slot = _pending->slot});
    _pending->sent = t;
}

auto EthernetMailbox::stats() const -> EthernetMailboxStats {
    const std::scoped_lock lock{_mutex};
    return _stats;
}

}  // namespace ak::helm
