// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EthernetMailbox: helm's MailboxTransport for a BlueField-2, mailbox
// frames (mailbox_frame.hpp) on the host port's representor
// (.kiro/specs/dpu-profiles/ Requirement 2, task 3).
//
// Commands: post_command() sends the command slot with its doorbell and
// keeps it until hull acknowledges that doorbell, resending it on tick().
// The mailbox above posts one command at a time, so one is pending at most;
// a newer post replaces it. A send the link refuses fails the post, so the
// router never believes in a command hull cannot see (helm Requirement 1.3).
//
// Responses and events: hull numbers each kind from 1. A frame with the
// next number is handed to the host-slot handler and acknowledged; a
// repeat is acknowledged again and not handed on; a frame from beyond a
// gap is dropped, and hull resends from the oldest it has not seen
// acknowledged. So each slot reaches helm once and in order.
//
// hello: hull sends it when its agent attaches. helm forgets the pending
// command (as a BAR0 command present before the agent looked is never
// acted on; the router times it out) and restarts both counts, then
// acknowledges the hello. hull takes no command before that acknowledgement.
//
// heartbeat (helm-kvm-guests Requirement 10.3): on `kvm`, where helm runs
// in a guest hull may fence, enable_heartbeat() makes tick() send a
// heartbeat frame every interval, numbered from 1. tick() runs on helm's
// loop thread, so a helm whose loop hangs stops sending them even while
// its guest kernel still answers on the link.
//
// The epoch is the low 32 bits of the boot epoch hull was given in its
// provisioning frame; frames of another epoch are dropped, so nothing from
// an earlier boot is taken for this one.
//
// Thread safety: post_command() and reset() come from the Mailbox (helm's
// loop, under the Mailbox lock); pump() and tick() from the thread that
// polls fd(). The transport has its own lock and calls the host-slot
// handler without it.

#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>

#include "helm/frame_link.hpp"
#include "helm/mailbox.hpp"
#include "helm/mailbox_frame.hpp"
#include "helm/mailbox_transport.hpp"

namespace ak::helm {

struct EthernetMailboxStats {
    std::uint64_t frames_in{0};
    std::uint64_t bad_frames{0};       // did not decode
    std::uint64_t sideband_frames{0};  // host_storage sideband frames, left to their sockets
    std::uint64_t wrong_epoch{0};      // another boot's
    std::uint64_t unexpected{0};       // a kind helm does not receive
    std::uint64_t duplicates{0};       // a response or event already handed on
    std::uint64_t out_of_order{0};     // beyond a gap; hull resends
    std::uint64_t resends{0};          // command frames sent again
    std::uint64_t hellos{0};
    std::uint64_t heartbeats{0};               // sent
    std::uint64_t provision_requests{0};       // answered, with or without a frame
    std::uint64_t provision_refused{0};        // for a chunk past the content's end
    std::uint64_t provision_unprovisioned{0};  // answered "unprovisioned" (no server ID yet)
    std::uint64_t send_failures{0};
};

class EthernetMailbox final : public MailboxTransport {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::chrono::milliseconds default_resend{50};
    // The design's interval; hull fences after three missed.
    static constexpr std::chrono::milliseconds default_heartbeat{5000};

    // `link` outlives the transport. `clock` stands in for the steady clock
    // in tests.
    EthernetMailbox(FrameLink& link, std::uint32_t epoch, HostSlotHandler on_host_slot,
                    std::chrono::milliseconds resend = default_resend,
                    std::function<Clock::time_point()> clock = {});

    // MailboxTransport.
    [[nodiscard]] auto post_command(const mailbox::Slot& slot, std::uint32_t doorbell)
        -> bool override;
    auto reset() -> void override;

    // A new host boot: frames are numbered with its epoch from now on, and
    // nothing of the previous boot is pending.
    auto set_epoch(std::uint32_t epoch) -> void;
    // helm restarted in place under a running hull (bluefield2-control-
    // card task 12): the epoch of the boot it resumed, whose hull goes on
    // numbering its responses and events from where it was and sends no
    // new hello. The first response and the first event are taken
    // whatever their number, and counted from there.
    auto resume_epoch(std::uint32_t epoch) -> void;
    // The content this boot's hull-init asks for before it knows the
    // epoch (provision_request; mailbox_frame.hpp): the provisioning frame
    // and, for a version 4 frame, the model profile after it, sent in
    // chunks when longer than one answer (host-model-profiles task 7).
    // Empty: none yet, and a request is answered "not yet".
    auto set_provisioning(std::vector<std::byte> content) -> void;
    // kvm (hull-host-agent task 13): while helm has no server ID (the host
    // has not enrolled), a request finds no content is answered
    // "unprovisioned" instead of "not yet", so hull goes on with server ID
    // 0 and asks again later. Content set later is answered as usual.
    auto set_unprovisioned(bool unprovisioned) -> void;
    // True once a provision_request arrived while there was no content
    // (and helm was not unprovisioned), since the last call: on `kvm` the
    // first one of a helm guest's life is what makes helm begin this
    // host boot (helm/kvm_provisioning.hpp). Cleared by the call.
    [[nodiscard]] auto take_provision_asked() -> bool;

    // Handles every frame waiting on the link.
    auto pump() -> void;
    // Resends the pending command if it has gone unacknowledged too long,
    // and sends a heartbeat when one is due.
    auto tick() -> void;

    // Sends a heartbeat at every `interval` from the next tick() on.
    auto enable_heartbeat(std::chrono::milliseconds interval = default_heartbeat) -> void;
    // kvm: hull picks the epoch, one per promotion of this guest, and
    // says it in the hello on each new connection; helm takes it from
    // there instead of from a provisioning frame it wrote itself. The
    // link is a vsock stream only hull's end can reach.
    auto follow_hello_epoch() -> void;

    [[nodiscard]] auto fd() const noexcept -> int { return _link->fd(); }
    [[nodiscard]] auto stats() const -> EthernetMailboxStats;

private:
    struct Pending {
        mailbox::Slot slot{};
        std::uint32_t doorbell{0};
        Clock::time_point sent{};
    };
    struct Delivery {
        HostSlotKind kind{HostSlotKind::response};
        mailbox::Slot slot{};
    };

    // One frame; returns a slot to hand on, if any. Called with the lock.
    auto handle_locked(const mailbox_frame::Frame& f) -> std::optional<Delivery>;
    auto send_locked(const mailbox_frame::Frame& f) -> bool;
    auto ack_locked(mailbox_frame::FrameKind kind, std::uint32_t doorbell) -> void;
    auto restart_locked() -> void;
    [[nodiscard]] auto now() const -> Clock::time_point;

    FrameLink* _link;
    HostSlotHandler _on_host_slot;
    std::chrono::milliseconds _resend;
    std::function<Clock::time_point()> _clock;

    mutable std::mutex _mutex;
    std::uint32_t _epoch;
    std::optional<Pending> _pending;
    std::vector<std::byte> _provisioning;
    bool _unprovisioned{false};
    bool _provision_asked{false};
    std::uint32_t _responses_seen{0};  // the last response number handed on
    std::uint32_t _events_seen{0};
    // resume_epoch(): the next response or event sets its count.
    bool _responses_unknown{false};
    bool _events_unknown{false};
    std::optional<std::chrono::milliseconds> _heartbeat;
    std::optional<Clock::time_point> _last_heartbeat;
    std::uint32_t _heartbeat_count{0};
    bool _follow_hello{false};
    EthernetMailboxStats _stats;
};

}  // namespace ak::helm
