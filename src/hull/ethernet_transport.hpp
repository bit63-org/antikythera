// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EthernetTransport: hull's MailboxTransport for a BlueField-2, mailbox
// frames (helm/mailbox_frame.hpp) on the host-facing function
// (.kiro/specs/dpu-profiles/ Requirement 2, task 3). The FrameLink under
// it is hull's userspace virtio-net driver or, as the fallback, an
// AF_PACKET socket on the ConnectX host port.
//
// attach() throws away whatever the link already holds and sends hello.
// Until helm acknowledges the hello no command is taken, so a command
// helm posted to an earlier agent is never acted on by this one (the BAR0
// rule; helm's EthernetMailbox drops it on hello). The hello is resent on
// poll() until it is acknowledged.
//
// Commands: a command frame with a doorbell other than the last one taken
// becomes the command slot and doorbell MailboxClient reads; every command
// frame is acknowledged, so helm stops resending. Only frames of the
// mailbox ethertype reach the link at all, and anything that does not
// decode, or carries another epoch, is dropped and counted
// (Requirement 2.3). Commands are still verified against the controller's
// signature above this transport (Requirement 2.5).
//
// Responses and events: each kind is numbered from 1 and kept until helm
// acknowledges its number; poll() resends every unacknowledged one of a
// kind, oldest first, once the oldest has waited the resend interval.
// helm takes them only in order. At most `max_unacked` of each kind wait;
// beyond that the oldest is dropped and counted (helm's router times out
// a lost response as it would on BAR0).
//
// MailboxClient calls command_doorbell() on every service(), which polls
// the link first (except the baseline read right after attach), so the
// agent only has to call service() when fd() is readable and on a timer
// for resends.
//
// Provisioning on `kvm` (.kiro/specs/hull-host-agent/ task 13c): the
// agent asks the active helm guest for this boot's frame on the same
// link, with send_provision_request(); helm's provision answers, which
// carry epoch 0 like the requests, are kept for take_provision_answers()
// (at most max_provision_answers; older ones are dropped) whatever the
// transport's epoch. hull-init's own requests (an HTTP-booted card host)
// are made before the agent, on a link of its own.
//
// Storage VMs on a BlueField-2 host (storage-vm-nvme Requirement 19.3):
// helm's sideband frames to them share this link, same ethertype, another
// magic. poll() hands each such frame to the sideband sink, unread, and
// send_sideband() puts one on the link; hull holds no session key, so it
// can only pass them on or drop them (HostPortSidebands).
//
// Not thread-safe: the agent's loop owns it.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <span>
#include <vector>

#include "helm/frame_link.hpp"
#include "helm/mailbox.hpp"
#include "helm/mailbox_frame.hpp"
#include "hull/mailbox_transport.hpp"

namespace ak::hull {

struct EthernetTransportStats {
    std::uint64_t frames_in{0};
    std::uint64_t bad_frames{0};
    std::uint64_t wrong_epoch{0};
    std::uint64_t unexpected{0};       // a kind hull does not receive
    std::uint64_t before_hello{0};     // a command before helm acknowledged hello
    std::uint64_t commands{0};         // new command doorbells taken
    std::uint64_t heartbeats{0};       // from helm on `kvm`, this boot's epoch
    std::uint64_t resends{0};          // responses, events and hellos sent again
    std::uint64_t dropped_unacked{0};  // pushed out of a full queue
    std::uint64_t send_failures{0};
    std::uint64_t provision_answers{0};  // provision frames kept for the agent
    std::uint64_t sideband_frames{0};    // helm's sideband frames handed to the sink
};

class EthernetTransport final : public MailboxTransport {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::chrono::milliseconds default_resend{50};
    static constexpr std::size_t max_unacked = 32;
    static constexpr std::size_t max_provision_answers = 64;

    // `link` outlives the transport. `epoch` is the boot epoch from the
    // provisioning frame (its low 32 bits travel in each frame).
    EthernetTransport(helm::FrameLink& link, std::uint64_t epoch,
                      std::chrono::milliseconds resend = default_resend,
                      std::function<Clock::time_point()> clock = {});

    // MailboxTransport.
    [[nodiscard]] auto attach() -> std::expected<void, AttachError> override;
    [[nodiscard]] auto command_doorbell() -> std::uint32_t override;
    [[nodiscard]] auto read_command() -> helm::mailbox::Slot override { return _command; }
    auto send(HullSlot which, const helm::mailbox::Slot& slot) -> void override;

    // Handles every frame waiting and resends what is due.
    auto poll() -> void;

    // Where helm's sideband frames go (none: they are dropped and counted
    // as bad frames, as before storage VMs). Called from poll().
    using SidebandSink = std::function<void(std::span<const std::byte>)>;
    auto set_sideband_sink(SidebandSink sink) -> void { _sideband_sink = std::move(sink); }
    // One sideband frame to helm, as it came from a storage VM.
    auto send_sideband(std::span<const std::byte> frame) -> bool { return _link->send(frame); }

    // Asks helm for chunk `chunk` of this boot's provisioning content, as
    // request `number` (helm's answer repeats it).
    auto send_provision_request(std::uint16_t chunk, std::uint32_t number) -> void;
    // helm's provision answers since the last call, oldest first.
    [[nodiscard]] auto take_provision_answers() -> std::vector<helm::mailbox_frame::Frame>;

    [[nodiscard]] auto fd() const noexcept -> int { return _link->fd(); }
    [[nodiscard]] auto hello_acknowledged() const noexcept -> bool { return _hello_acked; }
    // When helm's last heartbeat arrived, and its number (helm-kvm-guests
    // Requirement 10.3); nullopt before the first. hull's helm supervisor
    // fences the active guest once three intervals pass without one.
    [[nodiscard]] auto last_heartbeat() const noexcept -> std::optional<Clock::time_point> {
        return _last_heartbeat;
    }
    [[nodiscard]] auto heartbeat_number() const noexcept -> std::uint32_t { return _heartbeat; }
    [[nodiscard]] auto stats() const noexcept -> const EthernetTransportStats& { return _stats; }

private:
    struct Unacked {
        std::uint32_t number{0};
        helm::mailbox::Slot slot{};
    };
    struct Outbox {
        std::deque<Unacked> waiting;
        std::uint32_t last_number{0};
        Clock::time_point oldest_sent{};
    };

    auto handle(const helm::mailbox_frame::Frame& f) -> void;
    auto send_frame(const helm::mailbox_frame::Frame& f) -> void;
    auto send_hello() -> void;
    auto outbox(helm::mailbox_frame::FrameKind kind) -> Outbox&;
    auto resend(helm::mailbox_frame::FrameKind kind, Outbox& box, Clock::time_point t) -> void;
    [[nodiscard]] auto now() const -> Clock::time_point;

    helm::FrameLink* _link;
    SidebandSink _sideband_sink;
    std::uint32_t _epoch;
    std::chrono::milliseconds _resend;
    std::function<Clock::time_point()> _clock;

    bool _hello_acked{false};
    bool _baseline_pending{false};  // the next command_doorbell() is the baseline
    Clock::time_point _hello_sent{};
    std::uint32_t _doorbell{0};
    helm::mailbox::Slot _command{};
    Outbox _responses;
    Outbox _events;
    std::optional<Clock::time_point> _last_heartbeat;
    std::uint32_t _heartbeat{0};
    std::deque<helm::mailbox_frame::Frame> _provision_answers;
    EthernetTransportStats _stats;
};

}  // namespace ak::hull
