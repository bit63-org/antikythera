// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// helm's control mailbox split from how it reaches the host
// (.kiro/specs/dpu-profiles/ task 2, Requirements 1.2 and 1.4).
//
// Mailbox is the part every profile shares: the HostPort the CommandRouter
// posts through, the command doorbell it advances once per command, and
// the slots hull rings for, handed on to helm's loop. A MailboxTransport
// moves those slots and doorbells:
//
//   Bar0Transport    the BAR0 register file (mailbox_device.hpp), served
//                    over vfio-user in harbor and by the board on the
//                    backplane and on BlueField-3
//   EthernetMailbox  frames on the host port's representor (BlueField-2;
//                    task 3)
//
// The message formats above (helm/mailbox.hpp) are the same on every
// transport (Requirement 1.4).
//
// Thread safety: post_command(), reset() and host_slot() may be called
// from different threads (helm's loop and the transport's). Mailbox holds
// its lock while it calls into the transport, never the other way round,
// and calls the host-slot handler without it.

#include <cstdint>
#include <functional>
#include <mutex>
#include <utility>

#include "helm/command_router.hpp"
#include "helm/mailbox.hpp"

namespace ak::helm {

// Which slot the host rang for.
enum class HostSlotKind : std::uint8_t {
    response,  // RSP_SLOT, after RSP_DOORBELL
    event,     // EVT_SLOT, after EVT_DOORBELL
};

// A slot the host wrote and rang for. Runs on the transport's thread.
using HostSlotHandler = std::function<void(HostSlotKind, const mailbox::Slot&)>;

class MailboxTransport {
public:
    MailboxTransport() = default;
    MailboxTransport(const MailboxTransport&) = delete;
    auto operator=(const MailboxTransport&) -> MailboxTransport& = delete;
    MailboxTransport(MailboxTransport&&) = delete;
    auto operator=(MailboxTransport&&) -> MailboxTransport& = delete;
    virtual ~MailboxTransport() = default;

    // Makes `slot` the command slot with `doorbell` as the command
    // doorbell, and tells the host. Atomic for the host: on false (the
    // host could not be told) nothing it can see has changed, because a
    // command the router believes failed must never reach it (helm
    // Requirement 1.3).
    [[nodiscard]] virtual auto post_command(const mailbox::Slot& slot, std::uint32_t doorbell)
        -> bool = 0;
    // Back to the state after a function or link reset: every slot and
    // doorbell zero.
    virtual auto reset() -> void = 0;
};

struct MailboxStats {
    std::uint64_t commands_posted{0};
    std::uint64_t commands_unposted{0};  // the transport could not tell the host
    std::uint64_t responses{0};          // RSP_DOORBELL rings
    std::uint64_t events{0};             // EVT_DOORBELL rings
};

class Mailbox final : public HostPort {
public:
    // `transport` outlives the mailbox; set it before the first post.
    explicit Mailbox(HostSlotHandler on_host_slot) : _on_host_slot{std::move(on_host_slot)} {}

    auto set_transport(MailboxTransport& transport) -> void {
        const std::scoped_lock lock{_mutex};
        _transport = &transport;
    }

    // HostPort: the next doorbell value with `slot`, through the transport.
    auto post_command(const mailbox::Slot& slot) -> bool override {
        const std::scoped_lock lock{_mutex};
        const std::uint32_t next = _doorbell + 1;  // wraps; the host compares for change
        if (_transport == nullptr || !_transport->post_command(slot, next)) {
            ++_stats.commands_unposted;
            return false;
        }
        _doorbell = next;
        ++_stats.commands_posted;
        return true;
    }

    // The transport saw the host ring for a slot.
    auto host_slot(HostSlotKind kind, const mailbox::Slot& slot) -> void {
        {
            const std::scoped_lock lock{_mutex};
            ++(kind == HostSlotKind::response ? _stats.responses : _stats.events);
        }
        if (_on_host_slot) {
            _on_host_slot(kind, slot);
        }
    }

    // helm restarted in place (bluefield2-control-card task 12): the
    // host's agent still holds the last doorbell the earlier helm rang and
    // takes a command only when the value changes, so a new helm counting
    // from zero could ring the value it last saw. Start from `last`
    // instead (a random one: the earlier helm's count is gone).
    auto continue_doorbell(std::uint32_t last) -> void {
        const std::scoped_lock lock{_mutex};
        _doorbell = last;
    }

    // A function or link reset: the doorbell and the transport's slots
    // start again from zero.
    auto reset() -> void {
        const std::scoped_lock lock{_mutex};
        _doorbell = 0;
        if (_transport != nullptr) {
            _transport->reset();
        }
    }

    [[nodiscard]] auto stats() const -> MailboxStats {
        const std::scoped_lock lock{_mutex};
        return _stats;
    }

private:
    HostSlotHandler _on_host_slot;
    mutable std::mutex _mutex;
    MailboxTransport* _transport{nullptr};
    std::uint32_t _doorbell{0};
    MailboxStats _stats;
};

}  // namespace ak::helm
