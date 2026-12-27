// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The storage VM relay process (.kiro/specs/storage-vm-nvme/ Requirement 3):
// one epoll loop, no threads and no polling core (Requirement 3.6), driving
// a RelaySession per emulated controller. Everything arrives as file
// descriptors over hull's control channel (control.hpp), so the relay can
// run in a jail that allows it no paths but that socket's.
//
// Per controller it accepts one tenant connection (Cloud Hypervisor's
// vfio-user client, fds as SCM_RIGHTS) on the listening socket hull made,
// and talks to the storage VM on the stream hull connected. On the notify
// connections the storage VM opens, it turns each record into a write to
// the tenant's irqfd. Writes are queued and flushed on EPOLLOUT, so a slow
// peer never stalls the others; a peer that stops reading past
// max_queued_bytes is dropped.

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <vector>

#include "hull/storage_relay/control.hpp"
#include "hull/storage_relay/notify.hpp"
#include "hull/storage_relay/relay_session.hpp"

namespace ak::hull::storage_relay {

inline constexpr std::size_t max_queued_bytes = std::size_t{8} << 20;
// The kernel's SCM_MAX_FD: no message can carry more.
inline constexpr std::size_t max_message_fds = 253;

class Relay {
public:
    // Takes ownership of `control_fd`, a connected SOCK_SEQPACKET socket.
    explicit Relay(int control_fd);
    Relay(const Relay&) = delete;
    auto operator=(const Relay&) -> Relay& = delete;
    Relay(Relay&&) = delete;
    auto operator=(Relay&&) -> Relay& = delete;
    ~Relay();

    // Serves until hull closes the control channel.
    auto run() -> void;
    // One wait of at most `timeout_ms` and the events it returned; false
    // once the control channel has closed.
    auto step(int timeout_ms) -> bool;

    [[nodiscard]] auto controller_count() const noexcept -> std::size_t {
        return _controllers.size();
    }
    // For tests: a controller's session, or nullptr.
    [[nodiscard]] auto session(std::uint32_t controller) const -> const RelaySession*;

private:
    struct OutMessage {
        std::vector<std::byte> bytes;
        std::vector<int> fds;  // borrowed; sent with the first byte
        std::size_t sent{0};
    };
    struct Stream {
        Fd fd{};
        std::vector<std::byte> in{};
        std::deque<OutMessage> out{};
        std::size_t queued{0};
        bool want_write{false};
        // fds received, with the stream offset of the chunk they came with
        std::deque<std::pair<std::uint64_t, ReceivedFd>> fds{};
        std::uint64_t consumed{0};  // stream bytes before in[0]
    };
    struct Controller {
        std::uint32_t id{};
        SessionConfig config{};  // doorbell_fd borrowed from `doorbell`
        Fd listen{};
        Fd doorbell{};
        std::unique_ptr<RelaySession> session{};
        Stream tenant{};
        Stream storage{};
    };
    struct NotifyConn {
        Fd fd{};
        NotifyReader reader{};
    };
    enum class Kind : std::uint8_t {
        control,
        listen,
        tenant,
        storage,
        notify_listen,
        notify_conn,
    };

    auto on_control() -> bool;
    auto on_listen(Controller& c) -> void;
    auto on_tenant(Controller& c, std::uint32_t events) -> void;
    auto on_storage(Controller& c, std::uint32_t events) -> void;
    auto on_notify_listen() -> void;
    auto on_notify(int fd) -> void;

    auto add_controller(const ControlFrame& f, std::vector<Fd> fds) -> void;
    auto storage_up(Controller& c, Fd fd) -> void;
    auto drop_tenant(Controller& c, bool report) -> void;
    auto drop_storage(Controller& c, bool report) -> void;
    auto apply(Controller& c, Output out) -> void;
    auto report(ControlType type, std::uint32_t controller, Fault fault = {}) -> void;
    // Offers hull a run of irqfds to wire to the notify device (task 12).
    auto report_wire(std::uint32_t controller, const IrqWire& wire) -> void;

    auto watch(int fd, Kind kind, std::uint32_t id, std::uint32_t events) -> void;
    auto rewatch(int fd, Kind kind, std::uint32_t id, std::uint32_t events) -> void;
    auto unwatch(int fd) -> void;
    auto queue(Stream& s, Kind kind, std::uint32_t id, std::vector<std::byte> bytes,
               std::vector<int> fds) -> bool;
    auto flush(Stream& s, Kind kind, std::uint32_t id) -> bool;

    Fd _epoll;
    Fd _control;
    bool _open{true};
    std::map<std::uint32_t, Controller> _controllers;
    Fd _notify_listen;
    std::map<int, NotifyConn> _notify;
};

}  // namespace ak::hull::storage_relay
