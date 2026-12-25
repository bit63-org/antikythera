// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A software board's sideband to the active helm guest (.kiro/specs/
// helm-kvm-guests/ task 4, Requirement 5.4; design "Mailbox and
// sidebands"). The board listens on a SOCK_SEQPACKET socket, as on
// harbor, and carries SocketBinding packets on it. helm, in its guest,
// reaches the host only by vsock, a byte stream: it connects to the
// board's port (helm_sideband_vsock_port + i), and hull, which listens on
// that port's Unix socket for the active guest only, joins the stream to
// the board's socket. Each packet crosses as one VsockLink frame (a 16-bit
// length, then the packet), so packet boundaries survive the stream.
//
// The relay does not read the packets: helm and the board check them as
// they always do. It bounds them (at most max_packet bytes, mctp's packet
// size by default) and closes on anything larger, as either end would. A
// closed relay is dropped; the board's next connection is a new one, as
// on any helm restart.

#include <cstddef>
#include <expected>
#include <filesystem>
#include <memory>

#include "helm/mctp.hpp"
#include "helm/vsock_link.hpp"

namespace ak::hull {

struct SidebandRelayStats {
    std::uint64_t to_board{0};
    std::uint64_t to_guest{0};
    std::uint64_t dropped{0};  // refused by the guest link's send buffer
};

class SidebandRelay {
public:
    // Connects to the board's sideband (SOCK_SEQPACKET at `board_socket`).
    [[nodiscard]] static auto connect(std::unique_ptr<helm::VsockLink> guest,
                                      const std::filesystem::path& board_socket,
                                      std::size_t max_packet = helm::mctp::max_packet_size)
        -> std::expected<std::unique_ptr<SidebandRelay>, int>;
    // Takes a connected SOCK_SEQPACKET socket (tests: one end of a pair).
    SidebandRelay(std::unique_ptr<helm::VsockLink> guest, int board_fd,
                  std::size_t max_packet = helm::mctp::max_packet_size);
    SidebandRelay(const SidebandRelay&) = delete;
    auto operator=(const SidebandRelay&) -> SidebandRelay& = delete;
    SidebandRelay(SidebandRelay&&) = delete;
    auto operator=(SidebandRelay&&) -> SidebandRelay& = delete;
    ~SidebandRelay();

    // Moves every packet waiting on either side. False once either side
    // closed or broke the bound; the relay is then done.
    auto pump() -> bool;

    [[nodiscard]] auto guest_fd() const noexcept -> int { return _guest->fd(); }
    [[nodiscard]] auto board_fd() const noexcept -> int { return _board; }
    [[nodiscard]] auto stats() const noexcept -> const SidebandRelayStats& { return _stats; }

private:
    std::unique_ptr<helm::VsockLink> _guest;
    int _board{-1};
    std::size_t _max;
    bool _done{false};
    SidebandRelayStats _stats;
};

}  // namespace ak::hull
