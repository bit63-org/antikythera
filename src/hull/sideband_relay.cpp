// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/sideband_relay.hpp"

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <vector>

namespace ak::hull {

auto SidebandRelay::connect(std::unique_ptr<helm::VsockLink> guest,
                            const std::filesystem::path& board_socket, std::size_t max_packet)
    -> std::expected<std::unique_ptr<SidebandRelay>, int> {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const auto& native = board_socket.native();
    if (native.size() >= sizeof(addr.sun_path)) {
        return std::unexpected(ENAMETOOLONG);
    }
    std::memcpy(addr.sun_path, native.c_str(), native.size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return std::unexpected(errno);
    }
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        const int err = errno;
        ::close(fd);
        return std::unexpected(err);
    }
    return std::make_unique<SidebandRelay>(std::move(guest), fd, max_packet);
}

SidebandRelay::SidebandRelay(std::unique_ptr<helm::VsockLink> guest, int board_fd,
                             std::size_t max_packet)
    : _guest{std::move(guest)}, _board{board_fd}, _max{max_packet} {
    const int flags = ::fcntl(_board, F_GETFL);
    if (flags >= 0) {
        (void)::fcntl(_board, F_SETFL, flags | O_NONBLOCK);
    }
}

SidebandRelay::SidebandRelay(std::unique_ptr<helm::VsockLink> guest,
                             std::unique_ptr<helm::VsockLink> peer, std::size_t max_packet)
    : _guest{std::move(guest)}, _peer{std::move(peer)}, _max{max_packet} {}

SidebandRelay::~SidebandRelay() {
    if (_board >= 0) {
        ::close(_board);
    }
}

// One packet to the board side. False once that side is gone; a full
// queue drops the packet (MCTP retries) and is not an end.
auto SidebandRelay::to_board(std::span<const std::byte> packet) -> bool {
    if (_peer) {
        if (!_peer->send(packet)) {
            if (_peer->closed()) {
                return false;
            }
            ++_stats.dropped;
            return true;
        }
        ++_stats.to_board;
        return true;
    }
    const auto sent = ::send(_board, packet.data(), packet.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
    if (sent != static_cast<ssize_t>(packet.size())) {
        // A seqpacket send is all or nothing: short means it failed.
        if (sent >= 0 || errno != EAGAIN) {
            return false;
        }
        ++_stats.dropped;  // the board's queue is full; MCTP retries
        return true;
    }
    ++_stats.to_board;
    return true;
}

// Every packet the peer link has, to the guest. False once the peer
// closed or sent one past the bound.
auto SidebandRelay::from_peer(std::span<std::byte> buf) -> bool {
    for (;;) {
        const auto n = _peer->receive(buf);
        if (!n) {
            break;
        }
        if (*n > _max) {
            return false;
        }
        if (!_guest->send(buf.first(*n))) {
            ++_stats.dropped;
            continue;
        }
        ++_stats.to_guest;
    }
    return !_peer->closed() && !_peer->bad_length();
}

auto SidebandRelay::pump() -> bool {
    if (_done) {
        return false;
    }
    std::vector<std::byte> buf(_max + 1);
    // Guest to board: one frame, one packet.
    for (;;) {
        const auto n = _guest->receive(buf);
        if (!n) {
            break;
        }
        if (*n > _max || !to_board(std::span{buf}.first(*n))) {
            _done = true;
            return false;
        }
    }
    if (_guest->closed() || _guest->bad_length()) {
        _done = true;
        return false;
    }
    if (_peer) {
        if (!from_peer(buf)) {
            _done = true;
            return false;
        }
        return true;
    }
    // Board to guest. MSG_TRUNC reports a packet's full length, so one
    // larger than the bound is seen as such rather than cut.
    for (;;) {
        const auto n = ::recv(_board, buf.data(), buf.size(), MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0) {
            if (errno == EAGAIN || errno == EINTR) {
                break;
            }
            _done = true;
            return false;
        }
        const auto len = static_cast<std::size_t>(n);
        if (len == 0 || len > _max) {  // 0: the board closed its end
            _done = true;
            return false;
        }
        if (!_guest->send(std::span{buf}.first(len))) {
            ++_stats.dropped;
            continue;
        }
        ++_stats.to_guest;
    }
    return true;
}

}  // namespace ak::hull
