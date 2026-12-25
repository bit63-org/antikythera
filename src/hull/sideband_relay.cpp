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

SidebandRelay::~SidebandRelay() {
    if (_board >= 0) {
        ::close(_board);
    }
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
        if (*n > _max) {
            _done = true;
            return false;
        }
        const auto sent = ::send(_board, buf.data(), *n, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sent != static_cast<ssize_t>(*n)) {
            // A seqpacket send is all or nothing: short means it failed.
            if (sent >= 0 || errno != EAGAIN) {
                _done = true;
                return false;
            }
            ++_stats.dropped;  // the board's queue is full; MCTP retries
            continue;
        }
        ++_stats.to_board;
    }
    if (_guest->closed() || _guest->bad_length()) {
        _done = true;
        return false;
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
