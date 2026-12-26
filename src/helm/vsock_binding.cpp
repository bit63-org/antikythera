// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/vsock_binding.hpp"

#include "helm/mctp.hpp"

#include <array>
#include <cerrno>
#include <utility>

#include <poll.h>

namespace ak::helm {

auto VsockBinding::connect(std::uint32_t port)
    -> std::expected<std::unique_ptr<VsockBinding>, BindingError> {
    auto link = VsockLink::connect_vsock(vsock_host_cid, port, mctp::max_packet_size);
    if (!link) {
        // Nothing listens until hull has promoted this guest: helm retries
        // the slot on its next check, as for a board not yet up.
        return std::unexpected(BindingError::disconnected);
    }
    return std::make_unique<VsockBinding>(std::move(*link));
}

auto VsockBinding::send(std::span<const std::byte> packet) -> std::expected<void, BindingError> {
    if (packet.size() > mctp::max_packet_size) {
        return std::unexpected(BindingError::oversized);
    }
    if (_link->closed()) {
        return std::unexpected(BindingError::disconnected);
    }
    if (!_link->send(packet)) {
        return std::unexpected(_link->closed() ? BindingError::disconnected
                                               : BindingError::queue_full);
    }
    return {};
}

auto VsockBinding::receive(std::chrono::milliseconds timeout)
    -> std::expected<std::vector<std::byte>, BindingError> {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::array<std::byte, mctp::max_packet_size> buffer{};
    for (;;) {
        if (const auto n = _link->receive(buffer)) {
            if (*n > buffer.size()) {
                return std::unexpected(BindingError::oversized);
            }
            return std::vector<std::byte>(buffer.begin(),
                                          buffer.begin() + static_cast<std::ptrdiff_t>(*n));
        }
        if (_link->closed()) {
            return std::unexpected(BindingError::disconnected);
        }
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0) {
            return std::unexpected(BindingError::timed_out);
        }
        // Unsent bytes are written by the next receive(), so wake for them.
        const short events = static_cast<short>(POLLIN | (_link->unsent() > 0 ? POLLOUT : 0));
        pollfd p{.fd = _link->fd(), .events = events, .revents = 0};
        if (::poll(&p, 1, static_cast<int>(left.count())) < 0 && errno != EINTR) {
            return std::unexpected(BindingError::io);
        }
    }
}

RedialLink::RedialLink(Dial dial, std::chrono::milliseconds retry)
    : _dial{std::move(dial)}, _retry{retry} {
    (void)ensure();
}

auto RedialLink::ensure() -> bool {
    if (connected()) {
        return true;
    }
    const auto now = Clock::now();
    if (_last_dial && now - *_last_dial < _retry) {
        return false;
    }
    _last_dial = now;
    _link.reset();
    auto link = _dial();
    if (!link) {
        ++_stats.dial_failures;
        _last_error = std::move(link.error());
        return false;
    }
    ++_stats.dials;
    _last_error.reset();
    _link = std::move(*link);
    return true;
}

auto RedialLink::send(std::span<const std::byte> payload) -> bool {
    return ensure() && _link->send(payload);
}

auto RedialLink::receive(std::span<std::byte> buffer) -> std::optional<std::size_t> {
    if (!ensure()) {
        return std::nullopt;
    }
    // A frame already read is handed out even if the link closed after it.
    return _link->receive(buffer);
}

auto RedialLink::fd() const noexcept -> int {
    return connected() ? _link->fd() : -1;
}

}  // namespace ak::helm
