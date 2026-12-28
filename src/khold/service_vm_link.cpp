// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "khold/service_vm_link.hpp"

#include <charconv>
#include <cstddef>
#include <utility>

// sys/socket.h before linux/vm_sockets.h: aarch64's headers need it first.
#include <sys/socket.h>
#include <linux/vm_sockets.h>
#include <unistd.h>

#include "proto/service_vm.hpp"

namespace ak::khold {

namespace {

constexpr std::string_view vsock_prefix = "vsock:";
constexpr std::uint32_t max_vsock_port = 0xFFFF'FFFEU;

}  // namespace

auto parse_sideband(std::string_view value) -> std::expected<SidebandSpec, SidebandSpecError> {
    if (value.empty()) {
        return std::unexpected(SidebandSpecError::empty);
    }
    if (value.starts_with(vsock_prefix)) {
        const std::string digits{value.substr(vsock_prefix.size())};
        std::uint32_t port = 0;
        const char* const end = digits.c_str() + digits.size();
        const auto [ptr, ec] = std::from_chars(digits.c_str(), end, port);
        if (digits.empty() || ec != std::errc{} || ptr != end || port == 0 ||
            port > max_vsock_port) {
            return std::unexpected(SidebandSpecError::bad_port);
        }
        return SidebandSpec{.path = {}, .vsock_port = port};
    }
    if (!value.starts_with('/')) {
        return std::unexpected(SidebandSpecError::not_absolute);
    }
    return SidebandSpec{.path = std::string{value}, .vsock_port = std::nullopt};
}

auto listen_vsock(std::uint32_t port) -> int {
    const int fd = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_vm addr{};
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = port;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(fd, 1) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

auto dial_host_vsock(std::uint32_t port) -> int {
    const int fd = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_vm addr{};
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = proto::service_vm_host_cid;
    addr.svm_port = port;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

Heartbeat::Heartbeat(Dial dial, std::chrono::milliseconds interval)
    : _dial{std::move(dial)}, _interval{interval} {}

Heartbeat::~Heartbeat() {
    if (_fd >= 0) {
        ::close(_fd);
    }
}

auto Heartbeat::tick(Clock::time_point now, bool healthy) -> void {
    if (!_next) {
        _next = now;
    }
    if (now < *_next) {
        return;
    }
    // Catch up without bursts: one beat per due tick, the next one
    // interval after this.
    _next = now + _interval;
    if (!healthy) {
        return;
    }
    if (_fd < 0) {
        ++_stats.dials;
        _fd = _dial ? _dial() : -1;
        if (_fd < 0) {
            ++_stats.failures;
            return;
        }
    }
    const std::byte beat{1};
    if (::send(_fd, &beat, 1, MSG_NOSIGNAL | MSG_DONTWAIT) != 1) {
        ++_stats.failures;
        ::close(_fd);
        _fd = -1;
        return;
    }
    ++_stats.beats;
}

}  // namespace ak::khold
