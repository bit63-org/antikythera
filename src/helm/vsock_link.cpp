// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/vsock_link.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>  // before linux/vm_sockets.h, which needs sockaddr
#include <sys/un.h>
#include <unistd.h>

#include <linux/vm_sockets.h>

namespace ak::helm {

namespace {

// Reads up to this much per call; a mailbox frame is far smaller.
constexpr std::size_t read_chunk = 4096;
// Compacts the deframer's buffer once this much of it has been consumed.
constexpr std::size_t compact_after = 4096;

auto set_nonblocking(int fd) -> bool {
    const int flags = ::fcntl(fd, F_GETFL);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

auto unix_address(const std::string& path) -> std::optional<sockaddr_un> {
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof(a.sun_path)) {
        return std::nullopt;
    }
    std::ranges::copy(path, std::begin(a.sun_path));
    return a;
}

}  // namespace

auto StreamDeframer::feed(std::span<const std::byte> bytes) -> void {
    if (_broken) {
        return;
    }
    if (_head >= compact_after) {
        _in.erase(_in.begin(), _in.begin() + static_cast<std::ptrdiff_t>(_head));
        _head = 0;
    }
    _in.insert(_in.end(), bytes.begin(), bytes.end());
}

auto StreamDeframer::next() -> std::optional<std::vector<std::byte>> {
    if (_broken || buffered() < vsock_length_size) {
        return std::nullopt;
    }
    const auto len = static_cast<std::size_t>(std::to_integer<unsigned>(_in[_head])) |
                     (static_cast<std::size_t>(std::to_integer<unsigned>(_in[_head + 1])) << 8U);
    // The length is checked before the body is waited for.
    if (len == 0 || len > _max) {
        _broken = true;
        _in.clear();
        _head = 0;
        return std::nullopt;
    }
    if (buffered() < vsock_length_size + len) {
        return std::nullopt;
    }
    const auto body = _in.begin() + static_cast<std::ptrdiff_t>(_head + vsock_length_size);
    std::vector<std::byte> out{body, body + static_cast<std::ptrdiff_t>(len)};
    _head += vsock_length_size + len;
    if (_head == _in.size()) {
        _in.clear();
        _head = 0;
    }
    return out;
}

auto vsock_frame(std::span<const std::byte> payload, std::size_t max_payload)
    -> std::vector<std::byte> {
    if (payload.empty() || payload.size() > max_payload || payload.size() > 0xFFFF) {
        return {};
    }
    std::vector<std::byte> out;
    out.reserve(vsock_length_size + payload.size());
    out.push_back(static_cast<std::byte>(payload.size() & 0xFFU));
    out.push_back(static_cast<std::byte>((payload.size() >> 8U) & 0xFFU));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

auto to_string(const VsockLinkError& e) -> std::string {
    return e.step + ": " + std::strerror(e.error);
}

auto VsockLink::connect_vsock(std::uint32_t cid, std::uint32_t port, std::size_t max_payload)
    -> std::expected<std::unique_ptr<VsockLink>, VsockLinkError> {
    const int fd = ::socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return std::unexpected(VsockLinkError{.step = "socket AF_VSOCK", .error = errno});
    }
    sockaddr_vm addr{};
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = cid;
    addr.svm_port = port;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        const int err = errno;
        ::close(fd);
        return std::unexpected(VsockLinkError{.step = "connect vsock", .error = err});
    }
    return adopt(fd, max_payload);
}

auto VsockLink::connect_unix(const std::string& path, std::size_t max_payload)
    -> std::expected<std::unique_ptr<VsockLink>, VsockLinkError> {
    const auto addr = unix_address(path);
    if (!addr) {
        return std::unexpected(VsockLinkError{.step = "socket path " + path, .error = EINVAL});
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return std::unexpected(VsockLinkError{.step = "socket AF_UNIX", .error = errno});
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&*addr), sizeof(*addr)) != 0) {
        const int err = errno;
        ::close(fd);
        return std::unexpected(VsockLinkError{.step = "connect " + path, .error = err});
    }
    return adopt(fd, max_payload);
}

auto VsockLink::adopt(int fd, std::size_t max_payload)
    -> std::expected<std::unique_ptr<VsockLink>, VsockLinkError> {
    if (fd < 0 || !set_nonblocking(fd)) {
        const int err = fd < 0 ? EBADF : errno;
        if (fd >= 0) {
            ::close(fd);
        }
        return std::unexpected(VsockLinkError{.step = "fcntl O_NONBLOCK", .error = err});
    }
    return std::unique_ptr<VsockLink>{new VsockLink{fd, max_payload}};
}

VsockLink::~VsockLink() {
    if (_fd >= 0) {
        ::close(_fd);
    }
}

auto VsockLink::close_link() -> void {
    _closed = true;
    _out.clear();
}

auto VsockLink::flush() -> void {
    while (!_closed && !_out.empty()) {
        const auto n = ::send(_fd, _out.data(), _out.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                close_link();
            }
            return;
        }
        _out.erase(_out.begin(), _out.begin() + n);
    }
}

auto VsockLink::fill() -> void {
    std::array<std::byte, read_chunk> buf{};
    while (!_closed) {
        const auto n = ::recv(_fd, buf.data(), buf.size(), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                close_link();
            }
            return;
        }
        if (n == 0) {
            close_link();  // the peer hung up
            return;
        }
        _deframer.feed(std::span{buf}.first(static_cast<std::size_t>(n)));
        if (static_cast<std::size_t>(n) < buf.size()) {
            return;
        }
    }
}

auto VsockLink::send(std::span<const std::byte> payload) -> bool {
    flush();
    const auto framed = vsock_frame(payload, _deframer.max_payload());
    if (_closed || framed.empty() || _out.size() + framed.size() > default_max_unsent) {
        ++_stats.send_refused;
        return false;
    }
    _out.insert(_out.end(), framed.begin(), framed.end());
    ++_stats.frames_out;
    flush();
    return !_closed;
}

auto VsockLink::receive(std::span<std::byte> buffer) -> std::optional<std::size_t> {
    flush();
    // Whole payloads already buffered are handed out before reading more,
    // so a peer that hangs up right after a frame still delivers it.
    auto payload = _deframer.next();
    if (!payload) {
        fill();
        payload = _deframer.next();
        if (_deframer.broken()) {
            close_link();
        }
    }
    if (!payload) {
        return std::nullopt;
    }
    ++_stats.frames_in;
    std::ranges::copy(std::span{*payload}.first(std::min(payload->size(), buffer.size())),
                      buffer.begin());
    return payload->size();
}

auto VsockListener::listen(const std::string& path, std::size_t max_payload)
    -> std::expected<std::unique_ptr<VsockListener>, VsockLinkError> {
    const auto addr = unix_address(path);
    if (!addr) {
        return std::unexpected(VsockLinkError{.step = "socket path " + path, .error = EINVAL});
    }
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return std::unexpected(VsockLinkError{.step = "socket AF_UNIX", .error = errno});
    }
    ::unlink(path.c_str());
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&*addr), sizeof(*addr)) != 0 ||
        ::listen(fd, 4) != 0) {
        const int err = errno;
        ::close(fd);
        return std::unexpected(VsockLinkError{.step = "bind " + path, .error = err});
    }
    return std::unique_ptr<VsockListener>{new VsockListener{fd, path, max_payload}};
}

VsockListener::~VsockListener() {
    ::close(_fd);
    ::unlink(_path.c_str());
}

auto VsockListener::accept() -> std::optional<std::unique_ptr<VsockLink>> {
    for (;;) {
        const int fd = ::accept4(_fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::nullopt;
        }
        auto link = VsockLink::adopt(fd, _max);
        if (!link) {
            continue;
        }
        return std::move(*link);
    }
}

}  // namespace ak::helm
