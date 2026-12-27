// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay_host.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

namespace ak::hull {

namespace fs = std::filesystem;
namespace sr = storage_relay;
using Clock = std::chrono::steady_clock;

namespace {

auto unix_address(const fs::path& path) -> std::expected<sockaddr_un, int> {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const auto& s = path.native();
    if (s.empty() || s.size() >= sizeof(addr.sun_path)) {
        return std::unexpected(ENAMETOOLONG);
    }
    std::memcpy(addr.sun_path, s.data(), s.size());
    return addr;
}

auto remaining(Clock::time_point deadline) -> int {
    const auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return left <= 0 ? 0 : static_cast<int>(left);
}

// Waits for `events` on `fd` until `deadline`: true when ready.
auto wait_for(int fd, short events, Clock::time_point deadline) -> std::expected<bool, int> {
    for (;;) {
        pollfd p{.fd = fd, .events = events, .revents = 0};
        const int n = ::poll(&p, 1, remaining(deadline));
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            return std::unexpected(errno);
        }
        return n == 1;
    }
}

auto fail(VsockConnectError e, int err = 0) -> std::unexpected<VsockConnectFailure> {
    return std::unexpected(VsockConnectFailure{.error = e, .sys_errno = err});
}

}  // namespace

auto to_string(VsockConnectError e) noexcept -> const char* {
    switch (e) {
        case VsockConnectError::socket:
            return "cannot reach the VM's vsock socket";
        case VsockConnectError::io:
            return "vsock CONNECT failed";
        case VsockConnectError::timeout:
            return "no vsock CONNECT answer";
        case VsockConnectError::refused:
            return "vsock port refused";
    }
    return "unknown";
}

auto hybrid_vsock_connect(const fs::path& vsock_socket, std::uint32_t port,
                          std::chrono::milliseconds timeout)
    -> std::expected<Fd, VsockConnectFailure> {
    const auto deadline = Clock::now() + timeout;
    const auto addr = unix_address(vsock_socket);
    if (!addr) {
        return fail(VsockConnectError::socket, addr.error());
    }
    Fd fd{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    if (fd.get() < 0 ||
        ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&*addr), sizeof(*addr)) != 0) {
        return fail(VsockConnectError::socket, errno);
    }
    const auto line = "CONNECT " + std::to_string(port) + "\n";
    if (::send(fd.get(), line.data(), line.size(), MSG_NOSIGNAL) !=
        static_cast<ssize_t>(line.size())) {
        return fail(VsockConnectError::io, errno);
    }
    // Read the answer a byte at a time, so nothing of the stream after
    // its newline is taken.
    std::string reply;
    while (reply.size() < max_hybrid_vsock_reply) {
        const auto ready = wait_for(fd.get(), POLLIN, deadline);
        if (!ready) {
            return fail(VsockConnectError::io, ready.error());
        }
        if (!*ready) {
            return fail(VsockConnectError::timeout);
        }
        char c = 0;
        const auto n = ::recv(fd.get(), &c, 1, 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            // Cloud Hypervisor closes the socket when nothing listens.
            return fail(n == 0 ? VsockConnectError::refused : VsockConnectError::io,
                        n == 0 ? 0 : errno);
        }
        if (c == '\n') {
            if (!reply.starts_with("OK ")) {
                return fail(VsockConnectError::refused);
            }
            const int flags = ::fcntl(fd.get(), F_GETFL);
            if (flags < 0 || ::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK) != 0) {
                return fail(VsockConnectError::io, errno);
            }
            return fd;
        }
        reply.push_back(c);
    }
    return fail(VsockConnectError::refused);
}

auto hybrid_vsock_port_path(const fs::path& vsock_socket, std::uint32_t port) -> fs::path {
    return fs::path{vsock_socket.native() + "_" + std::to_string(port)};
}

auto listen_unix(const fs::path& path, int type) -> std::expected<Fd, int> {
    const auto addr = unix_address(path);
    if (!addr) {
        return std::unexpected(addr.error());
    }
    Fd fd{::socket(AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (fd.get() < 0) {
        return std::unexpected(errno);
    }
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            return std::unexpected(EEXIST);
        }
        static_cast<void>(::unlink(path.c_str()));
    }
    if (::bind(fd.get(), reinterpret_cast<const sockaddr*>(&*addr), sizeof(*addr)) != 0 ||
        ::chmod(path.c_str(), 0600) != 0 || ::listen(fd.get(), 8) != 0) {
        const int err = errno;
        static_cast<void>(::unlink(path.c_str()));
        return std::unexpected(err);
    }
    return fd;
}

auto hybrid_vsock_listen(const fs::path& vsock_socket, std::uint32_t port)
    -> std::expected<Fd, int> {
    return listen_unix(hybrid_vsock_port_path(vsock_socket, port), SOCK_STREAM);
}

auto relay_window_table(std::span<const MemoryZone> zones, std::span<const std::uint32_t> ids)
    -> std::expected<sr::WindowTable, int> {
    if (zones.size() != ids.size()) {
        return std::unexpected(EINVAL);
    }
    std::vector<sr::Window> windows;
    for (std::size_t i = 0; i < zones.size(); ++i) {
        struct stat st{};
        if (::stat(zones[i].file.c_str(), &st) != 0) {
            return std::unexpected(errno);
        }
        windows.push_back(sr::Window{.file = {.dev = static_cast<std::uint64_t>(st.st_dev),
                                              .ino = static_cast<std::uint64_t>(st.st_ino)},
                                     .size = zones[i].size,
                                     .window = ids[i]});
    }
    auto table = sr::WindowTable::make(std::move(windows));
    if (!table) {
        return std::unexpected(EINVAL);
    }
    return std::move(*table);
}

StorageRelayHost::StorageRelayHost(Fd control) : _control{std::move(control)} {}

auto StorageRelayHost::accept_relay(int listener, std::chrono::milliseconds timeout)
    -> std::expected<StorageRelayHost, int> {
    const auto deadline = Clock::now() + timeout;
    for (;;) {
        Fd fd{::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK)};
        if (fd.get() >= 0) {
            return StorageRelayHost{std::move(fd)};
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return std::unexpected(errno);
        }
        const auto ready = wait_for(listener, POLLIN, deadline);
        if (!ready) {
            return std::unexpected(ready.error());
        }
        if (!*ready) {
            return std::unexpected(ETIMEDOUT);
        }
    }
}

auto StorageRelayHost::send(const sr::ControlFrame& frame, std::span<const int> fds)
    -> std::expected<void, int> {
    auto bytes = sr::encode_control(frame);
    iovec iov{.iov_base = bytes.data(), .iov_len = bytes.size()};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int) * sr::max_control_fds)> control{};
    if (!fds.empty()) {
        if (fds.size() > sr::max_control_fds) {
            return std::unexpected(EINVAL);
        }
        msg.msg_control = control.data();
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * fds.size());
        cmsghdr* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int) * fds.size());
        std::memcpy(CMSG_DATA(c), fds.data(), sizeof(int) * fds.size());
    }
    for (;;) {
        // The relay reads its control channel first in every loop pass,
        // and frames are small: a full buffer means it is stuck.
        const auto n = ::sendmsg(_control.get(), &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            return std::unexpected(errno);
        }
        return {};
    }
}

auto StorageRelayHost::add_controller(std::uint32_t controller, const fs::path& tenant_socket,
                                      int doorbell, std::uint64_t doorbell_size,
                                      const sr::WindowTable& windows, bool direct)
    -> std::expected<void, int> {
    auto listener = listen_unix(tenant_socket, SOCK_STREAM);
    if (!listener) {
        return std::unexpected(listener.error());
    }
    const std::array fds{listener->get(), doorbell};
    auto sent = send({.type = sr::ControlType::add_controller,
                      .controller = controller,
                      .doorbell_size = doorbell_size,
                      .direct = direct,
                      .windows = windows,
                      .fault = {}},
                     fds);
    if (!sent) {
        static_cast<void>(::unlink(tenant_socket.c_str()));
    }
    return sent;
}

auto StorageRelayHost::remove_controller(std::uint32_t controller) -> std::expected<void, int> {
    return send({.type = sr::ControlType::remove_controller, .controller = controller}, {});
}

auto StorageRelayHost::storage_up(std::uint32_t controller, int stream)
    -> std::expected<void, int> {
    const std::array fds{stream};
    return send({.type = sr::ControlType::storage_up, .controller = controller}, fds);
}

auto StorageRelayHost::storage_down(std::uint32_t controller) -> std::expected<void, int> {
    return send({.type = sr::ControlType::storage_down, .controller = controller}, {});
}

auto StorageRelayHost::notify_listener(int listener) -> std::expected<void, int> {
    const std::array fds{listener};
    return send({.type = sr::ControlType::notify_listener, .controller = 0}, fds);
}

auto StorageRelayHost::irqs_wired(std::uint32_t controller, std::uint32_t generation, bool ok)
    -> std::expected<void, int> {
    return send({.type = sr::ControlType::irqs_wired,
                 .controller = controller,
                 .generation = generation,
                 .ok = ok},
                {});
}

auto StorageRelayHost::poll(std::vector<RelayReport>& out) -> bool {
    for (;;) {
        std::array<std::byte, sr::max_control_frame> buf{};
        iovec iov{.iov_base = buf.data(), .iov_len = buf.size()};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int) * sr::max_report_fds)> control{};
        msg.msg_control = control.data();
        msg.msg_controllen = control.size();
        const auto n = ::recvmsg(_control.get(), &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true;
        }
        if (n <= 0) {
            return false;
        }
        // Only irq_wire carries fds; they are owned here at once, so a
        // frame refused below closes them.
        std::vector<Fd> fds;
        for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                const auto count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                for (std::size_t i = 0; i < count; ++i) {
                    int fd = -1;
                    std::memcpy(&fd, CMSG_DATA(c) + (i * sizeof(int)), sizeof(int));
                    fds.emplace_back(fd);
                }
            }
        }
        if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
            return false;
        }
        const auto frame =
            sr::decode_control(std::span{buf}.first(static_cast<std::size_t>(n)), fds.size());
        if (!frame || (frame->type != sr::ControlType::fault &&
                       frame->type != sr::ControlType::tenant_closed &&
                       frame->type != sr::ControlType::storage_lost &&
                       frame->type != sr::ControlType::irq_wire)) {
            return false;
        }
        out.push_back(RelayReport{.type = frame->type,
                                  .controller = frame->controller,
                                  .fault = frame->fault,
                                  .generation = frame->generation,
                                  .start = frame->start,
                                  .fds = std::move(fds)});
    }
}

}  // namespace ak::hull
