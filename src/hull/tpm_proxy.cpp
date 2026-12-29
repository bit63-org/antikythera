// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/tpm_proxy.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cerrno>
#include <cstring>
#include <utility>
#include <vector>

#include "common/wire.hpp"

namespace ak::hull {

namespace {

constexpr std::size_t ctrl_read_chunk = 64;
constexpr std::size_t max_ctrl_pending = 256;
constexpr int write_wait_ms = 1000;

auto be32_bytes(std::span<const std::uint32_t> words) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    for (auto v : words) {
        w.be32(v);
    }
    return out;
}

// Writes all of `bytes` to a non-blocking descriptor, waiting a little
// for room: control replies and TPM responses are a few KiB at most.
auto write_all(int fd, std::span<const std::byte> bytes) -> bool {
    while (!bytes.empty()) {
        const auto n = ::send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (n > 0) {
            bytes = bytes.subspan(static_cast<std::size_t>(n));
            continue;
        }
        if (n < 0 && errno == ENOTSOCK) {
            const auto w = ::write(fd, bytes.data(), bytes.size());
            if (w > 0) {
                bytes = bytes.subspan(static_cast<std::size_t>(w));
                continue;
            }
            if (w < 0 && errno != EAGAIN && errno != EINTR) {
                return false;
            }
        } else if (n < 0 && errno != EAGAIN && errno != EINTR) {
            return false;
        }
        pollfd p{.fd = fd, .events = POLLOUT, .revents = 0};
        if (::poll(&p, 1, write_wait_ms) <= 0) {
            return false;
        }
    }
    return true;
}

auto set_nonblocking(int fd) -> bool {
    const int flags = ::fcntl(fd, F_GETFL);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

auto close_fd(int& fd) -> void {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

auto read_be32(std::span<const std::byte> b, std::size_t at) -> std::uint32_t {
    wire::Reader r{b.subspan(at)};
    return r.be32().value_or(0);
}

}  // namespace

auto parse_tpm_ctrl(std::span<const std::byte> bytes)
    -> std::expected<TpmCtrlRequest, TpmCtrlError> {
    wire::Reader r{bytes};
    auto code = r.be32();
    if (!code) {
        return std::unexpected(TpmCtrlError::incomplete);
    }
    TpmCtrlRequest req{.command = static_cast<TpmCtrl>(*code), .arg = 0, .size = 4};
    switch (req.command) {
        case TpmCtrl::get_capability:
        case TpmCtrl::shutdown:
        case TpmCtrl::get_tpm_established:
        case TpmCtrl::cancel_tpm_cmd:
        case TpmCtrl::stop:
        case TpmCtrl::set_datafd:
            return req;
        case TpmCtrl::init:
        case TpmCtrl::set_buffersize: {
            auto v = r.be32();
            if (!v) {
                return std::unexpected(TpmCtrlError::incomplete);
            }
            req.arg = *v;
            req.size = 8;
            return req;
        }
        case TpmCtrl::set_locality:
        case TpmCtrl::reset_tpm_established: {
            auto v = r.u8();
            if (!v) {
                return std::unexpected(TpmCtrlError::incomplete);
            }
            req.arg = *v;
            req.size = 5;
            return req;
        }
    }
    return std::unexpected(TpmCtrlError::unknown);
}

TpmProxySession::TpmProxySession(int ctrl_fd, int backend_fd, TpmPolicy policy,
                                 TpmProxyStats& stats)
    : _ctrl{ctrl_fd}, _backend{backend_fd}, _policy{policy}, _stats{&stats} {
    ++_stats->sessions;
    // pump() never blocks hull's loop, whatever the caller handed in.
    (void)set_nonblocking(_ctrl);
    (void)set_nonblocking(_backend);
    struct stat st{};
    _backend_device = ::fstat(_backend, &st) == 0 && S_ISCHR(st.st_mode);
}

TpmProxySession::~TpmProxySession() {
    close_fd(_ctrl);
    close_fd(_data);
    close_fd(_received);
    close_fd(_backend);
}

auto TpmProxySession::pump() -> bool {
    const auto ended = [this](std::uint64_t& where) {
        ++where;
        _stats->last_errno = errno;
        return false;
    };
    if (!pump_ctrl()) {
        return ended(_stats->ended_control);
    }
    if (!pump_data()) {
        return ended(_stats->ended_data);
    }
    if (!pump_backend()) {
        return ended(_stats->ended_backend);
    }
    return true;
}

auto describe(const TpmProxyStats& s) -> std::string {
    return std::to_string(s.sessions) + " session(s), " + std::to_string(s.control) + " control, " +
           std::to_string(s.forwarded) + " forwarded, " + std::to_string(s.refused) + " refused, " +
           std::to_string(s.absorbed) + " absorbed; ended by control " +
           std::to_string(s.ended_control) + ", data " + std::to_string(s.ended_data) + ", TPM " +
           std::to_string(s.ended_backend) +
           (s.last_errno != 0 ? std::string{", last "} + std::strerror(s.last_errno)
                              : std::string{});
}

auto TpmProxySession::pump_ctrl() -> bool {
    for (;;) {
        std::array<std::byte, ctrl_read_chunk> buf{};
        iovec iov{.iov_base = buf.data(), .iov_len = buf.size()};
        alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.data();
        msg.msg_controllen = control.size();
        const auto n = ::recvmsg(_ctrl, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0) {
            if (errno == EAGAIN || errno == EINTR) {
                break;
            }
            return false;
        }
        for (auto* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) {
                continue;
            }
            const auto count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            for (std::size_t i = 0; i < count; ++i) {
                int fd = -1;
                std::memcpy(&fd, CMSG_DATA(c) + (i * sizeof(int)), sizeof(int));
                if (_received < 0 && _data < 0) {
                    _received = fd;
                } else {
                    ::close(fd);  // one data channel per session
                }
            }
        }
        if ((msg.msg_flags & MSG_CTRUNC) != 0) {
            return false;
        }
        if (n == 0) {
            return false;  // the VMM went
        }
        _ctrl_in.insert(_ctrl_in.end(), buf.begin(), buf.begin() + n);
        if (_ctrl_in.size() > max_ctrl_pending) {
            return false;
        }
    }
    while (!_ctrl_in.empty()) {
        auto req = parse_tpm_ctrl(_ctrl_in);
        if (!req) {
            if (req.error() == TpmCtrlError::incomplete) {
                break;
            }
            return false;
        }
        _ctrl_in.erase(_ctrl_in.begin(), _ctrl_in.begin() + static_cast<std::ptrdiff_t>(req->size));
        if (!serve_ctrl(*req)) {
            return false;
        }
        ++_stats->control;
    }
    return true;
}

auto TpmProxySession::serve_ctrl(const TpmCtrlRequest& request) -> bool {
    std::vector<std::byte> reply;
    switch (request.command) {
        case TpmCtrl::get_capability: {
            wire::Writer w{reply};
            w.be64(tpm_proxy_capabilities);
            break;
        }
        case TpmCtrl::init:
        case TpmCtrl::shutdown:
        case TpmCtrl::cancel_tpm_cmd:
        case TpmCtrl::stop:
        case TpmCtrl::reset_tpm_established:
            reply = be32_bytes(std::array{tpm_rc::success});
            break;
        case TpmCtrl::get_tpm_established:
            // Result, then the bit (clear: no DRTM ever ran in a guest), padded.
            reply = be32_bytes(std::array{tpm_rc::success, std::uint32_t{0}});
            break;
        case TpmCtrl::set_locality:
            reply =
                be32_bytes(std::array{request.arg == 0 ? tpm_rc::success : tpm_ctrl_bad_locality});
            break;
        case TpmCtrl::set_datafd: {
            struct stat st{};
            const bool ok = _received >= 0 && _data < 0 && ::fstat(_received, &st) == 0 &&
                            S_ISSOCK(st.st_mode) && set_nonblocking(_received);
            if (ok) {
                _data = std::exchange(_received, -1);
            } else {
                close_fd(_received);
            }
            reply = be32_bytes(std::array{ok ? tpm_rc::success : tpm_ctrl_fail});
            break;
        }
        case TpmCtrl::set_buffersize: {
            if (request.arg != 0) {
                _buffer_size =
                    std::clamp<std::size_t>(request.arg, min_tpm_buffer, max_tpm_command);
            }
            reply = be32_bytes(std::array{tpm_rc::success, static_cast<std::uint32_t>(_buffer_size),
                                          static_cast<std::uint32_t>(min_tpm_buffer),
                                          static_cast<std::uint32_t>(max_tpm_command)});
            break;
        }
    }
    return write_all(_ctrl, reply);
}

auto TpmProxySession::pump_data() -> bool {
    if (_data < 0) {
        return true;
    }
    while (!_in_flight) {
        // Read the header, then exactly the rest of the command.
        std::size_t want = tpm_header_bytes;
        if (_command.size() >= tpm_header_bytes) {
            want = read_be32(_command, 2);
            if (want < tpm_header_bytes || want > _buffer_size) {
                ++_stats->refused;
                (void)write_all(_data, tpm_refusal_response({.refusal = TpmRefusal::malformed}));
                return false;  // the stream cannot be resynchronised
            }
        }
        if (_command.size() < want) {
            const auto have = _command.size();
            _command.resize(want);
            const auto n = ::read(_data, _command.data() + have, want - have);
            if (n <= 0) {
                _command.resize(have);
                return n < 0 && (errno == EAGAIN || errno == EINTR);
            }
            _command.resize(have + static_cast<std::size_t>(n));
            continue;
        }
        auto verdict = check_tpm_command(_command, _policy);
        if (!verdict) {
            const auto& denied = verdict.error();
            if (denied.refusal == TpmRefusal::startup || denied.refusal == TpmRefusal::shutdown) {
                ++_stats->absorbed;
            } else {
                ++_stats->refused;
            }
            _command.clear();
            if (!write_all(_data, tpm_refusal_response(denied))) {
                return false;
            }
            continue;
        }
        if (!write_all(_backend, _command)) {
            return false;
        }
        ++_stats->forwarded;
        _command.clear();
        _response.clear();
        _in_flight = true;
    }
    return true;
}

auto TpmProxySession::pump_backend() -> bool {
    while (_in_flight) {
        const auto have = _response.size();
        _response.resize(max_tpm_command);
        const auto n = ::read(_backend, _response.data() + have, max_tpm_command - have);
        if (n == 0 && _backend_device) {
            // A TPM device opened O_NONBLOCK answers 0, not EAGAIN, while
            // the command is still running (tpm_common_read): the answer
            // comes with POLLIN. Only a socket's 0 is the TPM going away.
            _response.resize(have);
            return true;
        }
        if (n <= 0) {
            _response.resize(have);
            return n < 0 && (errno == EAGAIN || errno == EINTR);
        }
        _response.resize(have + static_cast<std::size_t>(n));
        if (_response.size() < tpm_header_bytes) {
            continue;
        }
        const auto size = read_be32(_response, 2);
        if (size < tpm_header_bytes || size > max_tpm_command || _response.size() > size) {
            return false;
        }
        if (_response.size() == size) {
            _in_flight = false;
            if (!write_all(_data, _response)) {
                return false;
            }
            _response.clear();
            // The VMM may already have sent the next command.
            return pump_data();
        }
    }
    return true;
}

auto open_tpm_backend(const std::filesystem::path& path) -> std::expected<int, int> {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return std::unexpected(errno);
    }
    if (S_ISSOCK(st.st_mode)) {
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        const auto& p = path.native();
        if (p.size() >= sizeof(addr.sun_path)) {
            return std::unexpected(ENAMETOOLONG);
        }
        std::memcpy(addr.sun_path, p.c_str(), p.size() + 1);
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return std::unexpected(errno);
        }
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
            !set_nonblocking(fd)) {
            const int e = errno;
            ::close(fd);
            return std::unexpected(e);
        }
        return fd;
    }
    const int fd = ::open(path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(errno);
    }
    return fd;
}

auto TpmProxy::listen(const std::filesystem::path& socket, TpmPolicy policy, BackendOpener open)
    -> std::expected<std::unique_ptr<TpmProxy>, int> {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const auto& p = socket.native();
    if (p.size() >= sizeof(addr.sun_path)) {
        return std::unexpected(ENAMETOOLONG);
    }
    std::memcpy(addr.sun_path, p.c_str(), p.size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return std::unexpected(errno);
    }
    ::unlink(p.c_str());
    const auto old = ::umask(0177);
    const int bound = ::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    ::umask(old);
    if (bound != 0 || ::listen(fd, 1) != 0) {
        const int e = errno;
        ::close(fd);
        return std::unexpected(e);
    }
    return std::make_unique<TpmProxy>(fd, socket, policy, std::move(open));
}

TpmProxy::TpmProxy(int listen_fd, std::filesystem::path socket, TpmPolicy policy,
                   BackendOpener open)
    : _listen{listen_fd}, _socket{std::move(socket)}, _policy{policy}, _open{std::move(open)} {}

TpmProxy::~TpmProxy() {
    _session.reset();
    close_fd(_listen);
    if (!_socket.empty()) {
        ::unlink(_socket.c_str());
    }
}

auto TpmProxy::pump() -> void {
    for (;;) {
        const int fd = ::accept4(_listen, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0) {
            break;
        }
        _session.reset();
        auto backend = _open();
        if (!backend) {
            ::close(fd);  // no TPM: the VMM fails to start the device
            continue;
        }
        _session = std::make_unique<TpmProxySession>(fd, *backend, _policy, _stats);
    }
    if (_session && !_session->pump()) {
        _session.reset();
    }
}

auto TpmProxy::fds() const -> std::vector<int> {
    std::vector<int> out{_listen};
    if (_session) {
        for (int fd : _session->fds()) {
            if (fd >= 0) {
                out.push_back(fd);
            }
        }
    }
    return out;
}

TpmProxyServer::TpmProxyServer(TpmProxy* proxy) {
    if (proxy == nullptr) {
        return;
    }
    _thread = std::jthread{[proxy](const std::stop_token& stop) {
        constexpr int poll_ms = 20;  // also how soon a stop is seen
        while (!stop.stop_requested()) {
            std::vector<pollfd> fds;
            for (const int fd : proxy->fds()) {
                fds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
            }
            (void)::poll(fds.data(), fds.size(), poll_ms);
            proxy->pump();
        }
    }};
}

TpmProxyServer::~TpmProxyServer() {
    if (_thread.joinable()) {
        _thread.request_stop();
        _thread.join();
    }
}

}  // namespace ak::hull
