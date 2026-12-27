// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/relay.hpp"

#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>

namespace ak::hull::storage_relay {

namespace {

constexpr int max_events = 32;
constexpr std::size_t read_chunk = 64 * 1024;
constexpr unsigned kind_shift = 56;
constexpr std::uint64_t id_mask = 0xFFFF'FFFFULL;

auto key(std::uint8_t kind, std::uint32_t id) -> std::uint64_t {
    return (std::uint64_t{kind} << kind_shift) | id;
}

auto fail(const char* what) -> std::runtime_error {
    return std::runtime_error{std::string{"storage relay: "} + what + ": " + std::strerror(errno)};
}

auto log(const char* what) -> void {
    (void)std::fprintf(stderr, "ak-storage-relay: %s\n", what);
}

// recvmsg with room for `max_fds` descriptors. Returns bytes read (0 at
// end of stream, -1 with errno) and appends the descriptors to `fds`;
// `truncated` is set when the kernel had to drop some.
auto receive(int fd, std::span<std::byte> buffer, std::size_t max_fds, std::vector<Fd>& fds,
             bool& truncated) -> ssize_t {
    std::vector<std::byte> control(CMSG_SPACE(max_fds * sizeof(int)));
    iovec iov{.iov_base = buffer.data(), .iov_len = buffer.size()};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.data();
    msg.msg_controllen = control.size();
    const auto n = ::recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0) {
        return n;
    }
    truncated = (msg.msg_flags & MSG_CTRUNC) != 0;
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) {
            continue;
        }
        const auto count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (std::size_t i = 0; i < count; ++i) {
            int received = -1;
            std::memcpy(&received, CMSG_DATA(c) + (i * sizeof(int)), sizeof(int));
            fds.emplace_back(received);
        }
    }
    return n;
}

auto file_id(int fd) -> FileId {
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        return {};
    }
    return FileId{.dev = static_cast<std::uint64_t>(st.st_dev),
                  .ino = static_cast<std::uint64_t>(st.st_ino)};
}

}  // namespace

Relay::Relay(int control_fd) : _epoll{::epoll_create1(EPOLL_CLOEXEC)}, _control{control_fd} {
    if (_epoll.get() < 0) {
        throw fail("epoll_create1");
    }
    watch(_control.get(), Kind::control, 0, EPOLLIN);
}

Relay::~Relay() = default;

auto Relay::session(std::uint32_t controller) const -> const RelaySession* {
    const auto it = _controllers.find(controller);
    return it == _controllers.end() ? nullptr : it->second.session.get();
}

auto Relay::run() -> void {
    while (step(-1)) {
    }
}

auto Relay::step(int timeout_ms) -> bool {
    if (!_open) {
        return false;
    }
    std::array<epoll_event, max_events> events{};
    const int n = ::epoll_wait(_epoll.get(), events.data(), max_events, timeout_ms);
    if (n < 0) {
        if (errno == EINTR) {
            return true;
        }
        throw fail("epoll_wait");
    }
    for (int i = 0; i < n && _open; ++i) {
        const auto data = events.at(static_cast<std::size_t>(i)).data.u64;
        const auto ev = events.at(static_cast<std::size_t>(i)).events;
        const auto kind = static_cast<Kind>(data >> kind_shift);
        const auto id = static_cast<std::uint32_t>(data & id_mask);
        if (kind == Kind::control) {
            _open = on_control();
            continue;
        }
        if (kind == Kind::notify_listen) {
            on_notify_listen();
            continue;
        }
        if (kind == Kind::notify_conn) {
            on_notify(static_cast<int>(id));
            continue;
        }
        // A controller removed earlier in this batch has no entry.
        const auto it = _controllers.find(id);
        if (it == _controllers.end()) {
            continue;
        }
        switch (kind) {
            case Kind::listen:
                on_listen(it->second);
                break;
            case Kind::tenant:
                on_tenant(it->second, ev);
                break;
            case Kind::storage:
                on_storage(it->second, ev);
                break;
            default:
                break;
        }
    }
    return _open;
}

// --- Control ------------------------------------------------------------------

auto Relay::on_control() -> bool {
    std::array<std::byte, max_control_frame> packet{};
    std::vector<Fd> fds;
    bool truncated = false;
    const auto n = receive(_control.get(), packet, max_control_fds, fds, truncated);
    if (n == 0) {
        return false;  // hull closed the channel: the relay's work is over
    }
    if (n < 0) {
        return errno == EAGAIN || errno == EINTR;
    }
    auto frame = decode_control(std::span{packet}.first(static_cast<std::size_t>(n)),
                                truncated ? max_control_fds + 1 : fds.size());
    if (!frame) {
        log(to_string(frame.error()));
        return true;
    }
    const auto it = _controllers.find(frame->controller);
    switch (frame->type) {
        case ControlType::add_controller:
            if (it != _controllers.end()) {
                log("controller added twice");
                return true;
            }
            add_controller(*frame, std::move(fds));
            return true;
        case ControlType::notify_listener:
            if (_notify_listen.get() >= 0) {
                unwatch(_notify_listen.get());
            }
            _notify_listen = std::move(fds.front());
            watch(_notify_listen.get(), Kind::notify_listen, 0, EPOLLIN);
            return true;
        default:
            break;
    }
    if (it == _controllers.end()) {
        log("unknown controller");
        return true;
    }
    auto& c = it->second;
    switch (frame->type) {
        case ControlType::remove_controller:
            drop_tenant(c, false);
            drop_storage(c, false);
            unwatch(c.listen.get());
            _controllers.erase(it);
            break;
        case ControlType::storage_up:
            storage_up(c, std::move(fds.front()));
            break;
        case ControlType::storage_down:
            drop_storage(c, false);
            apply(c, c.session->storage_down());
            break;
        case ControlType::irqs_wired:
            apply(c, c.session->irqs_wired(frame->generation, frame->ok));
            break;
        default:
            log("unexpected control frame");
            break;
    }
    return true;
}

auto Relay::add_controller(const ControlFrame& f, std::vector<Fd> fds) -> void {
    Controller c;
    c.id = f.controller;
    c.listen = std::move(fds.at(0));
    c.doorbell = std::move(fds.at(1));
    c.config = SessionConfig{.controller = f.controller,
                             .windows = f.windows,
                             .doorbell_fd = c.doorbell.get(),
                             .doorbell_size = f.doorbell_size,
                             .direct = f.direct};
    c.session = std::make_unique<RelaySession>(c.config);
    auto [it, inserted] = _controllers.emplace(f.controller, std::move(c));
    (void)inserted;
    watch(it->second.listen.get(), Kind::listen, f.controller, EPOLLIN);
}

auto Relay::storage_up(Controller& c, Fd fd) -> void {
    if (c.storage.fd.get() >= 0) {
        drop_storage(c, false);
        apply(c, c.session->storage_down());
    }
    c.storage = Stream{};
    c.storage.fd = std::move(fd);
    watch(c.storage.fd.get(), Kind::storage, c.id, EPOLLIN);
    apply(c, c.session->storage_up());
}

auto Relay::report(ControlType type, std::uint32_t controller, Fault fault) -> void {
    const auto bytes = encode_control({.type = type, .controller = controller, .fault = fault});
    // hull reads its control socket promptly; a full socket loses a report
    // rather than stalling every tenant.
    if (::send(_control.get(), bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
        log("could not report to hull");
    }
}

auto Relay::report_wire(std::uint32_t controller, const IrqWire& wire) -> void {
    const auto bytes = encode_control({.type = ControlType::irq_wire,
                                       .controller = controller,
                                       .generation = wire.generation,
                                       .start = static_cast<std::uint16_t>(wire.start),
                                       .count = static_cast<std::uint16_t>(wire.fds.size())});
    iovec iov{.iov_base = const_cast<std::byte*>(bytes.data()), .iov_len = bytes.size()};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    std::vector<std::byte> control(CMSG_SPACE(wire.fds.size() * sizeof(int)));
    msg.msg_control = control.data();
    msg.msg_controllen = control.size();
    cmsghdr* c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(wire.fds.size() * sizeof(int));
    std::memcpy(CMSG_DATA(c), wire.fds.data(), wire.fds.size() * sizeof(int));
    // Unsent, the vectors simply stay on notify frames.
    if (::sendmsg(_control.get(), &msg, MSG_DONTWAIT | MSG_NOSIGNAL) < 0) {
        log("could not offer interrupts to hull");
    }
}

// --- Tenant ---------------------------------------------------------------------

auto Relay::on_listen(Controller& c) -> void {
    Fd conn{::accept4(c.listen.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC)};
    if (conn.get() < 0) {
        return;
    }
    if (c.tenant.fd.get() >= 0) {
        return;  // one VMM per controller: a second connection is closed
    }
    c.tenant = Stream{};
    c.tenant.fd = std::move(conn);
    watch(c.tenant.fd.get(), Kind::tenant, c.id, EPOLLIN);
}

auto Relay::on_tenant(Controller& c, std::uint32_t events) -> void {
    if ((events & EPOLLOUT) != 0 && !flush(c.tenant, Kind::tenant, c.id)) {
        drop_tenant(c, true);
        return;
    }
    if ((events & (EPOLLIN | EPOLLHUP | EPOLLERR)) == 0) {
        return;
    }
    std::vector<std::byte> chunk(read_chunk);
    for (;;) {
        // Never past the message being read: a UNIX stream read runs on
        // into the next sendmsg's bytes and brings that one's fds along,
        // which would then sit with the wrong message. Within one message
        // every fd that comes is its own. `in` holds only part of one
        // message here: whole ones are taken below.
        std::size_t want = header_size - std::min(header_size, c.tenant.in.size());
        if (want == 0) {
            const auto size = message_size(c.tenant.in);
            want = size && *size > c.tenant.in.size() ? *size - c.tenant.in.size() : 1;
        }
        std::vector<Fd> fds;
        bool truncated = false;
        const auto n =
            receive(c.tenant.fd.get(), std::span{chunk}.first(std::min(want, read_chunk)),
                    max_message_fds, fds, truncated);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            break;
        }
        if (n <= 0 || truncated) {
            drop_tenant(c, true);
            return;
        }
        const auto at = c.tenant.consumed + c.tenant.in.size();
        for (auto& fd : fds) {
            const auto id = file_id(fd.get());
            c.tenant.fds.emplace_back(at, ReceivedFd{.fd = std::move(fd), .file = id});
        }
        c.tenant.in.insert(c.tenant.in.end(), chunk.begin(),
                           chunk.begin() + static_cast<std::ptrdiff_t>(n));
        if (c.tenant.fds.size() > max_message_fds) {
            drop_tenant(c, true);
            return;
        }
        // Whole messages, each with the fds that came within it.
        for (;;) {
            auto size = message_size(c.tenant.in);
            if (!size) {
                apply(c, c.session->from_tenant(c.tenant.in, {}));  // reports, drops
                return;
            }
            if (*size == 0 || c.tenant.in.size() < *size) {
                break;
            }
            const auto end = c.tenant.consumed + *size;
            std::vector<ReceivedFd> mine;
            while (!c.tenant.fds.empty() && c.tenant.fds.front().first < end) {
                mine.push_back(std::move(c.tenant.fds.front().second));
                c.tenant.fds.pop_front();
            }
            std::vector<std::byte> message(
                c.tenant.in.begin(), c.tenant.in.begin() + static_cast<std::ptrdiff_t>(*size));
            c.tenant.in.erase(c.tenant.in.begin(),
                              c.tenant.in.begin() + static_cast<std::ptrdiff_t>(*size));
            c.tenant.consumed = end;
            apply(c, c.session->from_tenant(message, std::move(mine)));
            if (c.tenant.fd.get() < 0) {
                return;
            }
        }
    }
}

auto Relay::drop_tenant(Controller& c, bool report_it) -> void {
    if (c.tenant.fd.get() < 0) {
        return;
    }
    unwatch(c.tenant.fd.get());
    c.tenant = Stream{};
    // The storage VM's libvfio-user is bound to this client: start over
    // with a fresh session, and let hull reconnect the storage stream.
    drop_storage(c, false);
    c.session = std::make_unique<RelaySession>(c.config);
    if (report_it) {
        report(ControlType::tenant_closed, c.id);
    }
}

// --- Storage VM -----------------------------------------------------------------

auto Relay::on_storage(Controller& c, std::uint32_t events) -> void {
    if ((events & EPOLLOUT) != 0 && !flush(c.storage, Kind::storage, c.id)) {
        drop_storage(c, true);
        apply(c, c.session->storage_down());
        return;
    }
    if ((events & (EPOLLIN | EPOLLHUP | EPOLLERR)) == 0) {
        return;
    }
    std::vector<std::byte> chunk(read_chunk);
    for (;;) {
        const auto n = ::recv(c.storage.fd.get(), chunk.data(), chunk.size(), MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            return;
        }
        if (n <= 0) {
            drop_storage(c, true);
            apply(c, c.session->storage_down());
            return;
        }
        c.storage.in.insert(c.storage.in.end(), chunk.begin(),
                            chunk.begin() + static_cast<std::ptrdiff_t>(n));
        for (;;) {
            auto size = message_size(c.storage.in);
            if (!size) {
                apply(c, c.session->from_storage(c.storage.in));  // a fault, and dropped
                return;
            }
            if (*size == 0 || c.storage.in.size() < *size) {
                break;
            }
            std::vector<std::byte> message(
                c.storage.in.begin(), c.storage.in.begin() + static_cast<std::ptrdiff_t>(*size));
            c.storage.in.erase(c.storage.in.begin(),
                               c.storage.in.begin() + static_cast<std::ptrdiff_t>(*size));
            apply(c, c.session->from_storage(message));
            if (c.storage.fd.get() < 0) {
                return;
            }
        }
    }
}

auto Relay::drop_storage(Controller& c, bool report_it) -> void {
    if (c.storage.fd.get() < 0) {
        return;
    }
    unwatch(c.storage.fd.get());
    c.storage = Stream{};
    if (report_it) {
        report(ControlType::storage_lost, c.id);
    }
}

// --- Notify ---------------------------------------------------------------------

auto Relay::on_notify_listen() -> void {
    Fd conn{::accept4(_notify_listen.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC)};
    if (conn.get() < 0) {
        return;
    }
    const int fd = conn.get();
    _notify.emplace(fd, NotifyConn{.fd = std::move(conn)});
    watch(fd, Kind::notify_conn, static_cast<std::uint32_t>(fd), EPOLLIN);
}

auto Relay::on_notify(int fd) -> void {
    const auto it = _notify.find(fd);
    if (it == _notify.end()) {
        return;
    }
    std::array<std::byte, max_notify_frame_size> chunk{};
    for (;;) {
        const auto n = ::recv(fd, chunk.data(), chunk.size(), MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            return;
        }
        auto records =
            n > 0 ? it->second.reader.feed(std::span{chunk}.first(static_cast<std::size_t>(n)))
                  : std::expected<std::vector<NotifyRecord>, NotifyError>{};
        if (n <= 0 || !records) {
            if (n > 0) {
                log(to_string(records.error()));
            }
            unwatch(fd);
            _notify.erase(it);
            return;
        }
        for (const auto& rec : *records) {
            const auto c = _controllers.find(rec.controller);
            if (c == _controllers.end()) {
                continue;
            }
            const int irq = c->second.session->irq_fd(rec.slot);
            if (irq >= 0) {
                const std::uint64_t one = 1;
                // EAGAIN: already pending. A (void) cast does not silence
                // glibc's warn_unused_result under _FORTIFY_SOURCE.
                [[maybe_unused]] const auto sent = ::write(irq, &one, sizeof(one));
            }
        }
    }
}

// --- Output and queues ----------------------------------------------------------

auto Relay::apply(Controller& c, Output out) -> void {
    for (const auto fault : out.faults) {
        report(ControlType::fault, c.id, fault);
    }
    for (const auto& wire : out.irq_wires) {
        report_wire(c.id, wire);
    }
    if (out.drop_storage) {
        drop_storage(c, true);
    }
    for (auto& m : out.to_storage) {
        if (c.storage.fd.get() < 0) {
            break;
        }
        if (!queue(c.storage, Kind::storage, c.id, std::move(m), {})) {
            drop_storage(c, true);
            apply(c, c.session->storage_down());
            break;
        }
    }
    for (auto& m : out.to_tenant) {
        if (c.tenant.fd.get() < 0) {
            break;
        }
        if (!queue(c.tenant, Kind::tenant, c.id, std::move(m.bytes), std::move(m.fds))) {
            drop_tenant(c, true);
            return;
        }
    }
    if (out.drop_tenant) {
        drop_tenant(c, true);
    }
}

auto Relay::queue(Stream& s, Kind kind, std::uint32_t id, std::vector<std::byte> bytes,
                  std::vector<int> fds) -> bool {
    s.queued += bytes.size();
    if (s.queued > max_queued_bytes) {
        return false;  // the peer stopped reading
    }
    s.out.push_back(OutMessage{.bytes = std::move(bytes), .fds = std::move(fds)});
    return flush(s, kind, id);
}

auto Relay::flush(Stream& s, Kind kind, std::uint32_t id) -> bool {
    while (!s.out.empty()) {
        auto& m = s.out.front();
        iovec iov{.iov_base = m.bytes.data() + m.sent, .iov_len = m.bytes.size() - m.sent};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        std::vector<std::byte> control;
        if (m.sent == 0 && !m.fds.empty()) {
            control.resize(CMSG_SPACE(m.fds.size() * sizeof(int)));
            msg.msg_control = control.data();
            msg.msg_controllen = control.size();
            cmsghdr* c = CMSG_FIRSTHDR(&msg);
            c->cmsg_level = SOL_SOCKET;
            c->cmsg_type = SCM_RIGHTS;
            c->cmsg_len = CMSG_LEN(m.fds.size() * sizeof(int));
            std::memcpy(CMSG_DATA(c), m.fds.data(), m.fds.size() * sizeof(int));
        }
        const auto n = ::sendmsg(s.fd.get(), &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EINTR) {
                break;
            }
            return false;
        }
        m.sent += static_cast<std::size_t>(n);
        if (m.sent == m.bytes.size()) {
            s.queued -= m.bytes.size();
            s.out.pop_front();
        }
    }
    const bool want = !s.out.empty();
    if (want != s.want_write) {
        s.want_write = want;
        rewatch(s.fd.get(), kind, id, EPOLLIN | (want ? EPOLLOUT : 0U));
    }
    return true;
}

auto Relay::watch(int fd, Kind kind, std::uint32_t id, std::uint32_t events) -> void {
    epoll_event ev{.events = events, .data = {.u64 = key(static_cast<std::uint8_t>(kind), id)}};
    if (::epoll_ctl(_epoll.get(), EPOLL_CTL_ADD, fd, &ev) != 0) {
        throw fail("epoll_ctl add");
    }
}

auto Relay::rewatch(int fd, Kind kind, std::uint32_t id, std::uint32_t events) -> void {
    epoll_event ev{.events = events, .data = {.u64 = key(static_cast<std::uint8_t>(kind), id)}};
    if (::epoll_ctl(_epoll.get(), EPOLL_CTL_MOD, fd, &ev) != 0) {
        throw fail("epoll_ctl mod");
    }
}

auto Relay::unwatch(int fd) -> void {
    (void)::epoll_ctl(_epoll.get(), EPOLL_CTL_DEL, fd, nullptr);
}

}  // namespace ak::hull::storage_relay
