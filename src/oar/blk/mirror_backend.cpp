// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/mirror_backend.hpp"

#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <algorithm>
#include <utility>

namespace ak::oar::blk {

namespace {

// What an end that cannot free space is given for a discard.
const std::array<std::byte, zero_piece_bytes> zero_piece{};

auto close_fd(int fd) noexcept -> void {
    if (fd >= 0) {
        ::close(fd);
    }
}

}  // namespace

auto MirrorBackend::create(std::unique_ptr<BlockBackend> source, bool trim)
    -> std::unique_ptr<MirrorBackend> {
    if (!source) {
        return nullptr;
    }
    const int epoll = ::epoll_create1(EPOLL_CLOEXEC);
    const int event = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (epoll < 0 || event < 0) {
        close_fd(epoll);
        close_fd(event);
        return nullptr;
    }
    std::unique_ptr<MirrorBackend> m{new MirrorBackend(std::move(source), trim, epoll, event)};
    if (!m->watch(event) || (m->_ends[0]->wake_fd() >= 0 && !m->watch(m->_ends[0]->wake_fd()))) {
        return nullptr;
    }
    return m;
}

MirrorBackend::MirrorBackend(std::unique_ptr<BlockBackend> source, bool trim, int epoll,
                             int event) noexcept
    : _trim{trim}, _epoll{epoll}, _event{event} {
    _ends[0] = std::move(source);
    _serials[0] = _next_serial++;
}

MirrorBackend::~MirrorBackend() {
    // The ends go first: they drop their completions, which name this.
    _ends[1].reset();
    _ends[0].reset();
    close_fd(_event);
    close_fd(_epoll);
}

auto MirrorBackend::watch(int fd) const noexcept -> bool {
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = fd;
    return ::epoll_ctl(_epoll, EPOLL_CTL_ADD, fd, &ev) == 0;
}

auto MirrorBackend::unwatch(int fd) const noexcept -> void {
    if (fd >= 0) {
        static_cast<void>(::epoll_ctl(_epoll, EPOLL_CTL_DEL, fd, nullptr));
    }
}

auto MirrorBackend::signal() const noexcept -> void {
    const std::uint64_t one = 1;
    [[maybe_unused]] const auto put = ::write(_event, &one, sizeof one);
}

auto MirrorBackend::writes(Kind k) noexcept -> bool {
    return k == Kind::write || k == Kind::discard || k == Kind::zeroes;
}

auto MirrorBackend::index_of(std::uint64_t serial) const noexcept -> int {
    for (std::size_t e = 0; e < _ends.size(); ++e) {
        if (_ends[e] && _serials[e] == serial) {
            return static_cast<int>(e);
        }
    }
    return -1;
}

// ---- the mirror ----------------------------------------------------------------

auto MirrorBackend::add_target(std::unique_ptr<BlockBackend> target) -> bool {
    if (mirroring() || !target || target->size_bytes() < _ends[0]->size_bytes()) {
        return false;
    }
    if (const int fd = target->wake_fd(); fd >= 0 && !watch(fd)) {
        return false;
    }
    _ends[1] = std::move(target);
    _serials[1] = _next_serial++;
    // Writes the guest has not seen acknowledged go to the target too.
    for (auto& [id, op] : _ops) {
        if (writes(op.kind) || op.kind == Kind::flush) {
            op.parts[1] = Part{.wanted = true};
            ++_counters.resent;
        }
    }
    pump();
    return true;
}

auto MirrorBackend::forget_end(std::size_t e) -> void {
    unwatch(_ends[e]->wake_fd());
    _ends[e].reset();  // its pending completions are dropped
    _serials[e] = 0;
}

auto MirrorBackend::cut_over() -> void {
    if (!mirroring()) {
        return;
    }
    forget_end(0);
    _ends[0] = std::move(_ends[1]);
    _serials[0] = _serials[1];
    _serials[1] = 0;
    for (auto& [id, op] : _ops) {
        const Part old = op.parts[0];
        op.parts[0] = op.parts[1];
        op.parts[1] = Part{};
        if (op.kind == Kind::read && old.wanted && !old.done) {
            op.parts[0] = Part{.wanted = true};  // read again, from the target
            ++_counters.reread;
        }
        _deferred.push_back(id);
    }
    signal();
}

auto MirrorBackend::drop_target() -> void {
    if (!mirroring()) {
        return;
    }
    forget_end(1);
    for (auto& [id, op] : _ops) {
        op.parts[1] = Part{};
        _deferred.push_back(id);
    }
    signal();
}

// ---- operations ----------------------------------------------------------------

auto MirrorBackend::size_bytes() const noexcept -> std::uint64_t {
    return _ends[0]->size_bytes();
}

auto MirrorBackend::submit_read(std::uint64_t offset, std::span<std::byte> out,
                                BackendCompletion done) -> void {
    submit(Kind::read, offset, out.size(), out, {}, std::move(done));
}

auto MirrorBackend::submit_write(std::uint64_t offset, std::span<const std::byte> in,
                                 BackendCompletion done) -> void {
    submit(Kind::write, offset, in.size(), {}, in, std::move(done));
}

auto MirrorBackend::submit_flush(BackendCompletion done) -> void {
    submit(Kind::flush, 0, 0, {}, {}, std::move(done));
}

auto MirrorBackend::submit_discard(std::uint64_t offset, std::uint64_t length,
                                   BackendCompletion done) -> void {
    if (!_trim) {
        done(std::unexpected(BackendError::io));
        return;
    }
    submit(Kind::discard, offset, length, {}, {}, std::move(done));
}

auto MirrorBackend::submit_write_zeroes(std::uint64_t offset, std::uint64_t length,
                                        BackendCompletion done) -> void {
    if (!_trim) {
        done(std::unexpected(BackendError::io));
        return;
    }
    submit(Kind::zeroes, offset, length, {}, {}, std::move(done));
}

auto MirrorBackend::submit(Kind kind, std::uint64_t offset, std::uint64_t length,
                           std::span<std::byte> out, std::span<const std::byte> in,
                           BackendCompletion done) -> void {
    const std::uint64_t id = _next_op++;
    Op op{.kind = kind,
          .offset = offset,
          .length = length,
          .out = out,
          .in = in,
          .done = std::move(done),
          .parts = {}};
    op.parts[0].wanted = true;
    if (mirroring() && kind != Kind::read) {
        op.parts[1].wanted = true;
        ++_counters.mirrored;
    }
    _ops.emplace(id, std::move(op));
    pump();
}

auto MirrorBackend::blocked(std::uint64_t id, std::size_t e) const -> bool {
    const auto me = _ops.find(id);
    const std::uint64_t lo = me->second.offset;
    const std::uint64_t hi = lo + me->second.length;
    for (auto it = _ops.begin(); it != me; ++it) {
        const Op& o = it->second;
        const Part& p = o.parts[e];
        if (writes(o.kind) && p.wanted && !p.done && o.offset < hi && lo < o.offset + o.length) {
            return true;
        }
    }
    return false;
}

auto MirrorBackend::pump() -> void {
    if (_pumping != 0) {
        _pump_again = true;  // the outer pump goes round again
        return;
    }
    ++_pumping;
    do {
        _pump_again = false;
        std::vector<std::uint64_t> ids;
        ids.reserve(_ops.size());
        for (const auto& [id, op] : _ops) {
            ids.push_back(id);
        }
        for (const auto id : ids) {
            for (std::size_t e = 0; e < _ends.size(); ++e) {
                const auto it = _ops.find(id);
                if (it == _ops.end()) {
                    break;
                }
                Part& p = it->second.parts[e];
                if (!p.wanted || p.sent || !_ends[e]) {
                    continue;
                }
                if (writes(it->second.kind) && blocked(id, e)) {
                    if (!p.waited) {
                        p.waited = true;
                        ++_counters.ordered;
                    }
                    continue;
                }
                send(id, e);
            }
        }
    } while (_pump_again);
    --_pumping;
}

auto MirrorBackend::send(std::uint64_t id, std::size_t e) -> void {
    Op& op = _ops.at(id);
    op.parts[e].sent = true;
    BlockBackend& end = *_ends[e];
    const std::uint64_t serial = _serials[e];
    auto cb = [this, id, serial](BackendResult r) { part_done(id, serial, r); };
    switch (op.kind) {
        case Kind::read:
            end.submit_read(op.offset, op.out, std::move(cb));
            return;
        case Kind::write:
            end.submit_write(op.offset, op.in, std::move(cb));
            return;
        case Kind::flush:
            end.submit_flush(std::move(cb));
            return;
        case Kind::discard:
        case Kind::zeroes:
            if (!end.supports_trim()) {
                ++_counters.zero_filled;
                send_zero_piece(id, e);
            } else if (op.kind == Kind::discard) {
                end.submit_discard(op.offset, op.length, std::move(cb));
            } else {
                end.submit_write_zeroes(op.offset, op.length, std::move(cb));
            }
            return;
    }
}

// One piece of a zero fill; the next goes when it completes. A piece that
// completes inside its submit returns here instead of recursing.
auto MirrorBackend::send_zero_piece(std::uint64_t id, std::size_t e) -> void {
    const std::uint64_t serial = _serials[e];
    for (;;) {
        auto it = _ops.find(id);
        if (it == _ops.end()) {
            return;
        }
        Op& op = it->second;
        Part& p = op.parts[e];
        const auto n = static_cast<std::size_t>(
            std::min<std::uint64_t>(zero_piece_bytes, op.length - p.piece));
        p.filling = true;
        p.returned = false;
        p.piece_len = n;
        _ends[e]->submit_write(op.offset + p.piece, std::span{zero_piece}.first(n),
                               [this, id, serial](BackendResult r) { part_done(id, serial, r); });
        it = _ops.find(id);
        if (it == _ops.end()) {
            return;
        }
        Part& q = it->second.parts[e];
        q.filling = false;
        if (!q.returned) {
            return;  // a later poll() completes it
        }
        if (!q.result || q.piece >= it->second.length) {
            q.done = true;
            if (finish(id)) {
                pump();
            }
            return;
        }
    }
}

auto MirrorBackend::part_done(std::uint64_t id, std::uint64_t serial, BackendResult r) -> void {
    const int e = index_of(serial);
    const auto it = _ops.find(id);
    if (e < 0 || it == _ops.end()) {
        return;
    }
    Op& op = it->second;
    Part& p = op.parts[static_cast<std::size_t>(e)];
    if (!p.wanted || p.done) {
        return;
    }
    const bool fill = (op.kind == Kind::discard || op.kind == Kind::zeroes) &&
                      !_ends[static_cast<std::size_t>(e)]->supports_trim();
    if (fill) {
        p.result = r;
        if (r) {
            p.piece += p.piece_len;
        }
        if (p.filling) {
            p.returned = true;  // send_zero_piece goes on
            return;
        }
        if (r && p.piece < op.length) {
            send_zero_piece(id, static_cast<std::size_t>(e));
            return;
        }
    } else {
        p.result = r;
    }
    p.done = true;
    finish(id);
    pump();  // writes that waited on this one may go
}

auto MirrorBackend::finish(std::uint64_t id) -> bool {
    const auto it = _ops.find(id);
    if (it == _ops.end()) {
        return false;
    }
    BackendResult result{};
    bool any = false;
    for (const Part& p : it->second.parts) {
        if (!p.wanted) {
            continue;
        }
        if (!p.done) {
            return false;
        }
        any = true;
        if (result && !p.result) {
            result = p.result;
        }
    }
    if (!any) {
        return false;  // a part still to be sent (pump() sends it)
    }
    auto done = std::move(it->second.done);
    _ops.erase(it);
    done(result);
    return true;
}

auto MirrorBackend::poll() -> bool {
    std::uint64_t n = 0;
    [[maybe_unused]] const auto got = ::read(_event, &n, sizeof n);
    for (auto& end : _ends) {
        if (end) {
            static_cast<void>(end->poll());
        }
    }
    auto deferred = std::exchange(_deferred, {});
    for (const auto id : deferred) {
        finish(id);
    }
    pump();  // reads sent again at cut-over, writes no longer waiting
    return !_ops.empty();
}

}  // namespace ak::oar::blk
