// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/volume_engine.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <cstring>
#include <future>
#include <limits>
#include <utility>

#include <openssl/crypto.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

namespace ak::oar::blk {

namespace {

// A request's bounce buffer: ciphertext on its way to or from the
// backend, plaintext briefly around XTS. Wiped when it goes.
class Bounce {
public:
    explicit Bounce(std::size_t size)
        : _data{std::make_unique_for_overwrite<std::byte[]>(size)}, _size{size} {}
    Bounce(const Bounce&) = delete;
    auto operator=(const Bounce&) -> Bounce& = delete;
    Bounce(Bounce&&) noexcept = default;
    auto operator=(Bounce&&) noexcept -> Bounce& = default;
    ~Bounce() {
        if (_data) {
            OPENSSL_cleanse(_data.get(), _size);
        }
    }
    [[nodiscard]] auto span() const noexcept -> std::span<std::byte> {
        return {_data.get(), _size};
    }

private:
    std::unique_ptr<std::byte[]> _data;
    std::size_t _size;
};

auto iov_bytes(std::span<const iovec> iov) -> std::size_t {
    std::size_t n = 0;
    for (const auto& v : iov) {
        n += v.iov_len;
    }
    return n;
}

auto gather(std::span<const iovec> iov, std::span<std::byte> out) -> void {
    std::size_t at = 0;
    for (const auto& v : iov) {
        const std::size_t n = std::min(v.iov_len, out.size() - at);
        std::memcpy(out.data() + at, v.iov_base, n);
        at += n;
        if (at == out.size()) {
            return;
        }
    }
}

auto scatter(std::span<const std::byte> in, std::span<const iovec> iov) -> void {
    std::size_t at = 0;
    for (const auto& v : iov) {
        const std::size_t n = std::min(v.iov_len, in.size() - at);
        std::memcpy(v.iov_base, in.data() + at, n);
        at += n;
        if (at == in.size()) {
            return;
        }
    }
}

auto all_zero(std::span<const std::byte> b) -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

constexpr int max_events = 16;
// How often a backend with work in flight and no wake fd is polled.
constexpr int busy_poll_ms = 1;

}  // namespace

auto to_string(IoStatus s) noexcept -> const char* {
    switch (s) {
        case IoStatus::ok:
            return "ok";
        case IoStatus::failed:
            return "failed";
        case IoStatus::no_key:
            return "no_key";
        case IoStatus::out_of_range:
            return "out_of_range";
        case IoStatus::unsupported:
            return "unsupported";
    }
    return "unknown";
}

auto to_string(VolumeError e) noexcept -> const char* {
    switch (e) {
        case VolumeError::bad_block_size:
            return "bad_block_size";
        case VolumeError::bad_transfer:
            return "bad_transfer";
        case VolumeError::empty:
            return "empty";
        case VolumeError::backend_missing:
            return "backend_missing";
        case VolumeError::backend_too_small:
            return "backend_too_small";
        case VolumeError::trim_unsupported:
            return "trim_unsupported";
        case VolumeError::key_slot:
            return "key_slot";
    }
    return "unknown";
}

// --- BackendWorker -------------------------------------------------------

auto BackendWorker::create() -> std::unique_ptr<BackendWorker> {
    const int efd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (efd < 0) {
        return nullptr;
    }
    const int ep = ::epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) {
        ::close(efd);
        return nullptr;
    }
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.ptr = nullptr;  // the task queue
    if (::epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev) != 0) {
        ::close(ep);
        ::close(efd);
        return nullptr;
    }
    return std::unique_ptr<BackendWorker>{new BackendWorker{efd, ep}};
}

BackendWorker::BackendWorker(int event_fd, int epoll_fd)
    : _event_fd{event_fd}, _epoll_fd{epoll_fd}, _thread{[this] { run(); }} {}

BackendWorker::~BackendWorker() {
    post([this] { _stop = true; });
    _thread.join();
    ::close(_epoll_fd);
    ::close(_event_fd);
}

auto BackendWorker::post(Task task) -> void {
    {
        const std::lock_guard lock{_mutex};
        _tasks.push_back(std::move(task));
    }
    const std::uint64_t one = 1;
    // EAGAIN only when the counter is near overflow: it is already set.
    // A named result: fortify's warn_unused_result ignores a void cast.
    [[maybe_unused]] const auto wrote = ::write(_event_fd, &one, sizeof(one));
}

auto BackendWorker::attach(VolumeEngine* engine) -> void {
    _attached.push_back(engine);
    engine->_attached = true;
    if (const int fd = engine->backend_wake_fd(); fd >= 0) {
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.ptr = engine;
        // A backend whose wake fd cannot be watched is still polled while
        // it reports work in flight.
        static_cast<void>(::epoll_ctl(_epoll_fd, EPOLL_CTL_ADD, fd, &ev));
    }
}

auto BackendWorker::detach(VolumeEngine* engine) -> void {
    if (!engine->_attached) {
        return;
    }
    engine->_attached = false;
    if (const int fd = engine->backend_wake_fd(); fd >= 0) {
        static_cast<void>(::epoll_ctl(_epoll_fd, EPOLL_CTL_DEL, fd, nullptr));
    }
    std::erase(_attached, engine);
}

auto BackendWorker::run() -> void {
    std::array<epoll_event, max_events> events{};
    while (true) {
        std::deque<Task> tasks;
        {
            const std::lock_guard lock{_mutex};
            tasks.swap(_tasks);
        }
        for (auto& t : tasks) {
            t();
        }
        if (_stop) {
            return;
        }
        bool busy = false;
        // A copy: an engine that finishes closing leaves _attached.
        const auto engines = _attached;
        for (VolumeEngine* e : engines) {
            busy = e->poll_backend().busy || busy;
        }
        const int n = ::epoll_wait(_epoll_fd, events.data(), max_events, busy ? busy_poll_ms : -1);
        for (int i = 0; i < n; ++i) {
            if (events.at(static_cast<std::size_t>(i)).data.ptr == nullptr) {
                std::uint64_t v = 0;
                [[maybe_unused]] const auto got = ::read(_event_fd, &v, sizeof(v));
            }
            // A backend's wake fd: its poll() runs at the top of the loop.
        }
    }
}

auto BackendWorkerPool::create(std::size_t threads) -> std::optional<BackendWorkerPool> {
    if (threads == 0) {
        return std::nullopt;
    }
    BackendWorkerPool pool;
    for (std::size_t i = 0; i < threads; ++i) {
        auto w = BackendWorker::create();
        if (!w) {
            return std::nullopt;
        }
        pool._workers.push_back(std::move(w));
    }
    return pool;
}

auto BackendWorkerPool::pick() -> BackendWorker& {
    return **std::ranges::min_element(
        _workers, {}, [](const std::unique_ptr<BackendWorker>& w) { return w->engines(); });
}

// --- VolumeEngine --------------------------------------------------------

auto VolumeEngine::create(const VolumeParams& params, std::unique_ptr<BlockBackend> backend,
                          BackendWorker& worker)
    -> std::expected<std::unique_ptr<VolumeEngine>, VolumeError> {
    const std::uint64_t bs = params.block_size;
    if (bs != data_unit_512 && bs != data_unit_4k) {
        return std::unexpected(VolumeError::bad_block_size);
    }
    if (params.max_transfer_bytes == 0 || params.max_transfer_bytes > max_bounce_bytes ||
        params.max_transfer_bytes % bs != 0) {
        return std::unexpected(VolumeError::bad_transfer);
    }
    if (params.num_blocks == 0 ||
        params.num_blocks > std::numeric_limits<std::uint64_t>::max() / bs) {
        return std::unexpected(VolumeError::empty);
    }
    if (!backend) {
        return std::unexpected(VolumeError::backend_missing);
    }
    if (backend->size_bytes() < params.num_blocks * bs) {
        return std::unexpected(VolumeError::backend_too_small);
    }
    if (params.trim && !backend->supports_trim()) {
        return std::unexpected(VolumeError::trim_unsupported);
    }
    auto key = KeySlot::create();
    if (!key) {
        return std::unexpected(VolumeError::key_slot);
    }
    std::unique_ptr<VolumeEngine> engine{
        new VolumeEngine{params, std::move(backend), worker, std::move(*key)}};
    worker._engine_count.fetch_add(1);
    worker.post([e = engine.get()] { e->_worker.attach(e); });
    return engine;
}

VolumeEngine::VolumeEngine(const VolumeParams& params, std::unique_ptr<BlockBackend> backend,
                           BackendWorker& worker, KeySlot key)
    : _params{params},
      _backend{std::move(backend)},
      _worker{worker},
      _key{std::move(key)},
      _num_blocks{params.num_blocks} {}

VolumeEngine::~VolumeEngine() {
    assert(!_worker.on_worker());
    if (!_closing.load()) {
        std::promise<void> closed;
        auto f = closed.get_future();
        close([&closed] { closed.set_value(); });
        f.wait();
    }
    while (!_closed.load()) {
        std::this_thread::yield();
    }
    // A submit that raced the close may still sit in the queue holding
    // `this`: let the queue run past it.
    std::promise<void> drained;
    auto f = drained.get_future();
    _worker.post([&drained] { drained.set_value(); });
    f.wait();
}

auto VolumeEngine::submit(IoRequest request) -> void {
    if (_closing.load()) {
        finish(request, IoStatus::failed);
        return;
    }
    _worker.post([this, r = std::move(request)]() mutable {
        start(std::move(r));
        maybe_finish_close();
    });
}

auto VolumeEngine::deliver_key(XtsKey key) -> std::expected<void, KeyError> {
    assert(!_worker.on_worker());
    std::promise<std::expected<void, KeyError>> result;
    auto f = result.get_future();
    _worker.post([this, key, &result] {
        const auto fail = [this, &result](KeyError e) {
            do_drop_key();
            result.set_value(std::unexpected(e));
        };
        if (!_backend) {
            result.set_value(std::unexpected(KeyError::slot));  // closed
            return;
        }
        if (_key.holds_key()) {
            result.set_value(std::unexpected(KeyError::occupied));
            return;
        }
        if (!_key.load(key)) {
            fail(KeyError::slot);
            return;
        }
        auto held = _key.key();
        if (!held) {
            fail(KeyError::slot);
            return;
        }
        auto cipher = XtsCipher::create(*held, _params.block_size);
        if (!cipher) {
            fail(cipher.error() == XtsError::weak_key ? KeyError::rejected : KeyError::slot);
            return;
        }
        _cipher.emplace(std::move(*cipher));
        _holds_key.store(true);
        result.set_value({});
    });
    return f.get();
}

auto VolumeEngine::drop_key() -> void {
    assert(!_worker.on_worker());
    std::promise<void> done;
    auto f = done.get_future();
    _worker.post([this, &done] {
        do_drop_key();
        done.set_value();
    });
    f.wait();
}

auto VolumeEngine::with_backend(std::move_only_function<void(BlockBackend&)> task) -> bool {
    assert(!_worker.on_worker());
    if (_closing.load()) {
        return false;
    }
    std::promise<bool> ran;
    auto f = ran.get_future();
    _worker.post([this, &task, &ran] {
        if (!_backend || _closing.load()) {
            ran.set_value(false);
            return;
        }
        task(*_backend);
        ran.set_value(true);
    });
    return f.get();
}

auto VolumeEngine::grow(std::uint64_t num_blocks) -> bool {
    assert(!_worker.on_worker());
    std::promise<bool> grown;
    auto f = grown.get_future();
    _worker.post([this, num_blocks, &grown] {
        if (!_backend || _closing.load()) {
            grown.set_value(false);
            return;
        }
        const std::uint64_t bs = _params.block_size;
        if (num_blocks <= _num_blocks.load()) {
            grown.set_value(true);
            return;
        }
        if (num_blocks > std::numeric_limits<std::uint64_t>::max() / bs ||
            _backend->size_bytes() < num_blocks * bs) {
            grown.set_value(false);
            return;
        }
        _num_blocks.store(num_blocks);
        grown.set_value(true);
    });
    return f.get();
}

auto VolumeEngine::do_drop_key() noexcept -> void {
    _cipher.reset();  // EVP_CIPHER_CTX_free cleanses the key schedule
    _key.drop();
    _holds_key.store(false);
}

auto VolumeEngine::close(std::move_only_function<void()> done) -> void {
    if (_closing.exchange(true)) {
        return;
    }
    _worker.post([this, d = std::move(done)]() mutable {
        _close_done = std::move(d);
        do_drop_key();
        maybe_finish_close();
    });
}

auto VolumeEngine::maybe_finish_close() -> bool {
    if (!_close_done || _in_flight != 0 || _submitting) {
        return false;
    }
    _worker.detach(this);
    _backend.reset();
    _worker._engine_count.fetch_sub(1);
    auto done = std::move(_close_done);
    _closed.store(true);
    // The owner may destroy the engine from here on.
    done();
    return true;
}

auto VolumeEngine::backend_wake_fd() const noexcept -> int {
    return _backend ? _backend->wake_fd() : -1;
}

auto VolumeEngine::poll_backend() -> PollResult {
    if (!_backend) {
        return {};
    }
    const bool more = _backend->poll();
    const bool busy = more && _backend->wake_fd() < 0;
    if (maybe_finish_close()) {
        return {.busy = false, .closed = true};
    }
    return {.busy = busy, .closed = false};
}

auto VolumeEngine::counters() const -> VolumeCounters {
    const std::lock_guard lock{_counter_mutex};
    return _counters;
}

auto VolumeEngine::finish(IoRequest& request, IoStatus status) -> void {
    {
        const std::lock_guard lock{_counter_mutex};
        switch (status) {
            case IoStatus::ok:
                ++_counters.completed;
                break;
            case IoStatus::no_key:
                ++_counters.no_key;
                break;
            case IoStatus::unsupported:
                ++_counters.unsupported;
                break;
            case IoStatus::failed:
            case IoStatus::out_of_range:
                ++_counters.failed;
                break;
        }
    }
    auto done = std::move(request.done);
    if (done) {
        done(status);
    }
}

auto VolumeEngine::decrypt(std::uint64_t unit, std::span<std::byte> buf) -> bool {
    if (!_params.trim) {
        return _cipher->decrypt(unit, buf, buf).has_value();
    }
    // As VirtioBlkFunction: all-zero blocks stay zeros (freed or never
    // written); runs of other blocks are decrypted.
    const std::size_t lbs = _params.block_size;
    const std::size_t blocks = buf.size() / lbs;
    std::size_t b = 0;
    std::uint64_t zeros = 0;
    bool ok = true;
    while (b < blocks && ok) {
        if (all_zero(buf.subspan(b * lbs, lbs))) {
            ++zeros;
            ++b;
            continue;
        }
        std::size_t end = b + 1;
        while (end < blocks && !all_zero(buf.subspan(end * lbs, lbs))) {
            ++end;
        }
        const auto run = buf.subspan(b * lbs, (end - b) * lbs);
        ok = _cipher->decrypt(unit + b, run, run).has_value();
        b = end;
    }
    const std::lock_guard lock{_counter_mutex};
    _counters.zero_blocks += zeros;
    return ok;
}

auto VolumeEngine::start(IoRequest request) -> void {
    if (!_backend) {
        finish(request, IoStatus::failed);
        return;
    }
    const std::uint64_t bs = _params.block_size;
    const std::uint64_t blocks = _num_blocks.load();
    if (request.offset_blocks > blocks || request.num_blocks > blocks - request.offset_blocks) {
        finish(request, IoStatus::out_of_range);
        return;
    }
    const std::uint64_t offset = request.offset_blocks * bs;
    const std::uint64_t bytes = request.num_blocks * bs;

    // Wraps a backend completion: counts it, notes whether it came after
    // the submit returned, and ends the request.
    const auto submit = [this](auto&& call) {
        ++_in_flight;
        _submitting = true;
        call();
        _submitting = false;
    };
    const auto completed_late = [this] {
        --_in_flight;
        if (!_submitting) {
            const std::lock_guard lock{_counter_mutex};
            ++_counters.parked;
        }
    };

    switch (request.type) {
        case IoType::flush:
            submit([&] {
                _backend->submit_flush(
                    [this, completed_late, r = std::move(request)](BackendResult res) mutable {
                        completed_late();
                        finish(r, res ? IoStatus::ok : IoStatus::failed);
                    });
            });
            return;
        case IoType::unmap:
        case IoType::write_zeroes: {
            if (!_params.trim) {
                finish(request, IoStatus::unsupported);
                return;
            }
            if (bytes == 0) {
                finish(request, IoStatus::ok);
                return;
            }
            const bool unmap = request.type == IoType::unmap;
            submit([&] {
                auto cb = [this, completed_late,
                           r = std::move(request)](BackendResult res) mutable {
                    completed_late();
                    finish(r, res ? IoStatus::ok : IoStatus::failed);
                };
                if (unmap) {
                    _backend->submit_discard(offset, bytes, std::move(cb));
                } else {
                    _backend->submit_write_zeroes(offset, bytes, std::move(cb));
                }
            });
            return;
        }
        case IoType::read:
        case IoType::write:
            break;
    }

    if (!_cipher) {
        finish(request, IoStatus::no_key);
        return;
    }
    if (bytes > _params.max_transfer_bytes) {
        finish(request, IoStatus::out_of_range);
        return;
    }
    if (iov_bytes(request.iov) < bytes) {
        finish(request, IoStatus::failed);
        return;
    }
    if (bytes == 0) {
        finish(request, IoStatus::ok);
        return;
    }
    Bounce bounce{bytes};
    const auto buf = bounce.span();
    const std::uint64_t unit = request.offset_blocks;

    if (request.type == IoType::write) {
        gather(request.iov, buf);
        if (!_cipher->encrypt(unit, buf, buf)) {
            finish(request, IoStatus::failed);
            return;
        }
        submit([&] {
            _backend->submit_write(offset, buf,
                                   [this, completed_late, b = std::move(bounce),
                                    r = std::move(request)](BackendResult res) mutable {
                                       completed_late();
                                       finish(r, res ? IoStatus::ok : IoStatus::failed);
                                   });
        });
        return;
    }

    submit([&] {
        _backend->submit_read(offset, buf,
                              [this, completed_late, unit, buf, b = std::move(bounce),
                               r = std::move(request)](BackendResult res) mutable {
                                  completed_late();
                                  // The key may have gone while the read ran.
                                  if (!res || !_cipher || !decrypt(unit, buf)) {
                                      finish(r, IoStatus::failed);
                                      return;
                                  }
                                  scatter(buf, r.iov);
                                  finish(r, IoStatus::ok);
                              });
    });
}

}  // namespace ak::oar::blk
