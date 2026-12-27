// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// One volume's data path off the I/O thread (.kiro/specs/storage-vm-nvme/
// task 7, design "Storage VM back ends"): XTS under the key in a KeySlot,
// then the volume's BlockBackend chain, run on a BackendWorker thread so
// the thread that submits (an SPDK reactor, in the storage VM) never
// blocks on a backend or spends its time in AES.
//
// The rules are VirtioBlkFunction's: the key lives in a KeySlot (locked,
// not dumpable, wiped on drop_key and close); each XTS data unit is one
// logical block and its number is the block number; with trim on, an
// all-zero ciphertext block reads back as zeros (freed or never written);
// a read that finishes after its key was dropped fails rather than
// returning ciphertext; bounce buffers are wiped when a request ends. The
// owner check stays where oar-blk does it, at attach against the volume
// header, before the backend reaches the engine.
//
// Threads. A BackendWorker owns one thread, which is the "role thread" of
// every backend attached to it: it submits to them, polls them, and runs
// their completions. An engine's state is touched only there. submit(),
// deliver_key(), drop_key() and close() may be called from any other
// thread; submit()'s completion runs on the worker, so the SPDK module
// hands it back to the reactor. A backend serves one request at a time if
// it is synchronous, so a pool of workers spreads volumes, not requests.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <thread>
#include <vector>

#include <sys/uio.h>

#include "oar/blk/key_slot.hpp"
#include "oar/blk/virtio_blk_function.hpp"
#include "oar/blk/xts_cipher.hpp"

namespace ak::oar::blk {

class VolumeEngine;

// A thread that runs volume engines' backend work.
class BackendWorker {
public:
    using Task = std::move_only_function<void()>;

    // Starts the thread; null if its eventfd or epoll set cannot be made.
    [[nodiscard]] static auto create() -> std::unique_ptr<BackendWorker>;

    BackendWorker(const BackendWorker&) = delete;
    auto operator=(const BackendWorker&) -> BackendWorker& = delete;
    BackendWorker(BackendWorker&&) = delete;
    auto operator=(BackendWorker&&) -> BackendWorker& = delete;
    // Stops and joins the thread. Every engine must be closed first.
    ~BackendWorker();

    // Runs `task` on the worker thread, after the tasks posted before it.
    auto post(Task task) -> void;
    // Engines attached (and not yet closed): how a pool picks a worker.
    [[nodiscard]] auto engines() const noexcept -> std::size_t { return _engine_count.load(); }
    [[nodiscard]] auto on_worker() const noexcept -> bool {
        return std::this_thread::get_id() == _thread.get_id();
    }

private:
    friend class VolumeEngine;
    BackendWorker(int event_fd, int epoll_fd);

    auto run() -> void;
    // Worker thread only.
    auto attach(VolumeEngine* engine) -> void;
    auto detach(VolumeEngine* engine) -> void;

    int _event_fd;
    int _epoll_fd;
    std::mutex _mutex;
    std::deque<Task> _tasks;               // guarded by _mutex
    bool _stop{false};                     // guarded by _mutex
    std::vector<VolumeEngine*> _attached;  // worker thread only
    std::atomic<std::size_t> _engine_count{0};
    std::thread _thread;
};

// Spreads engines over a fixed set of workers: each new engine goes to the
// worker with the fewest.
class BackendWorkerPool {
public:
    // nullopt if a worker cannot start; `threads` 1 or more.
    [[nodiscard]] static auto create(std::size_t threads) -> std::optional<BackendWorkerPool>;
    [[nodiscard]] auto pick() -> BackendWorker&;
    [[nodiscard]] auto size() const noexcept -> std::size_t { return _workers.size(); }

private:
    std::vector<std::unique_ptr<BackendWorker>> _workers;
};

enum class IoType : std::uint8_t {
    read,
    write,
    flush,
    unmap,
    write_zeroes
};

enum class IoStatus : std::uint8_t {
    ok,
    failed,        // the backend failed it, or its key went while it ran
    no_key,        // read or write with no key held
    out_of_range,  // past the volume's end, or longer than max_transfer_bytes
    unsupported,   // unmap or write zeroes on a volume without trim
};

[[nodiscard]] auto to_string(IoStatus s) noexcept -> const char*;

// One request, in logical blocks. `iov` is the data of a read or write
// (it must cover num_blocks * block_size bytes) and stays valid until
// `done` has run, which happens exactly once, on the worker thread.
struct IoRequest {
    IoType type{IoType::read};
    std::uint64_t offset_blocks{0};
    std::uint64_t num_blocks{0};
    std::vector<iovec> iov{};
    std::move_only_function<void(IoStatus)> done{};
};

struct VolumeParams {
    std::uint32_t block_size{data_unit_4k};  // 512 or 4096: the XTS data unit
    std::uint64_t num_blocks{0};
    // Largest read or write; each request in flight holds a bounce buffer
    // this big at most. 1 to max_bounce_bytes, a whole number of blocks.
    std::uint32_t max_transfer_bytes{1U << 20U};
    // Unmap and write zeroes, for a backend that frees space.
    bool trim{false};
};

enum class VolumeError : std::uint8_t {
    bad_block_size,     // not 512 or 4096
    bad_transfer,       // max_transfer_bytes 0, past max_bounce_bytes, or not whole blocks
    empty,              // num_blocks 0, or its byte size overflows
    backend_missing,    // no backend
    backend_too_small,  // the backend holds less than num_blocks * block_size
    trim_unsupported,   // trim asked of a backend that cannot free space
    key_slot,           // the KeySlot could not be created
};

[[nodiscard]] auto to_string(VolumeError e) noexcept -> const char*;

struct VolumeCounters {
    std::uint64_t completed{0};    // requests that ended ok
    std::uint64_t failed{0};       // ended failed or out_of_range
    std::uint64_t no_key{0};       // refused for want of a key
    std::uint64_t unsupported{0};  // trim on a volume without it
    std::uint64_t zero_blocks{0};  // blocks read back as zeros (trim only)
    std::uint64_t parked{0};       // backend requests that finished after their submit
};

class VolumeEngine {
public:
    [[nodiscard]] static auto create(const VolumeParams& params,
                                     std::unique_ptr<BlockBackend> backend, BackendWorker& worker)
        -> std::expected<std::unique_ptr<VolumeEngine>, VolumeError>;

    VolumeEngine(const VolumeEngine&) = delete;
    auto operator=(const VolumeEngine&) -> VolumeEngine& = delete;
    VolumeEngine(VolumeEngine&&) = delete;
    auto operator=(VolumeEngine&&) -> VolumeEngine& = delete;
    // Closes and waits if close() was not called; not on the worker.
    ~VolumeEngine();

    // Hands a request to the worker. After close() the request ends
    // failed at once, on the calling thread. Not after the destructor has
    // begun.
    auto submit(IoRequest request) -> void;

    // The volume key, from helm over the sideband. Waits for the worker.
    [[nodiscard]] auto deliver_key(XtsKey key) -> std::expected<void, KeyError>;
    // Wipes the key (helm's drop_key, FLR, detach). Waits for the worker.
    auto drop_key() -> void;
    [[nodiscard]] auto holds_key() const noexcept -> bool { return _holds_key.load(); }

    // Drops the key, lets the backend's requests in flight finish, then
    // destroys the backend; `done` runs on the worker once that is over.
    // Requests submitted afterwards end failed. Once only.
    auto close(std::move_only_function<void()> done) -> void;

    // Runs `task` on the worker with the backend (a network volume's new
    // route, a renewed certificate, its faults) and waits; false, without
    // running it, once the engine is closing. Not on the worker.
    auto with_backend(std::move_only_function<void(BlockBackend&)> task) -> bool;
    // Grows the volume to `num_blocks` (a network volume whose capacity
    // went up): requests submitted after this returns may use the new
    // blocks. False if the backend holds less or the engine is closing;
    // never shrinks (a smaller count is a no-op). Waits for the worker.
    [[nodiscard]] auto grow(std::uint64_t num_blocks) -> bool;

    // num_blocks is the creation size: grow() changes only the worker's copy.
    [[nodiscard]] auto params() const noexcept -> const VolumeParams& { return _params; }
    [[nodiscard]] auto num_blocks() const noexcept -> std::uint64_t { return _num_blocks.load(); }
    [[nodiscard]] auto counters() const -> VolumeCounters;

private:
    VolumeEngine(const VolumeParams& params, std::unique_ptr<BlockBackend> backend,
                 BackendWorker& worker, KeySlot key);

    friend class BackendWorker;
    // Worker thread only.
    auto start(IoRequest request) -> void;
    auto finish(IoRequest& request, IoStatus status) -> void;
    auto decrypt(std::uint64_t unit, std::span<std::byte> buf) -> bool;
    struct PollResult {
        bool busy{false};    // work in flight on a backend with no wake fd
        bool closed{false};  // the engine finished closing: touch it no more
    };
    auto poll_backend() -> PollResult;
    // Finishes a close once nothing is in flight; true when it did. Never
    // from inside a backend's submit or poll, since it destroys the backend.
    auto maybe_finish_close() -> bool;
    auto do_drop_key() noexcept -> void;
    [[nodiscard]] auto backend_wake_fd() const noexcept -> int;

    VolumeParams _params;
    std::unique_ptr<BlockBackend> _backend;  // worker only; null once closed
    BackendWorker& _worker;
    KeySlot _key;                      // worker only
    std::optional<XtsCipher> _cipher;  // worker only
    std::atomic<bool> _holds_key{false};
    std::atomic<std::uint64_t> _num_blocks{0};  // grows; set by the worker
    std::atomic<bool> _closing{false};
    std::size_t _in_flight{0};                    // worker only: backend requests not yet done
    bool _submitting{false};                      // worker only: inside a backend submit
    bool _attached{false};                        // worker only: in the worker's set
    std::move_only_function<void()> _close_done;  // worker only
    std::atomic<bool> _closed{false};

    mutable std::mutex _counter_mutex;
    VolumeCounters _counters;  // guarded by _counter_mutex
};

}  // namespace ak::oar::blk
