// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The backend behind a network attachment's function, holding one volume,
// or two during a mirror migration (kythira .kiro/specs/khold-block-service/
// task 19, Requirement 15.3; design "Mirror migration between backends").
//
// Single, it passes every operation to its one end. add_target() starts the
// mirror: from then on writes, discards, write-zeroes and flushes go to
// both ends and complete when both have, failing if either fails, so the
// guest never sees an acknowledged write that only one end holds; reads go
// to the source alone. A write still in flight when the mirror starts is
// sent to the target too, so every write the guest has yet to see
// acknowledged lands on both: what was acknowledged before is the
// copier's to move.
//
// Each end takes the writes that overlap one another in the order the
// guest submitted them: a write waits for every earlier overlapping write
// on that end to finish first. Otherwise two concurrent writes to one block
// could land in different orders on the two ends, and the guest would read
// a different value after cut-over than before without writing anything.
//
// cut_over() makes the target the only end; drop_target() keeps the
// source alone (a stopped migration). The end that goes is destroyed at
// once, which drops its pending completions: an operation that waited on
// it now waits only on the survivor, and a read in flight on a source cut
// over is sent again to the target. Operations those calls finish complete
// in the next poll(), never inside the call.
//
// `trim` is what the function in front offers. An end that cannot free
// space (a hold volume) takes a discard or write-zeroes as a write of zero
// bytes (ciphertext), in pieces of at most zero_piece_bytes; the function
// returns all-zero ciphertext to the guest as zeros when it offers trim,
// so the range reads back the same from either end.
//
// The role thread owns it, as the ends require. wake_fd() is an epoll set
// holding both ends' descriptors and its own, so it stays the same
// descriptor for the backend's life.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <span>
#include <vector>

#include "oar/blk/virtio_blk_function.hpp"

namespace ak::oar::blk {

inline constexpr std::size_t zero_piece_bytes = 1U << 20U;

struct MirrorCounters {
    std::uint64_t mirrored{0};     // writing operations sent to both ends
    std::uint64_t resent{0};       // in flight when the mirror started, sent to the target too
    std::uint64_t reread{0};       // reads sent again to the target at cut-over
    std::uint64_t ordered{0};      // dispatches that waited for an earlier overlapping write
    std::uint64_t zero_filled{0};  // discards and write-zeroes written as zeros
};

class MirrorBackend final : public BlockBackend {
public:
    // Null without a source, or if the descriptors cannot be made.
    [[nodiscard]] static auto create(std::unique_ptr<BlockBackend> source, bool trim)
        -> std::unique_ptr<MirrorBackend>;

    MirrorBackend(const MirrorBackend&) = delete;
    auto operator=(const MirrorBackend&) -> MirrorBackend& = delete;
    MirrorBackend(MirrorBackend&&) = delete;
    auto operator=(MirrorBackend&&) -> MirrorBackend& = delete;
    ~MirrorBackend() override;

    // Starts the mirror. False (and `target` is dropped) if one is already
    // running, or `target` is null, smaller than the source or its
    // descriptor cannot be watched.
    [[nodiscard]] auto add_target(std::unique_ptr<BlockBackend> target) -> bool;
    // The target alone serves; the source is destroyed. No-op unless
    // mirroring.
    auto cut_over() -> void;
    // The source alone serves; the target is destroyed. No-op unless
    // mirroring.
    auto drop_target() -> void;

    [[nodiscard]] auto mirroring() const noexcept -> bool { return _ends[1] != nullptr; }
    [[nodiscard]] auto source() const noexcept -> BlockBackend& { return *_ends[0]; }
    [[nodiscard]] auto target() const noexcept -> BlockBackend* { return _ends[1].get(); }
    [[nodiscard]] auto counters() const noexcept -> const MirrorCounters& { return _counters; }

    // BlockBackend
    [[nodiscard]] auto size_bytes() const noexcept -> std::uint64_t override;
    auto submit_read(std::uint64_t offset, std::span<std::byte> out, BackendCompletion done)
        -> void override;
    auto submit_write(std::uint64_t offset, std::span<const std::byte> in, BackendCompletion done)
        -> void override;
    auto submit_flush(BackendCompletion done) -> void override;
    [[nodiscard]] auto supports_trim() const noexcept -> bool override { return _trim; }
    auto submit_discard(std::uint64_t offset, std::uint64_t length, BackendCompletion done)
        -> void override;
    auto submit_write_zeroes(std::uint64_t offset, std::uint64_t length, BackendCompletion done)
        -> void override;
    [[nodiscard]] auto poll() -> bool override;
    [[nodiscard]] auto wake_fd() const noexcept -> int override { return _epoll; }

private:
    enum class Kind : std::uint8_t {
        read,
        write,
        flush,
        discard,
        zeroes
    };

    // One end's part of an operation.
    struct Part {
        bool wanted{false};
        bool sent{false};
        bool done{false};
        bool waited{false};  // held back once by an earlier overlapping write
        BackendResult result{};
        // A zero fill: bytes written so far, the piece in flight, and
        // whether that piece completed inside its submit.
        std::uint64_t piece{0};
        std::size_t piece_len{0};
        bool filling{false};
        bool returned{false};
    };

    struct Op {
        Kind kind{Kind::read};
        std::uint64_t offset{0};
        std::uint64_t length{0};
        std::span<std::byte> out;
        std::span<const std::byte> in;
        BackendCompletion done;
        std::array<Part, 2> parts{};  // by end index: 0 source, 1 target
    };

    MirrorBackend(std::unique_ptr<BlockBackend> source, bool trim, int epoll, int event) noexcept;

    [[nodiscard]] static auto writes(Kind k) noexcept -> bool;
    [[nodiscard]] auto watch(int fd) const noexcept -> bool;
    auto unwatch(int fd) const noexcept -> void;
    auto submit(Kind kind, std::uint64_t offset, std::uint64_t length, std::span<std::byte> out,
                std::span<const std::byte> in, BackendCompletion done) -> void;
    // Sends every part that may go now, in submission order.
    auto pump() -> void;
    // Whether an earlier writing operation overlapping `id` is still
    // unfinished on end `e`.
    [[nodiscard]] auto blocked(std::uint64_t id, std::size_t e) const -> bool;
    auto send(std::uint64_t id, std::size_t e) -> void;
    auto send_zero_piece(std::uint64_t id, std::size_t e) -> void;
    auto part_done(std::uint64_t id, std::uint64_t serial, BackendResult r) -> void;
    // Completes `id` if every wanted part is done; true if it did.
    auto finish(std::uint64_t id) -> bool;
    // An end leaves: its parts stop being wanted.
    auto forget_end(std::size_t e) -> void;
    [[nodiscard]] auto index_of(std::uint64_t serial) const noexcept -> int;
    auto signal() const noexcept -> void;

    bool _trim;
    int _epoll;
    int _event;  // readable while finished operations wait for poll()
    std::array<std::unique_ptr<BlockBackend>, 2> _ends;
    std::array<std::uint64_t, 2> _serials{};
    std::uint64_t _next_serial{1};
    std::map<std::uint64_t, Op> _ops;  // by submission order
    std::uint64_t _next_op{1};
    std::vector<std::uint64_t> _deferred;  // finished by cut_over/drop_target
    int _pumping{0};
    bool _pump_again{false};
    MirrorCounters _counters;
};

}  // namespace ak::oar::blk
