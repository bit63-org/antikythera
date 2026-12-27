// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/overlay.hpp"

#include <algorithm>
#include <cerrno>
#include <functional>
#include <limits>
#include <utility>

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include "objstore/file_io.hpp"
#include "oar/blk/virtio_blk_function.hpp"

namespace ak::oar::blk {

namespace {
constexpr unsigned word_bits = 64;
constexpr std::uint64_t one = 1;
constexpr int wait_ms = 1000;

// A sparse O_TMPFILE: never linked, so closing it or a crash frees it.
class FileOverlayStorage final : public OverlayStorage {
public:
    explicit FileOverlayStorage(int fd) noexcept : _fd{fd} {}
    FileOverlayStorage(const FileOverlayStorage&) = delete;
    auto operator=(const FileOverlayStorage&) -> FileOverlayStorage& = delete;
    FileOverlayStorage(FileOverlayStorage&&) = delete;
    auto operator=(FileOverlayStorage&&) -> FileOverlayStorage& = delete;
    ~FileOverlayStorage() override { ::close(_fd); }

    auto read(std::uint64_t offset, std::span<std::byte> out) -> bool override {
        const auto got = objstore::file_io::pread_all(_fd, out, static_cast<off_t>(offset));
        return got && *got == out.size();
    }
    auto write(std::uint64_t offset, std::span<const std::byte> in) -> bool override {
        return objstore::file_io::pwrite_all(_fd, in, static_cast<off_t>(offset)).has_value();
    }
    auto discard_all(std::uint64_t size_bytes) -> void override {
        // The blocks are unreadable without the dropped key either way;
        // this gives the space back.
        static_cast<void>(::fallocate(_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0,
                                      static_cast<off_t>(size_bytes)));
    }

private:
    int _fd;
};

class BackendOverlayStorage final : public OverlayStorage {
public:
    explicit BackendOverlayStorage(std::unique_ptr<BlockBackend> backend) noexcept
        : _backend{std::move(backend)} {}

    auto read(std::uint64_t offset, std::span<std::byte> out) -> bool override {
        return wait(
            [&](BackendCompletion done) { _backend->submit_read(offset, out, std::move(done)); });
    }
    auto write(std::uint64_t offset, std::span<const std::byte> in) -> bool override {
        return wait(
            [&](BackendCompletion done) { _backend->submit_write(offset, in, std::move(done)); });
    }
    auto discard_all(std::uint64_t size_bytes) -> void override {
        if (_backend->supports_trim()) {
            static_cast<void>(wait([&](BackendCompletion done) {
                _backend->submit_discard(0, size_bytes, std::move(done));
            }));
        }
    }

private:
    // Submits through `submit`, then polls until its completion ran.
    auto wait(const std::function<void(BackendCompletion)>& submit) -> bool {
        bool finished = false;
        bool ok = false;
        submit([&finished, &ok](BackendResult r) {
            finished = true;
            ok = r.has_value();
        });
        while (!finished) {
            if (const int fd = _backend->wake_fd(); fd >= 0) {
                pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
                static_cast<void>(::poll(&p, 1, wait_ms));
            }
            static_cast<void>(_backend->poll());
        }
        return ok;
    }

    std::unique_ptr<BlockBackend> _backend;
};

}  // namespace

auto backend_overlay_storage(std::unique_ptr<BlockBackend> backend)
    -> std::shared_ptr<OverlayStorage> {
    return std::make_shared<BackendOverlayStorage>(std::move(backend));
}

auto to_string(OverlayError e) noexcept -> const char* {
    switch (e) {
        case OverlayError::full:
            return "full";
        case OverlayError::out_of_range:
            return "out_of_range";
        case OverlayError::io:
            return "io";
    }
    return "unknown";
}

Overlay::Overlay(std::shared_ptr<OverlayStorage> storage, std::uint64_t size, std::uint32_t block,
                 std::uint64_t limit_blocks)
    : _storage{std::move(storage)},
      _size{size},
      _block{block},
      _limit_blocks{limit_blocks},
      _bits(((size / block) + word_bits - 1) / word_bits) {}

Overlay::~Overlay() = default;

namespace {

auto valid(std::uint64_t size_bytes, std::uint32_t logical_block_size) -> bool {
    return (logical_block_size == 512 || logical_block_size == 4096) && size_bytes != 0 &&
           size_bytes % logical_block_size == 0 &&
           size_bytes <= static_cast<std::uint64_t>(std::numeric_limits<off_t>::max());
}

auto limit_blocks(std::uint64_t size_bytes, std::uint32_t logical_block_size,
                  std::uint64_t limit_bytes) -> std::uint64_t {
    const std::uint64_t blocks = size_bytes / logical_block_size;
    return limit_bytes == 0 ? blocks : limit_bytes / logical_block_size;
}

}  // namespace

auto Overlay::create(std::shared_ptr<OverlayStorage> storage, std::uint64_t size_bytes,
                     std::uint32_t logical_block_size, std::uint64_t limit_bytes)
    -> std::expected<std::unique_ptr<Overlay>, int> {
    if (!storage || !valid(size_bytes, logical_block_size)) {
        return std::unexpected(EINVAL);
    }
    // An earlier attachment's blocks (a crash before it discarded them)
    // are unreadable now, but still hold space.
    storage->discard_all(size_bytes);
    return std::unique_ptr<Overlay>(
        new Overlay(std::move(storage), size_bytes, logical_block_size,
                    limit_blocks(size_bytes, logical_block_size, limit_bytes)));
}

auto Overlay::create(const std::filesystem::path& dir, std::uint64_t size_bytes,
                     std::uint32_t logical_block_size, std::uint64_t limit_bytes)
    -> std::expected<std::unique_ptr<Overlay>, int> {
    if (!valid(size_bytes, logical_block_size)) {
        return std::unexpected(EINVAL);
    }
    const int fd = ::open(dir.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        return std::unexpected(errno);
    }
    if (::ftruncate(fd, static_cast<off_t>(size_bytes)) != 0) {
        const int err = errno;
        ::close(fd);
        return std::unexpected(err);
    }
    return std::unique_ptr<Overlay>(
        new Overlay(std::make_shared<FileOverlayStorage>(fd), size_bytes, logical_block_size,
                    limit_blocks(size_bytes, logical_block_size, limit_bytes)));
}

auto Overlay::written(std::uint64_t block) const noexcept -> bool {
    const std::uint64_t word = block / word_bits;
    return word < _bits.size() && (_bits[word] & (one << (block % word_bits))) != 0;
}

auto Overlay::check(std::uint64_t offset, std::size_t len) const noexcept -> bool {
    return len != 0 && offset % _block == 0 && len % _block == 0 && offset <= _size &&
           len <= _size - offset;
}

auto Overlay::read(std::uint64_t offset, std::span<std::byte> out) const
    -> std::expected<void, OverlayError> {
    if (!check(offset, out.size())) {
        return std::unexpected(OverlayError::out_of_range);
    }
    if (!_storage->read(offset, out)) {
        return std::unexpected(OverlayError::io);
    }
    return {};
}

auto Overlay::write(std::uint64_t offset, std::span<const std::byte> in)
    -> std::expected<void, OverlayError> {
    if (!check(offset, in.size())) {
        return std::unexpected(OverlayError::out_of_range);
    }
    const std::uint64_t first = offset / _block;
    const std::uint64_t n = in.size() / _block;
    std::uint64_t fresh = 0;
    for (std::uint64_t b = first; b < first + n; ++b) {
        fresh += written(b) ? 0U : 1U;
    }
    if (_count + fresh > _limit_blocks) {
        return std::unexpected(OverlayError::full);
    }
    if (!_storage->write(offset, in)) {
        return std::unexpected(OverlayError::io);
    }
    for (std::uint64_t b = first; b < first + n; ++b) {
        _bits[b / word_bits] |= one << (b % word_bits);
    }
    _count += fresh;
    return {};
}

auto Overlay::discard() -> void {
    std::ranges::fill(_bits, 0);
    _count = 0;
    _storage->discard_all(_size);
}

}  // namespace ak::oar::blk
