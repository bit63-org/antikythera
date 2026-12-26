// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A tenant's memory windows (.kiro/specs/storage-vm-nvme/ Requirement 3.5,
// 4.1-4.3). hull backs a tenant's RAM with files, one per memory zone, and
// hot-adds each file to the storage VM as a window. The relay identifies
// the file behind a DMA_MAP's fd by (st_dev, st_ino) and refuses any fd
// that is not one of the files hull named: a tenant could otherwise point
// the storage VM at memory that is not its own.
//
// hull sends the table to the relay in the wire form below when it adds a
// controller, so the table is also a parser of input and is fuzzed.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

namespace ak::hull::storage_relay {

// The identity and size of an open file (from fstat).
struct FileId {
    std::uint64_t dev{};
    std::uint64_t ino{};
    auto operator==(const FileId&) const -> bool = default;
};

struct Window {
    FileId file{};
    std::uint64_t size{};    // bytes; the window covers the file from offset 0
    std::uint32_t window{};  // the storage VM's window ID
    auto operator==(const Window&) const -> bool = default;
};

// Windows per tenant: one per memory zone, and Cloud Hypervisor zones are
// few. Sixteen leaves room for hot-plugged memory zones.
inline constexpr std::size_t max_windows = 16;
inline constexpr std::size_t window_entry_size = 32;

enum class WindowError : std::uint8_t {
    truncated,
    bad_count,  // 0 or over max_windows, or trailing bytes
    bad_size,   // 0 or not a multiple of the page size
    reserved_set,
    duplicate_file,  // two entries with the same (dev, ino)
    duplicate_id,    // two entries with the same window ID
};

[[nodiscard]] auto to_string(WindowError e) noexcept -> const char*;

// Where a DMA map lands: which window, and the offset in it.
struct WindowHit {
    std::uint32_t window{};
    std::uint64_t offset{};
};

class WindowTable {
public:
    WindowTable() = default;

    // Checks the entries as decode does.
    [[nodiscard]] static auto make(std::vector<Window> windows)
        -> std::expected<WindowTable, WindowError>;

    // The window for a DMA map of [offset, offset + size) of `file`, or
    // nothing if the file is not a window or the range leaves it.
    [[nodiscard]] auto resolve(const FileId& file, std::uint64_t offset,
                               std::uint64_t size) const noexcept -> std::optional<WindowHit>;

    [[nodiscard]] auto windows() const noexcept -> std::span<const Window> { return _windows; }

private:
    explicit WindowTable(std::vector<Window> windows) : _windows{std::move(windows)} {}
    std::vector<Window> _windows{};
};

// u16 count, u16 reserved (0), u32 reserved (0), then count entries of
// {u64 dev, u64 ino, u64 size, u32 window, u32 reserved (0)},
// little-endian.
[[nodiscard]] auto decode_window_table(std::span<const std::byte> bytes)
    -> std::expected<WindowTable, WindowError>;
auto encode_window_table(const WindowTable& table) -> std::vector<std::byte>;

}  // namespace ak::hull::storage_relay
