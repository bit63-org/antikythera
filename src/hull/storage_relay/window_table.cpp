// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/window_table.hpp"

#include <algorithm>
#include <utility>

#include "common/wire.hpp"
#include "hull/storage_relay/vfio_user_wire.hpp"

namespace ak::hull::storage_relay {

namespace {

constexpr std::size_t table_header_size = 8;

}  // namespace

auto to_string(WindowError e) noexcept -> const char* {
    switch (e) {
        case WindowError::truncated:
            return "truncated";
        case WindowError::bad_count:
            return "bad window count";
        case WindowError::bad_size:
            return "bad window size";
        case WindowError::reserved_set:
            return "reserved field set";
        case WindowError::duplicate_file:
            return "file named twice";
        case WindowError::duplicate_id:
            return "window ID used twice";
    }
    return "unknown";
}

auto WindowTable::make(std::vector<Window> windows) -> std::expected<WindowTable, WindowError> {
    if (windows.empty() || windows.size() > max_windows) {
        return std::unexpected(WindowError::bad_count);
    }
    for (std::size_t i = 0; i < windows.size(); ++i) {
        const auto& w = windows[i];
        if (w.size == 0 || w.size % page_size != 0) {
            return std::unexpected(WindowError::bad_size);
        }
        for (std::size_t j = 0; j < i; ++j) {
            if (windows[j].file == w.file) {
                return std::unexpected(WindowError::duplicate_file);
            }
            if (windows[j].window == w.window) {
                return std::unexpected(WindowError::duplicate_id);
            }
        }
    }
    return WindowTable{std::move(windows)};
}

auto WindowTable::resolve(const FileId& file, std::uint64_t offset,
                          std::uint64_t size) const noexcept -> std::optional<WindowHit> {
    const auto it = std::ranges::find(_windows, file, &Window::file);
    if (it == _windows.end() || size == 0 || offset > it->size || size > it->size - offset) {
        return std::nullopt;
    }
    return WindowHit{.window = it->window, .offset = offset};
}

auto decode_window_table(std::span<const std::byte> bytes)
    -> std::expected<WindowTable, WindowError> {
    wire::Reader r{bytes};
    auto count = r.le16();
    auto rsvd16 = r.le16();
    auto rsvd32 = r.le32();
    if (!count || !rsvd16 || !rsvd32) {
        return std::unexpected(WindowError::truncated);
    }
    if (*rsvd16 != 0 || *rsvd32 != 0) {
        return std::unexpected(WindowError::reserved_set);
    }
    if (*count == 0 || *count > max_windows ||
        bytes.size() != table_header_size + (std::size_t{*count} * window_entry_size)) {
        return std::unexpected(bytes.size() <
                                       table_header_size + (std::size_t{*count} * window_entry_size)
                                   ? WindowError::truncated
                                   : WindowError::bad_count);
    }
    std::vector<Window> windows;
    windows.reserve(*count);
    for (std::uint16_t i = 0; i < *count; ++i) {
        auto dev = r.le64();
        auto ino = r.le64();
        auto size = r.le64();
        auto id = r.le32();
        auto rsvd = r.le32();
        if (!dev || !ino || !size || !id || !rsvd) {
            return std::unexpected(WindowError::truncated);
        }
        if (*rsvd != 0) {
            return std::unexpected(WindowError::reserved_set);
        }
        windows.push_back(Window{.file = {.dev = *dev, .ino = *ino}, .size = *size, .window = *id});
    }
    return WindowTable::make(std::move(windows));
}

auto encode_window_table(const WindowTable& table) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.le16(static_cast<std::uint16_t>(table.windows().size()));
    w.le16(0);
    w.le32(0);
    for (const auto& win : table.windows()) {
        w.le64(win.file.dev);
        w.le64(win.file.ino);
        w.le64(win.size);
        w.le32(win.window);
        w.le32(0);
    }
    return out;
}

}  // namespace ak::hull::storage_relay
