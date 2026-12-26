// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/notify.hpp"

#include "common/wire.hpp"

namespace ak::hull::storage_relay {

namespace {

struct FrameHead {
    std::uint16_t count{};
    std::uint16_t reserved{};
};

auto check_head(std::span<const std::byte> bytes) -> std::expected<FrameHead, NotifyError> {
    wire::Reader r{bytes};
    const FrameHead h{.count = r.le16().value_or(0), .reserved = r.le16().value_or(0)};
    if (h.count == 0 || h.count > max_notify_records) {
        return std::unexpected(NotifyError::bad_count);
    }
    if (h.reserved != 0) {
        return std::unexpected(NotifyError::reserved_set);
    }
    return h;
}

auto frame_size(std::uint16_t count) noexcept -> std::size_t {
    return notify_header_size + (std::size_t{count} * notify_record_size);
}

}  // namespace

auto to_string(NotifyError e) noexcept -> const char* {
    switch (e) {
        case NotifyError::bad_count:
            return "bad record count";
        case NotifyError::reserved_set:
            return "reserved field set";
    }
    return "unknown";
}

auto decode_notify_frame(std::span<const std::byte> bytes)
    -> std::expected<std::vector<NotifyRecord>, NotifyError> {
    if (bytes.size() < notify_header_size) {
        return std::unexpected(NotifyError::bad_count);
    }
    auto head = check_head(bytes.first(notify_header_size));
    if (!head) {
        return std::unexpected(head.error());
    }
    if (bytes.size() != frame_size(head->count)) {
        return std::unexpected(NotifyError::bad_count);
    }
    wire::Reader r{bytes.subspan(notify_header_size)};
    std::vector<NotifyRecord> out;
    out.reserve(head->count);
    for (std::uint16_t i = 0; i < head->count; ++i) {
        // The length check above covers every record.
        const auto controller = r.le32().value_or(0);
        const auto slot = r.le32().value_or(0);
        out.push_back(NotifyRecord{.controller = controller, .slot = slot});
    }
    return out;
}

auto encode_notify_frame(std::span<const NotifyRecord> records) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.le16(static_cast<std::uint16_t>(records.size()));
    w.le16(0);
    for (const auto& rec : records) {
        w.le32(rec.controller);
        w.le32(rec.slot);
    }
    return out;
}

auto NotifyReader::feed(std::span<const std::byte> bytes)
    -> std::expected<std::vector<NotifyRecord>, NotifyError> {
    if (_failed) {
        return std::unexpected(_error);
    }
    _buffer.insert(_buffer.end(), bytes.begin(), bytes.end());
    std::vector<NotifyRecord> out;
    std::size_t used = 0;
    while (_buffer.size() - used >= notify_header_size) {
        const std::span<const std::byte> rest{_buffer.data() + used, _buffer.size() - used};
        auto head = check_head(rest.first(notify_header_size));
        if (!head) {
            _failed = true;
            _error = head.error();
            _buffer.clear();
            return std::unexpected(_error);
        }
        const auto size = frame_size(head->count);
        if (rest.size() < size) {
            break;
        }
        auto records = decode_notify_frame(rest.first(size));
        if (!records) {
            _failed = true;
            _error = records.error();
            _buffer.clear();
            return std::unexpected(_error);
        }
        out.insert(out.end(), records->begin(), records->end());
        used += size;
    }
    _buffer.erase(_buffer.begin(), _buffer.begin() + static_cast<std::ptrdiff_t>(used));
    return out;
}

}  // namespace ak::hull::storage_relay
