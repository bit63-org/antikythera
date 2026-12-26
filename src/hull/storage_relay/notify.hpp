// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Phase 1 interrupts (.kiro/specs/storage-vm-nvme/ design, "Interrupts";
// Requirement 4.5): the storage VM sends batches of notify records on the
// relay's notify vsock port, and the relay writes the tenant's irqfd for
// each. The stream is untrusted, so the reader checks every frame.
//
// Frame, little-endian: u16 count (1..max_notify_records), u16 reserved
// (0), then count records of {u32 controller, u32 slot}. A slot is
// (irq index << 16) | vector, as the relay numbered it in the rewritten
// DEVICE_SET_IRQS (see notify_slot()).

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

namespace ak::hull::storage_relay {

inline constexpr std::size_t notify_header_size = 4;
inline constexpr std::size_t notify_record_size = 8;
// One reactor poll's completions; more is a misbehaving storage VM.
inline constexpr std::size_t max_notify_records = 512;
inline constexpr std::size_t max_notify_frame_size =
    notify_header_size + (max_notify_records * notify_record_size);

struct NotifyRecord {
    std::uint32_t controller{};
    std::uint32_t slot{};
    auto operator==(const NotifyRecord&) const -> bool = default;
};

[[nodiscard]] constexpr auto notify_slot(std::uint32_t index, std::uint32_t vector) noexcept
    -> std::uint32_t {
    return (index << 16U) | (vector & 0xFFFFU);
}

enum class NotifyError : std::uint8_t {
    bad_count,  // 0 or over max_notify_records
    reserved_set,
};

[[nodiscard]] auto to_string(NotifyError e) noexcept -> const char*;

// A whole frame.
[[nodiscard]] auto decode_notify_frame(std::span<const std::byte> bytes)
    -> std::expected<std::vector<NotifyRecord>, NotifyError>;
auto encode_notify_frame(std::span<const NotifyRecord> records) -> std::vector<std::byte>;

// Reassembles frames from a byte stream. feed() appends bytes and returns
// the records of every complete frame; after an error the stream is out of
// step and the relay drops the connection, so later calls keep failing.
class NotifyReader {
public:
    [[nodiscard]] auto feed(std::span<const std::byte> bytes)
        -> std::expected<std::vector<NotifyRecord>, NotifyError>;

    [[nodiscard]] auto buffered() const noexcept -> std::size_t { return _buffer.size(); }

private:
    std::vector<std::byte> _buffer{};
    bool _failed{false};
    NotifyError _error{NotifyError::bad_count};
};

}  // namespace ak::hull::storage_relay
