// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What hull and the storage VM agree on about a storage VM's devices
// (.kiro/specs/storage-vm-nvme/ tasks 5 and 9, design "Windows and the
// relay"): where its memory windows and doorbell pages sit on its PCI
// segments, its vsock ports, and the window record.
//
// Window n (1..max_storage_vm_windows) is VMM device "ak-win-<n>" at PCI
// segment 1 + (n - 1) / 31, device 1 + (n - 1) % 31 (device 0 of a segment
// is its host bridge). Function f's doorbell page is device "ak-db-<f>" at
// segment 3 + f / 31, device 1 + f % 31. Both are ivshmem devices whose
// memory is BAR2, which the storage VM maps through sysfs (`resource2`).
//
// The window record tells the storage VM which windows function f's
// tenant may map. hull writes it into the storage VM's record table before
// it hands the controller to the relay, and zeroes it when the function
// detaches. The table is one file per storage VM (device "ak-rec" at
// storage_vm_record_slot), slot f at storage_vm_record_offset(f), which
// only hull and the storage VM's VMM open: the tenant's VMM is given its
// doorbell file, whole, and could write anything in it, so no record may
// live there. The storage VM reads the record each time a client attaches
// and adds exactly those windows to the controller's vfio-user context, so
// a controller resolves only its own tenant's windows even if the relay
// or the tenant's VMM were wrong.
//
// Record (little-endian, at its slot's offset 0):
//   0x00  magic    u32  'AKWR'
//   0x04  version  u16  1
//   0x06  count    u16  1..max_record_windows
//   0x08  windows  [count] u32, each 1..max_storage_vm_windows, no repeats
// then zero up to window_record_size. An all-zero slot means no tenant.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>
#include <vector>

#include "common/wire.hpp"

namespace ak::proto {

inline constexpr std::uint32_t storage_vm_cid = 3;
inline constexpr std::uint32_t storage_vm_host_cid = 2;
// Function f's controller listens on storage_vm_controller_port(f); the
// storage VM connects out to the notify port (docs/storage-vm-relay.md
// "Notify protocol") and listens on the oar-blk sideband port.
inline constexpr std::uint32_t storage_vm_notify_port = 2049;
inline constexpr std::uint32_t storage_vm_sideband_port = 2050;
// The storage VM connects out to the heartbeat port and writes one byte
// per storage_vm_heartbeat_interval, each after a round trip through its
// SPDK reactor, so a wedged reactor stops the beat (Requirement 7.1).
inline constexpr std::uint32_t storage_vm_heartbeat_port = 2051;
inline constexpr std::uint32_t storage_vm_heartbeat_interval_ms = 5000;
inline constexpr std::uint32_t storage_vm_controller_port_base = 4096;
[[nodiscard]] constexpr auto storage_vm_controller_port(std::uint16_t function) noexcept
    -> std::uint32_t {
    return storage_vm_controller_port_base + function;
}

inline constexpr std::uint32_t max_storage_vm_windows = 62;
inline constexpr std::uint16_t storage_vm_pci_segments = 6;
// One doorbell page per function: NVMe BAR0 as SPDK's vfio-user transport
// lays it out, doorbells from 0x1000.
inline constexpr std::uint64_t storage_vm_doorbell_size = 0x4000;

struct PciSlot {
    std::uint16_t segment{0};
    std::uint8_t device{0};
    friend auto operator==(const PciSlot&, const PciSlot&) -> bool = default;
};

inline constexpr std::uint32_t storage_vm_devices_per_segment = 31;

// `window` is 1..max_storage_vm_windows.
[[nodiscard]] constexpr auto storage_vm_window_slot(std::uint32_t window) noexcept -> PciSlot {
    const auto n = window - 1;
    return PciSlot{.segment = static_cast<std::uint16_t>(1 + (n / storage_vm_devices_per_segment)),
                   .device = static_cast<std::uint8_t>(1 + (n % storage_vm_devices_per_segment))};
}

[[nodiscard]] constexpr auto storage_vm_doorbell_slot(std::uint16_t function) noexcept -> PciSlot {
    return PciSlot{
        .segment = static_cast<std::uint16_t>(3 + (function / storage_vm_devices_per_segment)),
        .device = static_cast<std::uint8_t>(1 + (function % storage_vm_devices_per_segment))};
}

// The record table: a slot per function, each holding one record.
inline constexpr std::uint16_t max_storage_vm_functions = 64;  // hull.conf's storage-vm functions
inline constexpr std::uint64_t storage_vm_record_stride = 128;
inline constexpr std::uint64_t storage_vm_record_table_size =
    max_storage_vm_functions * storage_vm_record_stride;
// Past the doorbells (function 63's is segment 5, device 2).
inline constexpr PciSlot storage_vm_record_slot{.segment = 5, .device = 31};
[[nodiscard]] constexpr auto storage_vm_record_offset(std::uint16_t function) noexcept
    -> std::uint64_t {
    return std::uint64_t{function} * storage_vm_record_stride;
}

// The notify device (hull's Cloud Hypervisor patch 0003, task 12): VMM
// device "ak-ntf", BAR0 a row of 4-byte doorbells, storage_vm_notify_vectors
// per function. hull wires doorbell storage_vm_notify_slot(f, v) to the
// irqfd of MSI-X vector v of function f's tenant; the storage VM raises
// that vector with a store there (libvfio-user patch 0006), which KVM
// turns into the tenant's interrupt. The storage VM maps BAR0 through
// sysfs `resource0`.
inline constexpr std::string_view storage_vm_notify_id = "ak-ntf";
inline constexpr PciSlot storage_vm_notify_device{.segment = 5, .device = 30};
inline constexpr std::uint32_t storage_vm_notify_vectors = 64;
inline constexpr std::uint32_t storage_vm_notify_slots =
    std::uint32_t{max_storage_vm_functions} * storage_vm_notify_vectors;
[[nodiscard]] constexpr auto storage_vm_notify_slot(std::uint16_t function,
                                                    std::uint32_t vector) noexcept
    -> std::uint32_t {
    return (std::uint32_t{function} * storage_vm_notify_vectors) + vector;
}
static_assert(storage_vm_doorbell_slot(max_storage_vm_functions - 1).segment <
                  storage_vm_notify_device.segment ||
              storage_vm_doorbell_slot(max_storage_vm_functions - 1).device <
                  storage_vm_notify_device.device);

// The held word, the last 4 bytes of a function's slot: hull sets it to
// window_held_magic when it opens the function's windows, and the storage
// VM zeroes it once the function's controller is gone and it has let go
// of the windows (StorageVmEndpoints::release). hull takes a window out of
// the storage VM only when no slot of its tenant's is held: an ivshmem
// device unplugged while the storage VM still maps it is revoked under
// SPDK, and a late DMA there kills the storage VM with SIGBUS.
inline constexpr std::uint64_t window_held_offset = storage_vm_record_stride - 4;
inline constexpr std::uint32_t window_held_magic = 0x4857'4B41;  // "AKWH" as little-endian bytes
[[nodiscard]] constexpr auto storage_vm_held_offset(std::uint16_t function) noexcept
    -> std::uint64_t {
    return storage_vm_record_offset(function) + window_held_offset;
}

inline constexpr std::uint32_t window_record_magic = 0x5257'4B41;  // "AKWR" as little-endian bytes
inline constexpr std::uint16_t window_record_version = 1;
// The relay's own limit on a tenant's windows (hull/storage_relay/
// window_table.hpp max_windows).
inline constexpr std::size_t max_record_windows = 16;
inline constexpr std::size_t window_record_size = 8 + (4 * max_record_windows);
static_assert(window_record_size <= window_held_offset);
static_assert(storage_vm_doorbell_slot(max_storage_vm_functions - 1).segment <
                  storage_vm_record_slot.segment ||
              storage_vm_doorbell_slot(max_storage_vm_functions - 1).device <
                  storage_vm_record_slot.device);

enum class WindowRecordError : std::uint8_t {
    truncated,       // fewer than window_record_size bytes
    empty,           // the page is all zero: no tenant
    bad_magic,       //
    bad_version,     //
    bad_count,       // 0 or over max_record_windows
    bad_window,      // 0, over max_storage_vm_windows, or repeated
    trailing_bytes,  // non-zero after the last window
};

[[nodiscard]] constexpr auto to_string(WindowRecordError e) noexcept -> const char* {
    switch (e) {
        case WindowRecordError::truncated:
            return "truncated";
        case WindowRecordError::empty:
            return "empty";
        case WindowRecordError::bad_magic:
            return "bad_magic";
        case WindowRecordError::bad_version:
            return "bad_version";
        case WindowRecordError::bad_count:
            return "bad_count";
        case WindowRecordError::bad_window:
            return "bad_window";
        case WindowRecordError::trailing_bytes:
            return "trailing_bytes";
    }
    return "unknown";
}

[[nodiscard]] inline auto valid_record_windows(std::span<const std::uint32_t> windows) noexcept
    -> bool {
    if (windows.empty() || windows.size() > max_record_windows) {
        return false;
    }
    for (std::size_t i = 0; i < windows.size(); ++i) {
        const auto w = windows[i];
        if (w == 0 || w > max_storage_vm_windows ||
            std::find(windows.begin(), windows.begin() + static_cast<std::ptrdiff_t>(i), w) !=
                windows.begin() + static_cast<std::ptrdiff_t>(i)) {
            return false;
        }
    }
    return true;
}

// The record for `windows`, padded to window_record_size; empty if the
// list breaks the rules above.
[[nodiscard]] inline auto encode_window_record(std::span<const std::uint32_t> windows)
    -> std::vector<std::byte> {
    std::vector<std::byte> out;
    if (!valid_record_windows(windows)) {
        return out;
    }
    out.reserve(window_record_size);
    wire::Writer w{out};
    w.le32(window_record_magic);
    w.le16(window_record_version);
    w.le16(static_cast<std::uint16_t>(windows.size()));
    for (const auto id : windows) {
        w.le32(id);
    }
    out.resize(window_record_size, std::byte{0});
    return out;
}

// Reads the record from the first window_record_size bytes of `page`.
[[nodiscard]] inline auto decode_window_record(std::span<const std::byte> page)
    -> std::expected<std::vector<std::uint32_t>, WindowRecordError> {
    if (page.size() < window_record_size) {
        return std::unexpected(WindowRecordError::truncated);
    }
    const auto record = page.first(window_record_size);
    if (std::ranges::all_of(record, [](std::byte b) { return b == std::byte{0}; })) {
        return std::unexpected(WindowRecordError::empty);
    }
    wire::Reader r{record};
    // The size check above covers every fixed field, so none of these fail.
    if (r.le32().value_or(0) != window_record_magic) {
        return std::unexpected(WindowRecordError::bad_magic);
    }
    if (r.le16().value_or(0) != window_record_version) {
        return std::unexpected(WindowRecordError::bad_version);
    }
    const auto count = r.le16().value_or(0);
    if (count == 0 || count > max_record_windows) {
        return std::unexpected(WindowRecordError::bad_count);
    }
    std::vector<std::uint32_t> windows;
    windows.reserve(count);
    for (std::uint16_t i = 0; i < count; ++i) {
        windows.push_back(r.le32().value_or(0));
    }
    if (!valid_record_windows(windows)) {
        return std::unexpected(WindowRecordError::bad_window);
    }
    if (!std::ranges::all_of(r.rest(), [](std::byte b) { return b == std::byte{0}; })) {
        return std::unexpected(WindowRecordError::trailing_bytes);
    }
    return windows;
}

}  // namespace ak::proto
