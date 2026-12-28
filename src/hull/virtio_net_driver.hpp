// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// VirtioNetDriver: hull's userspace driver for the host-facing virtio-net
// function of a BlueField-2's virtio-net emulation, carrying the Ethernet
// mailbox (.kiro/specs/dpu-profiles/ Requirement 2.2-2.4, task 3). hull's
// kernel has no network stack for it: the function is bound to vfio-pci
// and this driver owns it from userspace, so the link carries nothing but
// the mailbox and has no address (Requirement 2.3).
//
// A modern virtio PCI function (virtio 1.2 section 4.1), driven minimally:
//
// - Features: VERSION_1 is required; ACCESS_PLATFORM is accepted when
//   offered (the function sits behind the IOMMU and addresses are IOVAs),
//   MAC when offered. Nothing else: no offloads, no event index, no
//   indirect descriptors, no mergeable receive buffers, no control queue.
// - One receive queue (0) and one transmit queue (1), split rings of up
//   to 16 entries, each entry a fixed 2 KiB buffer in the DMA window. The
//   rings and buffers are the only host memory the function can reach
//   (Requirement 2.4, with the IOMMU in strict mode).
// - MSI-X vector 0 signals receive when the function has an interrupt
//   fd; transmit completions are reaped on the next send, with transmit
//   interrupts suppressed.
//
// Frames go out to the broadcast address with the function's MAC (or a
// fixed locally administered one) as source and the mailbox ethertype.
// Received frames of any other ethertype, VLAN-tagged ones included, are
// dropped and counted (Requirement 2.3).
//
// Everything the function writes into the rings (used indexes, ids,
// lengths) is checked before use, so a misbehaving card cannot make the
// driver read or write outside the window. A function that reports
// DEVICE_NEEDS_RESET is counted and the link reports failure; hull starts
// the driver again.
//
// The same driver carries raw frames for oar-net's VfioVirtioUplink
// (.kiro/specs/helm-kvm-guests/ task 8b), created with create_raw():
// whole Ethernet frames of any ethertype, larger rings (up to
// max_raw_queue_size), and sends batched until flush(). In that mode the
// mailbox send() and receive() refuse; in mailbox mode the raw calls do.
//
// Not thread-safe: hull's agent loop makes every call.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "helm/frame_link.hpp"
#include "hull/pci_function.hpp"

namespace ak::hull {

namespace virtio_net {

inline constexpr std::uint16_t pci_vendor = 0x1AF4;
inline constexpr std::uint16_t pci_device_modern = 0x1041;        // 0x1040 + type 1
inline constexpr std::uint16_t pci_device_transitional = 0x1000;  // spec 4.1.2.1

inline constexpr unsigned feature_mac = 5;
inline constexpr unsigned feature_version_1 = 32;
inline constexpr unsigned feature_access_platform = 33;

inline constexpr std::uint16_t rx_queue = 0;
inline constexpr std::uint16_t tx_queue = 1;
inline constexpr std::uint16_t max_queue_size = 16;
inline constexpr std::size_t buffer_size = 2048;
inline constexpr std::size_t header_size = 12;  // virtio_net_hdr with num_buffers
inline constexpr std::size_t ethernet_header_size = 14;
// The largest payload sent: a standard 1500-byte MTU.
inline constexpr std::size_t max_payload = 1500;
// Rings and buffers of both queues; the window must be at least this big.
inline constexpr std::size_t dma_window_size = std::size_t{128} * 1024;
// A raw driver's rings: each fits one page per part.
inline constexpr std::uint16_t max_raw_queue_size = 256;
// The longest raw frame: a buffer less the virtio header.
inline constexpr std::size_t max_raw_frame = buffer_size - header_size;

// The window a driver with rings of up to `queue_size` entries needs:
// three pages of ring per queue, then one buffer per entry.
[[nodiscard]] constexpr auto dma_window_for(std::uint16_t queue_size) -> std::size_t {
    return (std::size_t{6} * 4096) + (std::size_t{2} * queue_size * buffer_size);
}
static_assert(dma_window_for(max_queue_size) <= dma_window_size);

// Source MAC when the function offers none: locally administered, "AKMB".
inline constexpr std::array<std::uint8_t, 6> fallback_mac{0x02, 'A', 'K', 'M', 'B', 0x00};

}  // namespace virtio_net

enum class VirtioNetError : std::uint8_t {
    not_virtio_net,     // vendor or device ID
    no_capabilities,    // no capability list, or a virtio structure missing
    bad_capability,     // a structure in no BAR, or too short
    no_version_1,       // the function is legacy-only
    features_refused,   // FEATURES_OK did not stick
    too_few_queues,     // fewer than a receive and a transmit queue
    queue_unavailable,  // a queue of size 0
    dma_window_too_small,
    access_failed,  // a configuration or BAR access failed
};

[[nodiscard]] auto to_string(VirtioNetError e) noexcept -> const char*;

struct VirtioNetStats {
    std::uint64_t frames_in{0};
    std::uint64_t frames_out{0};
    std::uint64_t dropped_ethertype{0};  // another ethertype, or VLAN-tagged
    std::uint64_t dropped_short{0};      // shorter than header + Ethernet header
    std::uint64_t ring_errors{0};        // the function wrote a bad id, length or index
    std::uint64_t tx_full{0};            // every transmit buffer in flight
    std::uint64_t too_long{0};           // send() of more than max_payload
    std::uint64_t needs_reset{0};        // the function reported DEVICE_NEEDS_RESET
};

struct VirtioNetRawConfig {
    // Entries per ring, at most max_raw_queue_size; the function's own
    // maximum may make it smaller (rounded down to a power of two).
    std::uint16_t queue_size{virtio_net::max_raw_queue_size};
};

class VirtioNetDriver final : public helm::FrameLink {
public:
    // Resets and initializes `function`, which outlives the driver, for
    // frames of `ethertype` only.
    [[nodiscard]] static auto create(HostFunction& function, std::uint16_t ethertype)
        -> std::expected<std::unique_ptr<VirtioNetDriver>, VirtioNetError>;
    // The same, for raw frames of every ethertype (task 8b). The window
    // must hold dma_window_for(config.queue_size).
    // The function's MAC, or nullopt if it offers none, without bringing
    // it up: reset, ACKNOWLEDGE, DRIVER, feature negotiation, a read of
    // the device configuration, and a reset again. No queue is set up and
    // nothing in the DMA window is used, so hull-init can probe
    // candidates for the mailbox (host_setup.hpp find_mailbox) before
    // the agent drives the one it picks.
    [[nodiscard]] static auto probe_mac(HostFunction& function)
        -> std::expected<std::optional<std::array<std::uint8_t, 6>>, VirtioNetError>;
    [[nodiscard]] static auto create_raw(HostFunction& function, VirtioNetRawConfig config = {})
        -> std::expected<std::unique_ptr<VirtioNetDriver>, VirtioNetError>;

    VirtioNetDriver(const VirtioNetDriver&) = delete;
    auto operator=(const VirtioNetDriver&) -> VirtioNetDriver& = delete;
    VirtioNetDriver(VirtioNetDriver&&) = delete;
    auto operator=(VirtioNetDriver&&) -> VirtioNetDriver& = delete;
    // Resets the function, so it stops using the window.
    ~VirtioNetDriver() override;

    // helm::FrameLink.
    [[nodiscard]] auto send(std::span<const std::byte> payload) -> bool override;
    [[nodiscard]] auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override;
    [[nodiscard]] auto fd() const noexcept -> int override { return _function->irq_fd(); }

    // Raw mode. Queues one whole Ethernet frame (at most max_raw_frame
    // bytes); false when the ring is full, the frame too long, or the
    // driver is not raw or not healthy. The function sees it on flush().
    [[nodiscard]] auto send_frame(std::span<const std::byte> frame) -> bool;
    // Publishes queued frames and rings the doorbell once.
    auto flush() -> void;
    // Calls `handle` for up to `budget` received frames, each the
    // Ethernet frame in place in its ring buffer (valid only during the
    // call), and returns how many it handled.
    auto receive_frames(std::size_t budget, const std::function<void(std::span<std::byte>)>& handle)
        -> std::size_t;
    [[nodiscard]] auto raw() const noexcept -> bool { return !_ethertype.has_value(); }
    [[nodiscard]] auto queue_size() const noexcept -> std::uint16_t { return _tx.size; }

    // False once the function has reported DEVICE_NEEDS_RESET or a broken
    // ring; the link then carries nothing until hull creates a new driver.
    [[nodiscard]] auto healthy() const noexcept -> bool { return _healthy; }
    [[nodiscard]] auto mac() const noexcept -> const std::array<std::uint8_t, 6>& { return _mac; }
    [[nodiscard]] auto stats() const noexcept -> const VirtioNetStats& { return _stats; }

private:
    struct Location {
        std::uint8_t bar{0};
        std::uint64_t offset{0};
        std::uint32_t length{0};
    };
    struct Queue {
        std::uint16_t index{0};
        std::uint16_t size{0};
        std::size_t desc{0};  // offsets in the DMA window
        std::size_t avail{0};
        std::size_t used{0};
        std::size_t buffers{0};
        std::uint64_t notify{0};  // offset in the notify BAR
        std::uint16_t avail_idx{0};
        std::uint16_t last_used{0};
    };

    VirtioNetDriver(HostFunction& function, std::optional<std::uint16_t> ethertype,
                    std::uint16_t max_queue);
    auto claim_tx() -> std::optional<std::uint16_t>;
    // The next used receive entry: its id and length, nullopt when none
    // (or the ring is broken: fail() has run).
    auto next_rx() -> std::optional<std::pair<std::uint16_t, std::uint32_t>>;
    auto clear_irq() -> void;

    auto init() -> std::expected<void, VirtioNetError>;
    auto reset() -> std::expected<void, VirtioNetError>;
    auto find_capabilities() -> std::expected<void, VirtioNetError>;
    auto negotiate() -> std::expected<void, VirtioNetError>;
    auto setup_queue(Queue& q, std::size_t at, std::uint16_t vector)
        -> std::expected<std::size_t, VirtioNetError>;

    auto common_read(std::uint32_t offset, std::size_t width) -> std::optional<std::uint64_t>;
    auto common_write(std::uint32_t offset, std::size_t width, std::uint64_t value) -> bool;
    auto set_status(std::uint8_t status) -> bool;
    auto check_status() -> bool;

    // Ring access in the DMA window.
    auto put16(std::size_t at, std::uint16_t v) -> void;
    auto put32(std::size_t at, std::uint32_t v) -> void;
    auto put64(std::size_t at, std::uint64_t v) -> void;
    [[nodiscard]] auto get32(std::size_t at) const -> std::uint32_t;
    [[nodiscard]] auto used_idx(const Queue& q) const -> std::uint16_t;
    auto post(Queue& q, std::uint16_t id, std::uint32_t len, bool device_writes) -> void;
    auto publish(Queue& q) -> void;
    auto notify(const Queue& q) -> void;
    auto fail() -> void;
    auto reap_tx() -> void;

    HostFunction* _function;
    std::optional<std::uint16_t> _ethertype;  // nullopt: raw mode
    std::uint16_t _max_queue;
    std::size_t _window_needed;
    bool _tx_pending{false};
    DmaWindow _dma;
    Location _common;
    Location _notify;
    Location _device;
    std::uint32_t _notify_multiplier{0};
    bool _have_mac{false};
    std::array<std::uint8_t, 6> _mac{virtio_net::fallback_mac};
    Queue _rx;
    Queue _tx;
    std::vector<std::uint16_t> _tx_free;
    VirtioNetStats _stats;
    bool _healthy{false};
};

}  // namespace ak::hull
