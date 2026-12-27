// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The storage VM's vfio-user transport (.kiro/specs/storage-vm-nvme/
// task 9, Requirement 2.4): the one NVMe-oF transport every tenant's
// controller listens on, added to the target once at start.
//
// Queues. A controller offers `queue_cap` I/O queue pairs (default 8;
// the guest's driver takes one per vCPU up to that) plus the admin
// queue, so the transport's max_qpairs_per_ctrlr is queue_cap + 1. SPDK
// gives every queue its own MSI-X vector.
//
// Doorbells. BAR0's doorbell area stays mappable: it is the hull-owned
// doorbell file, mapped into the tenant's BAR0 and into the storage VM,
// so a guest's doorbell write is a store to memory the reactor polls,
// with no VM exit and no host wakeup. SPDK turns Doorbell Buffer Config
// (shadow doorbells) off whenever BAR0 is mappable, because shadow
// doorbells exist to spare exactly that exit; making BAR0 unmappable
// to get them would send every doorbell the guest still writes through
// the relay as a vfio-user message. The design's "Doorbells" section
// records the choice.
//
// Threads: add_vfio_user_transport() runs on the SPDK app thread, which
// owns the target, and `done` runs there.

#include <cstdint>
#include <expected>
#include <functional>
#include <string_view>

namespace ak::oar::blk::spdk {

inline constexpr std::string_view vfio_user_transport = "VFIOUSER";
inline constexpr std::uint16_t default_queue_cap = 8;
// SPDK's vfio-user controllers hold 512 queue pairs, the admin queue's
// included.
inline constexpr std::uint16_t max_queue_cap = 511;

struct TransportFailure {
    enum class Kind : std::uint8_t {
        bad_queue_cap,  // 0 or above max_queue_cap
        no_target,      // the app has no NVMe-oF target
        exists,         // the target already has a vfio-user transport
        create_failed,  // see `rc`
        add_failed,     // see `rc`
    };
    Kind kind{Kind::bad_queue_cap};
    int rc{0};
};

[[nodiscard]] auto to_string(TransportFailure::Kind k) noexcept -> const char*;

using TransportAdded = std::expected<void, TransportFailure>;

auto add_vfio_user_transport(std::uint16_t queue_cap,
                             std::move_only_function<void(TransportAdded)> done) -> void;

// The NVMe/TCP transport for target functions (task 17, storage_role.hpp),
// added once at start when the role has any: `queue_cap` I/O queues per
// controller, as the vfio-user transport's.
inline constexpr std::string_view tcp_transport = "TCP";
auto add_tcp_transport(std::uint16_t queue_cap, std::move_only_function<void(TransportAdded)> done)
    -> void;

}  // namespace ak::oar::blk::spdk
