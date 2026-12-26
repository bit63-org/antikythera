// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// hull's control channel to a storage VM's relay (.kiro/specs/storage-vm-nvme/
// Requirements 3.1, 3.5, 7.1). One relay serves one storage VM. The relay
// runs jailed with no paths but this socket's, so everything it serves
// arrives here as file descriptors: hull creates each controller's tenant
// socket and doorbell file, connects to the storage VM's vsock ports (Cloud
// Hypervisor's hybrid vsock, a UNIX socket and a CONNECT line), and hands
// the relay the connected streams.
//
// SOCK_SEQPACKET, one frame per packet, little-endian: u16 type, u16 0,
// u32 controller, then the body. File descriptors travel as SCM_RIGHTS on
// the same packet.
//
//   hull -> relay
//     1 add_controller    body: u64 doorbell_size, then a window table
//                         (window_table.hpp); fds: tenant listening socket,
//                         doorbell file
//     2 remove_controller body: none
//     3 storage_up        body: none; fds: the stream to the storage VM's
//                         vfio-user port for this controller
//     4 storage_down      body: none (hull fenced the storage VM; one per
//                         controller)
//     5 notify_listener   controller 0, body: none; fds: the listening
//                         socket the storage VM's notify connections reach
//   relay -> hull
//     0x81 fault          body: u8 Fault (relay_session.hpp), u8[3] 0
//     0x82 tenant_closed  body: none (the tenant's VMM hung up)
//     0x83 storage_lost   body: none (the relay dropped the storage stream)

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include "hull/storage_relay/relay_session.hpp"
#include "hull/storage_relay/window_table.hpp"

namespace ak::hull::storage_relay {

enum class ControlType : std::uint16_t {
    add_controller = 1,
    remove_controller = 2,
    storage_up = 3,
    storage_down = 4,
    notify_listener = 5,
    fault = 0x81,
    tenant_closed = 0x82,
    storage_lost = 0x83,
};

inline constexpr std::size_t control_header_size = 8;
inline constexpr std::size_t max_control_frame = 4096;
inline constexpr std::size_t max_control_fds = 4;

struct ControlFrame {
    ControlType type{};
    std::uint32_t controller{};
    // add_controller
    std::uint64_t doorbell_size{};
    WindowTable windows{};
    // fault
    Fault fault{};
    auto operator==(const ControlFrame& o) const -> bool {
        return type == o.type && controller == o.controller && doorbell_size == o.doorbell_size &&
               fault == o.fault && std::ranges::equal(windows.windows(), o.windows.windows());
    }
};

enum class ControlError : std::uint8_t {
    truncated,
    unknown_type,
    reserved_set,
    bad_body,     // wrong length for the type
    bad_windows,  // the window table did not decode
    bad_fds,      // not the fds the type takes
};

[[nodiscard]] auto to_string(ControlError e) noexcept -> const char*;

// The number of fds a frame of `type` carries.
[[nodiscard]] auto control_fd_count(ControlType type) noexcept -> std::size_t;

// Decodes one packet; `fd_count` is how many fds came with it, checked
// against the type.
[[nodiscard]] auto decode_control(std::span<const std::byte> packet, std::size_t fd_count)
    -> std::expected<ControlFrame, ControlError>;
auto encode_control(const ControlFrame& frame) -> std::vector<std::byte>;

}  // namespace ak::hull::storage_relay
