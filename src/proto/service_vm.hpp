// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Service VMs: the khold and S3 storage nodes a storage host's hull runs
// in VMs of their own (.kiro/specs/hull-host-agent/ Requirement 11; kythira
// metal-host-lifecycle Requirement 17). The numbers hull, helm and the
// controller share.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace ak::proto {

// Values are part of the wire protocol: never renumber. They are kythira
// metal's service_kind values, so a layout's service and a mailbox
// command's mean the same thing.
enum class ServiceKind : std::uint8_t {
    khold = 1,
    s3_storage = 2,
};

[[nodiscard]] constexpr auto known(ServiceKind s) noexcept -> bool {
    return s == ServiceKind::khold || s == ServiceKind::s3_storage;
}

// The name a provisioning frame's service-vm line uses.
[[nodiscard]] constexpr auto to_string(ServiceKind s) noexcept -> std::string_view {
    return s == ServiceKind::khold ? "khold" : "s3_storage";
}

[[nodiscard]] constexpr auto parse_service_kind(std::string_view s) noexcept
    -> std::optional<ServiceKind> {
    if (s == "khold") {
        return ServiceKind::khold;
    }
    if (s == "s3_storage") {
        return ServiceKind::s3_storage;
    }
    return std::nullopt;
}

// A host runs at most one service VM per service.
inline constexpr std::size_t max_service_vms = 2;

// A service VM's vsock (hull/service_vm_supervisor.hpp), the storage VM's
// numbers so one guest-side helper serves both: the VM is CID 3 and the
// host CID 2; khold listens for helm's sideband on port 2050; either VM
// connects out to port 2051 and writes one byte per heartbeat interval
// while its node is healthy (Requirement 11.5).
inline constexpr std::uint32_t service_vm_cid = 3;
inline constexpr std::uint32_t service_vm_host_cid = 2;
inline constexpr std::uint32_t service_vm_sideband_port = 2050;
inline constexpr std::uint32_t service_vm_heartbeat_port = 2051;
inline constexpr std::uint32_t service_vm_heartbeat_interval_ms = 5000;

// The active helm guest's vsock port for service `s`'s sideband (helm's
// `slot`-like `service-vm <service> vsock:<port>`): past the boards' from
// 1025 and the storage VMs' 1041-1048.
inline constexpr std::uint32_t service_vm_sideband_vsock_base = 1056;
[[nodiscard]] constexpr auto service_vm_sideband_vsock_port(ServiceKind s) noexcept
    -> std::uint32_t {
    return service_vm_sideband_vsock_base + static_cast<std::uint8_t>(s);
}

// A storage host's socket split (Requirement 11.10; hull/socket_split.hpp),
// one byte wherever hull or helm reports it: 0 when the layout is not
// mixed, 1 when it is and the split held (tenants run), and 0x80 | check
// when it is and check 1-6 (hull::SplitCheck: numa_nodes, drive_node,
// cores, memory, iommu, tenant_node) failed, so the host runs dedicated.
inline constexpr std::uint8_t split_not_mixed = 0;
inline constexpr std::uint8_t split_held = 1;
inline constexpr std::uint8_t split_refused = 0x80;
inline constexpr std::uint8_t max_split_check = 6;

[[nodiscard]] constexpr auto split_byte_valid(std::uint8_t b) noexcept -> bool {
    return b == split_not_mixed || b == split_held ||
           (b > split_refused && b <= (split_refused | max_split_check));
}

}  // namespace ak::proto
