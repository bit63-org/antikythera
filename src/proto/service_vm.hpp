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

}  // namespace ak::proto
