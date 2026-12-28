// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A storage host's service VM layout, as its provisioning frame carries it
// (.kiro/specs/hull-host-agent/ Requirement 11.1 and 11.9-11.10, task 12;
// design "Service VMs"). kythira's metal registry renders one line per
// service VM, and one more when the host is mixed:
//
//   service-vm <khold|s3_storage> cpus <list> mem <MiB>M drives <serial>[,<serial>...]
//              net vf <physical function bdf>/<index> | net port <bdf>
//   service-vm-mixed
//
// The frame is measured into PCR 15 before hull reads it, but it is still
// input from outside the UKI, so it is parsed strictly here, refused whole
// on any fault, and fuzzed (fuzz/fuzz_service_layout.cpp). What is checked
// is what kythira's layout_fault checks (one service VM per service, a
// drive, a CPU and a function in at most one VM, kythira's bounds) plus
// what hull needs: every CPU list in the kernel's form. Whether the host
// has those drives, CPUs and functions, and whether hull.conf allows them,
// is service_vm_plans()' to check, at boot, against the host.
//
// Drives are named by NVMe serial (Identify Controller SN), so a drive that
// moves slot keeps its service VM.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "hull/cpu_topology.hpp"
#include "proto/service_vm.hpp"

namespace ak::hull {

namespace service_layout_limits {
inline constexpr std::size_t drives = 32;
inline constexpr std::size_t serial = 128;
inline constexpr std::uint64_t min_memory_mib = 512;
inline constexpr std::uint64_t max_memory_mib = std::uint64_t{16} * 1024 * 1024;  // 16 TiB
inline constexpr std::uint16_t max_vf_index = 255;
}  // namespace service_layout_limits

enum class ServiceNetKind : std::uint8_t {
    vf,    // a VF of a physical function: `net vf <pf>/<index>`
    port,  // a whole port: `net port <bdf>`
};

struct ServiceNet {
    ServiceNetKind kind{ServiceNetKind::port};
    std::string bdf;            // the port, or the VF's physical function
    std::uint16_t vf_index{0};  // vf only
    friend auto operator==(const ServiceNet&, const ServiceNet&) -> bool = default;
};

struct ServiceVmLine {
    proto::ServiceKind service{proto::ServiceKind::khold};
    std::vector<CpuId> cpus;  // ascending; vCPU i runs on cpus[i]
    std::uint64_t memory_mib{0};
    std::vector<std::string> drives;  // serials, in the line's order
    ServiceNet net;
    friend auto operator==(const ServiceVmLine&, const ServiceVmLine&) -> bool = default;
};

struct ServiceLayout {
    std::vector<ServiceVmLine> vms;  // in the frame's order
    bool mixed{false};
    [[nodiscard]] auto empty() const noexcept -> bool { return vms.empty(); }
    [[nodiscard]] auto find(proto::ServiceKind s) const -> const ServiceVmLine*;
    friend auto operator==(const ServiceLayout&, const ServiceLayout&) -> bool = default;
};

struct LayoutFailure {
    std::size_t line{0};  // 1-based; 0 for the layout as a whole
    std::string reason;
};

// The layout `text` (a provisioning frame's layout bytes, or empty for a
// host with none). Lines end in '\n'; any other line, word or value is a
// failure.
[[nodiscard]] auto parse_service_layout(std::string_view text)
    -> std::expected<ServiceLayout, LayoutFailure>;

// The layout as kythira renders it; parse_service_layout() of it is it.
[[nodiscard]] auto format_service_layout(const ServiceLayout& layout) -> std::string;

}  // namespace ak::hull
