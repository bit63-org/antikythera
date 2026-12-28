// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The socket split a mixed storage host needs before tenants run beside
// its service VMs (.kiro/specs/hull-host-agent/ Requirement 11.10, task
// 12d; kythira metal-host-lifecycle Requirement 17.11).
//
// A host whose layout says `service-vm-mixed` runs tenants only when
// every check passes, in this order:
//
//   numa_nodes   the host has at least two NUMA nodes;
//   drive_node   every service VM's drives report one node (`numa_node`
//                in sysfs, never -1), the same node for every VM: the
//                service node;
//   cores        each VM's CPUs are on the service node and are whole
//                physical cores (every SMT sibling in the same VM);
//   memory       the service node's free 1 GiB pages cover every VM's
//                memory; the VMs' cgroups take pages only from it;
//   iommu        the measured kernel command line sets iommu.strict=1
//                and turns on neither passthrough nor an IOMMU off;
//   tenant_node  some tenant CPU is left on another node; the tenant pool
//                is only the other nodes' CPUs, tenant memory only their
//                pages.
//
// The first check that fails is the host's answer: it runs dedicated and
// reports that check in hardware_identity (task 12e).

#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "hull/cpu_topology.hpp"
#include "hull/service_vm_supervisor.hpp"

namespace ak::hull {

enum class SplitCheck : std::uint8_t {
    none = 0,  // passed (or not mixed)
    numa_nodes = 1,
    drive_node = 2,
    cores = 3,
    memory = 4,
    iommu = 5,
    tenant_node = 6,
};

[[nodiscard]] auto to_string(SplitCheck c) noexcept -> const char*;

struct NumaNode {
    std::uint32_t id{0};
    std::vector<CpuId> cpus;  // ascending
    std::uint32_t free_1g_pages{0};
};

// What the checks read from the host.
struct HostNuma {
    std::vector<NumaNode> nodes;           // ascending by id
    std::map<std::string, int> functions;  // PCI address -> numa_node (-1 unknown)
    std::string cmdline;                   // /proc/cmdline
};

// Reads devices/system/node/node<N>/{cpulist, hugepages/...1048576kB/
// free_hugepages} under `sysfs`, the numa_node of each of `bdfs`, and the
// command line. An unreadable file is an error, a function's missing
// numa_node is -1.
[[nodiscard]] auto load_host_numa(const std::filesystem::path& sysfs,
                                  std::span<const std::string> bdfs,
                                  const std::filesystem::path& cmdline = "/proc/cmdline")
    -> std::expected<HostNuma, std::string>;

struct SocketSplit {
    std::uint32_t service_node{0};
    std::vector<std::uint32_t> tenant_nodes;
    std::vector<CpuId> tenant_cpus;  // `tenant_cpus` on the tenant nodes only
    std::uint32_t tenant_pages{0};   // the tenant nodes' free 1 GiB pages
};

struct SplitRefusal {
    SplitCheck check{SplitCheck::none};
    std::string detail;
};

// The checks for `plans` (all of the host's service VMs) and the tenant
// CPUs hull.conf leaves (kvm_tenant_cpus).
[[nodiscard]] auto check_socket_split(const HostNuma& host, const CpuTopology& topology,
                                      std::span<const ServiceVmPlan> plans,
                                      std::span<const CpuId> tenant_cpus)
    -> std::expected<SocketSplit, SplitRefusal>;

// "0" or "0,2": a cgroup cpuset.mems value.
[[nodiscard]] auto format_node_list(std::span<const std::uint32_t> nodes) -> std::string;

// Whether a kernel command line keeps the IOMMU strict: iommu.strict=1,
// and no iommu=pt, iommu.passthrough=1, iommu=off, intel_iommu=off or
// amd_iommu=off (the last word wins, as in the kernel).
[[nodiscard]] auto strict_iommu(std::string_view cmdline) noexcept -> bool;

}  // namespace ak::hull
