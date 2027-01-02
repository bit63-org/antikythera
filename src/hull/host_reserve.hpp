// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What a release hull reserves for its guests at boot, from the allow-
// list's `hugepages` and `guest-cpus` lines (.kiro/specs/host-model-
// profiles/ Requirement 7, task 12; design.md "Huge pages and guest
// cores").
//
// A release hull's command line is the UKI's own and the same for every
// model, so it can carry neither hugepages=N nor isolcpus=, which depend
// on the machine. hull-init does both at runtime instead, from the model
// profile it has just verified, before the agent (and so any VM) starts:
//
//   reserve_hugepages  writes each NUMA node's 1 GiB pool size
//                      (devices/system/node/node<N>/hugepages/
//                      hugepages-1048576kB/nr_hugepages) and reads back
//                      what the kernel gave. Gigantic pages at runtime
//                      need the kernel's contiguous allocator
//                      (CONFIG_CONTIG_ALLOC, from COMPACTION and CMA in
//                      harbor/kernel/hull.config), and hugepagesz=1G on
//                      the command line, which every hull image has.
//                      Done first, while memory is least fragmented.
//   confine_host       puts hull-init (and so the agent, and every VMM
//                      until it is cloned into its VM's cgroup) into a
//                      `host` cgroup whose cpuset is every online CPU
//                      that is not a guest CPU, and points unbound
//                      workqueues and newly requested interrupts at the
//                      same CPUs. The kernel's own per-CPU threads stay
//                      where they are, as they do with isolcpus=.
//
// Every path is under a root argument, so tests run against a fake tree.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "hull/cpu_topology.hpp"
#include "hull/host_setup.hpp"

namespace ak::hull {

inline constexpr std::uint64_t kib_per_hugepage = std::uint64_t{1} << 20U;

// One NUMA node's memory, as hull-init finds it.
struct NodeMemory {
    std::uint32_t node{0};
    std::uint64_t total_kib{0};  // MemTotal
    std::uint64_t free_kib{0};   // MemFree
    std::uint32_t pages{0};      // 1 GiB pages already in its pool
    friend auto operator==(const NodeMemory&, const NodeMemory&) -> bool = default;
};

// The pool size to ask of each node, in the order given. count: the
// nodes with memory share `value` evenly, the lowest-numbered taking one
// more each until the remainder is used; a node with no memory (CPUs
// only) gets 0. keep: each node's free memory in whole GiB plus the pages
// it already has, less `value`, never below 0. No node with memory is an
// error.
[[nodiscard]] auto plan_hugepages(const HugepageRule& rule, std::span<const NodeMemory> nodes)
    -> std::expected<std::vector<std::uint32_t>, std::string>;

// The nodes under <sysfs>/devices/system/node that have a 1 GiB pool, by
// number. A kernel without NUMA has no node directories: then one node 0
// from <procfs>/meminfo and <sysfs>/kernel/mm/hugepages/hugepages-
// 1048576kB. No 1 GiB pool at all (hugepagesz=1G missing, or a kernel
// without gigantic pages) is an error.
[[nodiscard]] auto load_node_memory(const std::filesystem::path& sysfs,
                                    const std::filesystem::path& procfs)
    -> std::expected<std::vector<NodeMemory>, SetupFailure>;

struct NodeReservation {
    std::uint32_t node{0};
    std::uint32_t asked{0};
    std::uint32_t got{0};
};

// Plans and writes every node's pool, then reads each back. With count,
// a node given fewer than asked fails the boot (the model promises its
// capacity; a host that cannot give it has a hardware or firmware
// fault, and hull fails closed); with keep, what the kernel gave is the
// answer.
[[nodiscard]] auto reserve_hugepages(const HugepageRule& rule, const std::filesystem::path& sysfs,
                                     const std::filesystem::path& procfs)
    -> std::expected<std::vector<NodeReservation>, SetupFailure>;

// The kernel's bitmap form of `cpus` (strictly ascending), as
// /proc/irq/default_smp_affinity and the workqueue cpumask take it:
// 32-bit groups of 8 hex digits, most significant first, comma
// separated, as many as the highest CPU needs ("0000000f" for 0-3,
// "00000001,00000000" for 32).
[[nodiscard]] auto format_cpu_mask(std::span<const CpuId> cpus) -> std::string;

// The host's CPUs: every online one (<sysfs>/devices/system/cpu/online)
// not in `guest_cpus`. Fails if a guest CPU is not online, if no host CPU
// is left, or if the command line isolated CPUs (devices/system/cpu/
// isolated non-empty) other than exactly `guest_cpus`: two sources for
// one pool would disagree about which is the agent's.
[[nodiscard]] auto host_cpus(std::span<const CpuId> guest_cpus, const std::filesystem::path& sysfs)
    -> std::expected<std::vector<CpuId>, SetupFailure>;

// Makes <cgroup_root>/host with cpuset.cpus = `host`, moves the calling
// process into it, and writes the mask of `host` to <sysfs>/devices/
// virtual/workqueue/cpumask and <procfs>/irq/default_smp_affinity.
[[nodiscard]] auto confine_host(std::span<const CpuId> host, const std::filesystem::path& sysfs,
                                const std::filesystem::path& procfs,
                                const std::filesystem::path& cgroup_root)
    -> std::expected<void, SetupFailure>;

}  // namespace ak::hull
