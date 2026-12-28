// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A tenant's RAM as files (.kiro/specs/storage-vm-nvme/ task 5, design
// "Windows and the relay" step 1; docs/storage-vm-cloud-hypervisor.md
// "Rules the patches impose on hull"). A tenant with a storage-VM volume
// gets its RAM as Cloud Hypervisor memory zones, one file each on hull's
// hugetlbfs mount, so the storage VM's VMM can map the same pages as a
// memory window. Each zone is a power of two (8 GiB is one zone, 12 GiB is
// 8 + 4), because a window cannot be padded without pinning RAM that is
// not there.
//
// Files live in <mem dir>/vm-<id>/, a directory root owns with mode 0711:
// a VMM can open a file whose name it is told but list nothing. Each file
// is mode 0660, owned by the tenant VMM's UID, its group the serving
// storage VM VMM's GID once one is assigned (share_tenant_memory), so
// exactly the two VMMs can open it. Both VMMs' Landlock rulesets allow
// the memory directory (memory_dir_rule): new tenants and new windows
// arrive after the VMMs start, and file modes do the rest.

#include <sys/types.h>

#include <cstdint>
#include <expected>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "hull/ch_config.hpp"
#include "hull/jail.hpp"
#include "hull/resource_allocator.hpp"

namespace ak::hull {

// hull-init mounts hugetlbfs (1 GiB pages) here.
inline constexpr std::string_view default_memory_dir = "/run/hull/mem";
// Storage VMs' doorbell pages (hull/storage_vm_supervisor.hpp), on /run's tmpfs.
inline constexpr std::string_view default_doorbell_dir = "/run/hull/doorbell";

// `bytes` as power-of-two pieces, largest first; nothing for 0.
[[nodiscard]] auto power_of_two_zones(std::uint64_t bytes) -> std::vector<std::uint64_t>;

// The zones of tenant `vm_id` with `bytes` of RAM: <mem_dir>/vm-<id>/zone-<i>.
[[nodiscard]] auto tenant_memory_plan(const std::filesystem::path& mem_dir, VmId vm_id,
                                      std::uint64_t bytes) -> std::vector<MemoryZone>;

// Creates the directory and the files, each fallocate'd to its size and
// owned by `uid`:`gid` mode 0660. On failure nothing is left behind; the
// errno.
//
// The pages are allocated here, by hull-agent, not on first touch: a
// tenant is only created (not booted) when its volumes attach, so the
// first to touch its memory would be the storage VM's VMM, pinning a
// window for VFIO. That fault is charged to the storage VM's cgroup,
// whose hugetlb.1GB.max covers only its own RAM, so it failed (SIGBUS,
// and VFIO_IOMMU_MAP_DMA EFAULT: harbor's kvm latency run). Allocated
// here, the pages are charged to hull-agent once and every VMM maps
// them as page cache; the allocator already bounds the pages tenants
// take.
[[nodiscard]] auto create_tenant_memory(std::span<const MemoryZone> zones, uid_t uid, gid_t gid)
    -> std::expected<void, int>;
// Gives the files' group to `gid` (a storage VM VMM's), keeping the owner.
[[nodiscard]] auto share_tenant_memory(std::span<const MemoryZone> zones, gid_t gid)
    -> std::expected<void, int>;
// Unlinks the files and their directory; harmless if already gone.
auto remove_tenant_memory(std::span<const MemoryZone> zones) -> void;

// The Landlock rule both kinds of VMM need for the memory directory.
[[nodiscard]] auto memory_dir_rule(const std::filesystem::path& mem_dir) -> PathRule;

}  // namespace ak::hull
