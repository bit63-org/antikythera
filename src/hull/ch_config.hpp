// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What the agent tells Cloud Hypervisor (.kiro/specs/hull-host-agent/
// task 8, Requirement 6.1; design.md "VmSupervisor").
//
// The VMM starts with only an API socket (ch_argv) and gets the VM over it
// (vm_config_json): dedicated vCPUs pinned one-to-one onto the cores the
// ResourceAllocator handed out, guest memory from 1 GiB huge pages, the
// firmware (or, in harbor, a kernel), and no serial port, console, disk,
// network or other emulated device of the agent's choosing. Every PCI
// function reaches the guest by passthrough with vm.add-device, under the
// ID device_id() gives it.
//
// One device the agent cannot leave out: Cloud Hypervisor always creates
// a virtio-rng backed by /dev/urandom (its RngConfig has no "off"). It is
// the only emulated device a guest sees; the jail lets the VMM read
// /dev/urandom for it.

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/cpu_topology.hpp"
#include "hull/resource_allocator.hpp"

namespace ak::hull {

// How the guest starts. Production boots rust-hypervisor-firmware from the
// boot volume (Requirement 6.2); harbor may boot a kernel directly.
struct BootPayload {
    std::filesystem::path firmware;  // set exactly when kernel is not
    std::filesystem::path kernel;
    std::string cmdline;              // kernel only
    std::filesystem::path initramfs;  // kernel only, optional

    friend auto operator==(const BootPayload&, const BootPayload&) -> bool = default;
};

// vm.create's body for `allocation`: vCPU i runs on allocation.cpus[i]
// only (an odd vCPU count on an SMT host leaves the core's last thread idle
// in the VM's cpuset), memory is allocation.memory_bytes() of 1 GiB pages,
// not shared.
[[nodiscard]] auto vm_config_json(const Allocation& allocation, const BootPayload& payload)
    -> std::string;

// What a helm guest has that a tenant does not (.kiro/specs/helm-kvm-
// guests/ task 3): a vsock device whose host end is Cloud Hypervisor's
// hybrid Unix socket (the guest connects to CID 2, and the VMM connects to
// `<socket>_<port>` on the host), and memory faulted in when the VM is
// created, so a helm guest never waits on the kernel for a page.
struct VsockDevice {
    std::uint32_t cid{3};  // the guest's CID; 0-2 are reserved
    std::filesystem::path socket;
    friend auto operator==(const VsockDevice&, const VsockDevice&) -> bool = default;
};

struct MemoryZone {
    std::string id;
    std::filesystem::path file;
    std::uint64_t size{0};
    friend auto operator==(const MemoryZone&, const MemoryZone&) -> bool = default;
};

// A notify device (Cloud Hypervisor patch 0003): `slots` doorbells,
// wired at run time (VmmApi::notify_set).
struct NotifyDevice {
    std::string id;
    std::uint32_t slots{0};
    std::uint16_t segment{0};
    std::uint8_t device{0};
    friend auto operator==(const NotifyDevice&, const NotifyDevice&) -> bool = default;
};

// A memory window present from boot (Cloud Hypervisor's ivshmem, patch
// 0001): a storage VM's doorbell pages.
struct IvshmemDevice {
    std::string id;
    std::filesystem::path file;
    std::uint64_t size{0};
    std::uint16_t segment{0};
    std::uint8_t device{0};
    friend auto operator==(const IvshmemDevice&, const IvshmemDevice&) -> bool = default;
};

struct VmExtras {
    std::optional<VsockDevice> vsock{};
    bool prefault{false};
    // Guest memory a vfio-user server may map (memfd, `shared`): a tenant
    // on `kvm`, whose NIC and disks are software boards' functions
    // (task 4). Off everywhere else.
    bool shared_memory{false};
    // A virtual TPM (CRB) whose backend is the swtpm control socket at
    // this path: hull's TPM proxy (task 6).
    std::optional<std::filesystem::path> tpm{};
    // RAM as file-backed memory zones on hugetlbfs (storage-vm-nvme task
    // 5, hull/tenant_memory.hpp), shared, whose sizes add up to the
    // allocation's memory: a tenant with a storage-VM volume. Empty: one
    // anonymous region as above.
    std::vector<MemoryZone> memory_zones{};
    // PCI segments (Cloud Hypervisor's platform.num_pci_segments): a
    // storage VM puts its windows on segments 1 and up. 1 is the default.
    std::uint16_t pci_segments{1};
    // ivshmem devices in the configuration, so they exist at boot.
    std::vector<IvshmemDevice> ivshmem{};
    // A storage VM's notify device (storage-vm-nvme task 12).
    std::optional<NotifyDevice> notify{};
    // The guest's serial port on the VMM's stdout (Cloud Hypervisor's Tty
    // mode) instead of off: a debug build's helm guest console
    // (hull-agent --vmm-stderr). Off everywhere else.
    bool serial_tty{false};
    // A firmware payload's fw_cfg file of iSCSI boot settings
    // (proto/iscsi_boot.hpp; storage-vm-nvme task 17d): Cloud Hypervisor
    // reads it when the VM boots, so hull writes it (empty: no iSCSI
    // boot) before vm.create and fills it in only if the boot volume is
    // an iSCSI attachment. Needs Cloud Hypervisor's fw_cfg feature.
    std::optional<std::filesystem::path> iscsi_boot_file{};
    friend auto operator==(const VmExtras&, const VmExtras&) -> bool = default;
};

// vm_config_json(allocation, payload) with `extras` added.
[[nodiscard]] auto vm_config_json(const Allocation& allocation, const BootPayload& payload,
                                  const VmExtras& extras) -> std::string;

// The VMM's command line: the API socket, Cloud Hypervisor's own seccomp
// filter, and nothing else (the VM itself comes over the socket). The
// socket is the agent's, already listening, as descriptor
// ch_api_socket_fd (JailSpec::inherit_fds).
inline constexpr int ch_api_socket_fd = 3;
[[nodiscard]] auto ch_argv(const std::filesystem::path& binary) -> std::vector<std::string>;

// The VMM device ID for a function: "ak-s<slot>-<type>-f<function>" with
// type nic, blk, gpu or gpuvf. Unique per function on a server, so the
// agent can name a device to the VMM without keeping a second table.
[[nodiscard]] auto device_id(const helm::mailbox::DeviceRef& ref) -> std::string;

}  // namespace ak::hull
