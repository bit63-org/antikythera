// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What hull's init does before the agent starts (.kiro/specs/hull-host-agent/
// task 3, Requirements 3.1, 4.4, 5.1, 5.2, 5.3; design.md "Init").
//
// The host's allow-list is a file inside the signed, measured initramfs
// (/etc/hull/hull.conf), so it is part of the image Secure Boot checked,
// not something a running system can change. It names:
//
//   mailbox <vendor>:<device> [packet]
//       the control mailbox function (at most one line; a model profile
//       has none, and without one hull-init finds the mailbox from the
//       compiled mailbox table, find_mailbox() below). With `packet`
//       it is a NIC the kernel drives (a BlueField-2's ConnectX host port
//       when the card has no virtio-net emulation): init leaves it to its
//       kernel driver, gives it no address, and the agent reaches helm
//       over AF_PACKET on its interface (dpu-profiles Requirement 2,
//       design "Ethernet mailbox", fallback). Needs the hull-packet
//       kernel, which carries IPv4 code but no IPv6;
//   slot <n> port <bdf> type <type> id <vendor>:<device>
//       one backplane slot: the PCIe downstream port it sits behind, the
//       kind of function it carries (nic_vf, blk_fn, gpu_whole, gpu_vf),
//       and the IDs those functions have. Every matching function below
//       the port belongs to the slot, numbered 0, 1, ... in PCI address
//       order. A slot may take several lines, one per port, all naming
//       the same type and ID: its functions are then numbered across
//       every port in PCI address order (a card whose functions each sit
//       on a port of their own, as harbor's bluefield2 host gives them so
//       each is alone in its IOMMU group);
//   sriov port <bdf> pf <vendor>:<device> vfs <n>
//       an SR-IOV board (Requirement 5.3): the one physical function with
//       that ID below the port is bound to vfio-pci only so that init can
//       write sriov_numvfs = n (1 to 65535); the VFs it makes are then
//       handed out by the slot lines like any other function. The PF itself
//       is never in the inventory, never opened and never given a DMA
//       mapping, so its ID may not also be a slot's ID on that port;
//   server-id cmdline | server-id file <absolute path> | server-id partition
//   | server-id mailbox
//       where the agent's server ID comes from: the kernel command line's
//       hull.server_id= (part of the signed UKI), or a provisioning file
//       (a measured one in production): helm's Provisioning frame
//       (proto/provisioning.hpp), which also carries the boot epoch and
//       the command sequence floor (.kiro/specs/cold-start/ Requirement
//       6), measured into the TPM as the partition's is (a kvm host has
//       no boot function: harbor's service VM case, hull-host-agent task
//       12f), or the older file holding only the server ID in decimal; or
//       the "ak-provisioning" partition of helm's boot function, which
//       init measures into the TPM before reading (measured_boot.hpp;
//       .kiro/specs/server-provisioning/ Requirement 4), the production
//       source; or, on a host that HTTP-booted from a BlueField-2 and
//       so has no boot function, the frame helm answers on the mailbox
//       link (hull/provision_fetch.hpp), measured the same way;
//   profile kvm, helm-guest, helm-control-port, helm-disk, board,
//   tpm-proxy, service-vm-*
//       a server with no helm card that runs helm in its own guests
//       (hull/kvm_config.hpp; CONFIG_AK_CARDLESS_HOSTS); it has no
//       mailbox line;
//   profile bluefield2
//       a BlueField-2 server whose card runs helm and oar-net only, its
//       oar-blk in storage VMs here (storage-vm-nvme Requirement 19).
//       Needed for storage-vm lines without profile kvm; the mailbox is
//       then the card's Ethernet mailbox;
//   storage-vm, storage-vm-drive, storage-vm-net
//       the storage VMs (hull/storage_vm_config.hpp;
//       CONFIG_AK_HOST_STORAGE_VM), under profile kvm or bluefield2;
//   direct-drive <n> port <bdf> id <vendor>:<device>
//       a slot of direct-attached drives (.kiro/specs/storage-vm-nvme/
//       Requirement 20; CONFIG_AK_DIRECT_DRIVES): every function with
//       that ID below the port is a whole NVMe drive, numbered in the
//       slot as a slot line's are, of type nvme_drive. Only CREATE_VM
//       hands one to a VM, and hull sanitizes it before it goes back to
//       the pool (hull/direct_drives.hpp). The port, and every drive
//       found below it, may be no storage VM's, service VM's or kvm
//       profile function; any profile may have them;
//   hugepages <n> | hugepages keep <GiB>
//       the 1 GiB pages hull-init reserves before the agent starts
//       (.kiro/specs/host-model-profiles/ Requirement 7, task 12): exactly
//       n, split evenly over the NUMA nodes that have memory (the lowest
//       nodes take the remainder), and the boot stops if the kernel gives
//       fewer; or, with keep, all of each such node's free memory but
//       <GiB> (as many as the kernel gives). At most one line; without
//       one hull-init reserves nothing and the agent uses what the command
//       line's hugepages= gave (harbor, development);
//   guest-cpus <cpulist>
//       the CPUs guests run on, in the kernel's cpulist form ("2-15,18-
//       31"): the agent's tenant pool, from which the helm seats and
//       storage VMs' CPUs are also taken, so it must hold theirs. Every
//       other online CPU is the host's: hull-init moves itself (and so
//       the agent and every VMM until it joins its VM's cgroup) into a
//       `host` cgroup holding only those, and points unbound workqueues
//       and new interrupts at them. It stands in for isolcpus=, which a
//       release hull's command line cannot carry. At most one line; it
//       must leave at least one online CPU to the host;
//
// `#` starts a comment; blank lines are ignored; anything else is an
// error. The parser is strict and fuzzed (fuzz/fuzz_host_config.cpp).
//
// From it init (hull-init):
//   0. for each sriov line, finds the PF, binds it to vfio-pci, turns on
//      vfio-pci's SR-IOV support and sets the PF's VF count;
//   1. finds the mailbox and every slot's functions in sysfs, refusing a
//      mailbox that is missing or ambiguous;
//   2. binds each of them to vfio-pci (driver_override, unbind from any
//      other driver, drivers_probe) and checks the binding took;
//   3. checks that each is alone in its IOMMU group, failing closed (the
//      PCI bridges above it may share the group: they do no DMA, and
//      VFIO allows them too);
//   4. writes the inventory (slot, type, function, address, group, reset
//      method) to a file the agent reads, and execs the agent.
//
// Every sysfs path is relative to a root argument so the whole sequence
// runs against a fake tree in tests.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/mailbox.hpp"
#include "proto/provisioning.hpp"
#include "hull/cpu_topology.hpp"
#include "hull/device_inventory.hpp"
#include "hull/kvm_config.hpp"
#include "hull/storage_vm_config.hpp"
#include "hull/signature_verifier.hpp"

namespace ak::hull {

struct PciId {
    std::uint16_t vendor{0};
    std::uint16_t device{0};
    friend auto operator==(const PciId&, const PciId&) -> bool = default;
};

struct SlotRule {
    std::uint8_t slot{0};
    std::string port;  // the downstream port's PCI address
    helm::mailbox::DeviceType type{helm::mailbox::DeviceType::nic_vf};
    PciId id;
    friend auto operator==(const SlotRule&, const SlotRule&) -> bool = default;
};

struct SriovRule {
    std::string port;  // the downstream port the PF sits behind
    PciId pf;          // the physical function's IDs
    std::uint16_t vfs{0};
    friend auto operator==(const SriovRule&, const SriovRule&) -> bool = default;
};

enum class ServerIdSource : std::uint8_t {
    cmdline,    // hull.server_id= on the kernel command line
    file,       // a provisioning file holding the ID in decimal
    partition,  // helm's boot function: the measured "ak-provisioning" partition
    mailbox,    // helm over the mailbox link, measured (an HTTP-booted BlueField-2 host)
};

// The `hugepages` line (Requirement 7.1).
struct HugepageRule {
    enum class Kind : std::uint8_t {
        count,  // exactly `value` pages, split evenly over the nodes
        keep,   // all but `value` GiB of each node's free memory
    };
    Kind kind{Kind::count};
    std::uint32_t value{0};
    friend auto operator==(const HugepageRule&, const HugepageRule&) -> bool = default;
};

// Bounds on the line's numbers: no host has 16 Mi pages (16 PiB), and a
// node keeps at most 1 TiB for hull.
inline constexpr std::uint32_t max_hugepage_count = 1U << 24U;
inline constexpr std::uint32_t max_hugepage_keep_gib = 1U << 10U;

struct HostConfig {
    std::optional<PciId> mailbox;  // the `mailbox` line; unset = the mailbox table
    bool mailbox_packet{false};    // `packet`: the kernel's NIC, not vfio-pci's
    std::vector<SlotRule> slots;
    std::vector<SriovRule> sriov;
    ServerIdSource server_id_source{ServerIdSource::cmdline};
    std::filesystem::path server_id_file;  // for ServerIdSource::file
    std::optional<KvmConfig> kvm;          // `profile kvm`; `mailbox` is then unset
    bool bluefield2{false};                // `profile bluefield2`
    // profile bluefield2's storage VMs (kvm's are kvm->storage_vms).
    std::vector<StorageVmRule> storage_vms;
    std::optional<HugepageRule> hugepages;         // the `hugepages` line
    std::optional<std::vector<CpuId>> guest_cpus;  // `guest-cpus`, ascending, non-empty
    friend auto operator==(const HostConfig&, const HostConfig&) -> bool = default;
};

struct ParseFailure {
    std::size_t line{0};  // 1-based; 0 for a whole-file problem
    std::string reason;
};

inline constexpr std::size_t max_config_bytes = 64U * 1024U;

[[nodiscard]] auto parse_host_config(std::string_view text)
    -> std::expected<HostConfig, ParseFailure>;

// A canonical PCI address: "dddd:bb:dd.f", lower-case hex.
[[nodiscard]] auto valid_bdf(std::string_view bdf) noexcept -> bool;

// The server ID from /proc/cmdline's text (the last hull.server_id=, as
// the kernel's own parameters work), or from a file's text: a decimal
// number, 1 to 2^64-1, optionally followed by one newline.
[[nodiscard]] auto server_id_from_cmdline(std::string_view cmdline)
    -> std::optional<helm::mailbox::ServerId>;
[[nodiscard]] auto server_id_from_text(std::string_view text)
    -> std::optional<helm::mailbox::ServerId>;

// A provisioning file's contents: a Provisioning frame if it starts with
// that frame's magic (and then it must decode, or the result is nullopt),
// else the older decimal server ID, with boot_epoch and sequence_floor 0
// (no floor: any first sequence number is accepted).
[[nodiscard]] auto provisioning_from_file(std::span<const std::byte> bytes)
    -> std::optional<proto::Provisioning>;

// --- Discovery and binding over sysfs -----------------------------------------

struct HostDiscovery {
    std::string mailbox_bdf;
    std::vector<InventoryEntry> functions;  // iommu_group not yet filled
};

struct SetupFailure {
    std::string step;    // "mailbox", "bind", "iommu", ...
    std::string detail;  // the function or path involved
    int sys_errno{0};
};

// Finds the mailbox and each slot's functions under <sysfs>/bus/pci/devices.
// A VF (it has a physfn link) is reset by FLR, anything else by a bus reset.
// With no `mailbox` line, `mailbox_bdf` is the function find_mailbox()
// chose: it is skipped by the slot rules and reported as the mailbox.
[[nodiscard]] auto discover(const HostConfig& config, const std::filesystem::path& sysfs,
                            const std::string& mailbox_bdf = {})
    -> std::expected<HostDiscovery, SetupFailure>;

// Whether every direct drive discover() found is a function of its own:
// none of the storage VMs', service VMs' or kvm profile's functions, nor
// the mailbox (storage-vm-nvme Requirement 20.1).
[[nodiscard]] auto check_direct_drives(const HostConfig& cfg, const HostDiscovery& found)
    -> std::expected<void, std::string>;

// --- The mailbox table (.kiro/specs/host-model-profiles/ Requirement 4.3,
// task 3) ---------------------------------------------------------------------
//
// hull needs the mailbox before it can ask helm for anything, so a model
// profile cannot name it: the functions antikythera supports are compiled
// in, and the Provisioning frame's (measured) transport picks the row.
//
//   bar0      helm's emulated BAR0 mailbox function, bar0_mailbox_id
//   ethernet  a virtio-net function (modern or transitional ID) whose MAC
//             is proto::mailbox_function_mac, which helm gives the
//             BlueField-2 function carrying the mailbox; hull reads each
//             candidate's MAC (VirtioNetDriver::probe_mac) because a
//             BlueField-2's guest NIC functions have the same IDs. None
//             with that MAC: the packet fallback, function 0 of the
//             BlueField-2 host port (bluefield2_host_port_id), driven by
//             the kernel's NIC driver (dpu-profiles design "Ethernet
//             mailbox", fallback).
//
// Zero or several matches in the chosen row stop the boot, as an
// ambiguous `mailbox` line does. A new mailbox device is a code change,
// as a new transport is. The MAC choice is recorded in the design
// ("Finding the mailbox without the profile") so it can be changed in one
// place: proto::mailbox_function_mac.

inline constexpr PciId bar0_mailbox_id{.vendor = 0x1de5, .device = 0xa010};
inline constexpr std::array<PciId, 2> virtio_net_mailbox_ids{
    PciId{.vendor = 0x1af4, .device = 0x1041}, PciId{.vendor = 0x1af4, .device = 0x1000}};
inline constexpr PciId bluefield2_host_port_id{.vendor = 0x15b3, .device = 0xa2d6};

enum class MailboxKind : std::uint8_t {
    bar0,      // vfio-pci, BAR0 registers
    ethernet,  // vfio-pci, hull's virtio-net driver
    packet,    // the kernel's NIC driver, AF_PACKET
};

[[nodiscard]] auto to_string(MailboxKind k) noexcept -> const char*;

struct FoundMailbox {
    std::string bdf;
    MailboxKind kind{MailboxKind::bar0};
};

// A virtio-net function's MAC, or nullopt if it offers none; an error
// (text) if it cannot be read. In production: bind to vfio-pci, open it,
// VirtioNetDriver::probe_mac().
using MacProbe = std::function<std::expected<std::optional<std::array<std::byte, 6>>, std::string>(
    const std::string& bdf)>;

[[nodiscard]] auto find_mailbox(proto::MailboxTransport transport,
                                const std::filesystem::path& sysfs, const MacProbe& probe)
    -> std::expected<FoundMailbox, SetupFailure>;

// The one function with the rule's PF ID below the rule's port; refuses
// none or more than one.
[[nodiscard]] auto find_sriov_pf(const SriovRule& rule, const std::filesystem::path& sysfs)
    -> std::expected<std::string, SetupFailure>;

// Gives the PF `pf` (already vfio-pci's) `count` VFs (Requirement 5.3):
// checks the count against sriov_totalvfs, does nothing when sriov_numvfs
// already says `count`, otherwise turns on vfio-pci's enable_sriov module
// parameter, clears any other VF count first (the kernel refuses to change
// one non-zero count into another) and writes the new one, then reads it
// back. Nothing here opens the PF, so it gets no DMA mapping.
[[nodiscard]] auto create_vfs(const std::string& pf, std::uint16_t count,
                              const std::filesystem::path& sysfs)
    -> std::expected<void, SetupFailure>;

// Writes driver_override, unbinds `bdf` from any other driver, and asks the
// PCI core to probe it again.
[[nodiscard]] auto bind_to_vfio(const std::string& bdf, const std::filesystem::path& sysfs)
    -> std::expected<void, SetupFailure>;
// Whether `bdf`'s driver link names vfio-pci.
[[nodiscard]] auto bound_to_vfio(const std::string& bdf, const std::filesystem::path& sysfs)
    -> bool;

// Clears driver_override, takes `bdf` from vfio-pci if it has it, and asks
// the PCI core to probe it again, so its own kernel driver binds.
[[nodiscard]] auto bind_to_kernel(const std::string& bdf, const std::filesystem::path& sysfs)
    -> std::expected<void, SetupFailure>;
// The network interface `bdf`'s driver made (<sysfs>/bus/pci/devices/
// <bdf>/net/<name>); refuses none or more than one.
[[nodiscard]] auto netdev_of(const std::string& bdf, const std::filesystem::path& sysfs)
    -> std::expected<std::string, SetupFailure>;

// `bdf`'s IOMMU group, which must hold `bdf` and nothing else
// (Requirement 5.2).
[[nodiscard]] auto isolated_group(const std::string& bdf, const std::filesystem::path& sysfs)
    -> std::expected<std::uint32_t, SetupFailure>;

// --- The inventory file -----------------------------------------------------------
//
// One function per line: "<slot> <type> <function> <bdf> <group> <reset>",
// for example "3 nic_vf 1 0000:03:00.1 11 flr", or for a software board's
// function on `kvm` "<slot> <type> <function> vfio-user <board> <n>", for
// example "8 nic_vf 0 vfio-user oar-net 0" (helm-kvm-guests task 4), or
// for a storage VM's emulated NVMe controller "<slot> blk_fn <function>
// vfio-user storage-vm <n>", for example "9 blk_fn 0 vfio-user
// storage-vm 1" (storage-vm-nvme task 5).
// Written by init, read by the agent, strictly.

[[nodiscard]] auto format_inventory(const std::vector<InventoryEntry>& entries) -> std::string;
[[nodiscard]] auto parse_inventory(std::string_view text)
    -> std::expected<std::vector<InventoryEntry>, ParseFailure>;

[[nodiscard]] auto to_string(helm::mailbox::DeviceType t) noexcept -> const char*;

// --- The controller's keys ------------------------------------------------------
//
// The agent's controller public keys are compiled in (Requirement 4.1) from
// the CMake cache variable AK_HULL_CONTROLLER_KEYS: "<id>:<64 hex digits>"
// entries separated by ';', key IDs 1 to 65535. This parses that text.

[[nodiscard]] auto parse_controller_keys(std::string_view text)
    -> std::expected<std::vector<ControllerKey>, ParseFailure>;

}  // namespace ak::hull
