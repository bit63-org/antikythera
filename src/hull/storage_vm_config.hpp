// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The storage VMs' lines in hull.conf (.kiro/specs/storage-vm-nvme/
// tasks 5 and 19; cardless-host-option Requirement 5): oar-blk in VMs of
// its own on the host, under `profile kvm` (with CONFIG_AK_CARDLESS_HOSTS
// too) or `profile bluefield2` (helm and oar-net on the card, Requirement
// 19). Moved here from kvm_config.hpp with cardless-host-option task 6,
// so that a build with CONFIG_AK_HOST_STORAGE_VM and without the cardless
// code still reads them.
//
//   storage-vm <n> cpus <list> [memory <MiB>] slot <n> functions <n>
//              [image <absolute path>] [interrupts relay|direct]
//              [blank-drives leave|format]
//       storage VM n (1 to 8; Requirements 1.1, 1.4, 8.1, 8.2, 9.3):
//       oar-blk in a VM of its own in place of the oar-blk board or the
//       card's oar-blk. Its vCPUs are pinned one to one to `cpus` (at
//       least three: control, SPDK reactor, backend worker; the reactor
//       is vCPU 1 and should be alone on its core), its memory (default
//       4096 MiB) is locked 1 GiB pages, the backplane slot helm names
//       its emulated NVMe controllers by (0 to 111: its sideband
//       addresses are a board's in that slot, proto/storage_vm_boot.hpp;
//       on bluefield2 also the slot of its sideband frames), and how many
//       it may serve at once (1 to 64); `image` is the storage VM image
//       (default /.extra/sysext/storage-vm.raw, where systemd-stub puts
//       the slot's extra file on kvm and where the hull-storage UKI's
//       initramfs carries it on bluefield2; its descriptor beside it with
//       ".akhi.raw" appended); `interrupts relay` keeps tenants'
//       completion interrupts on the relay (phase 1; default direct, the
//       notify device); `blank-drives format` has the storage VM make a
//       volume store on a drive it finds without one (harbor and the
//       bench; by default only the controller assigns drives);
//   storage-vm-drive <n> pci <bdf>
//       a whole NVMe drive passed through to storage VM n (one line per
//       drive; each alone in its IOMMU group, checked at boot);
//   storage-vm-net <n> pci <bdf> | storage-vm-net <n> oar-net vlan <1-4094>
//                  [address <ADDR/LEN> [gateway <ADDR>]] ...
//       storage VM n's one network function for khold and hold: a NIC
//       port or VF passed through (on bluefield2, one of the card's
//       host-side functions, Requirement 19.4), or on kvm a VLAN on
//       oar-net's uplink (the default shape: an infrastructure NIC helm
//       programs); at most one IPv4 and one IPv6 `address`, each
//       `gateway` after the address of its family (task 10: hull hands
//       them to the storage VM on its command line; without an IPv6
//       address the storage VM's kernel autoconfigures one from router
//       advertisements).
//
// StorageVmLines reads these lines in every build, so that the keywords
// and their errors stay one list; hull's parse_host_config refuses them by
// name in a build without CONFIG_AK_HOST_STORAGE_VM.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "hull/cpu_topology.hpp"
#include "hull/device_inventory.hpp"
#include "proto/storage_vm_boot.hpp"

namespace ak::hull {

inline constexpr std::uint8_t max_storage_vms = 8;
inline constexpr std::size_t min_storage_vm_cpus = 3;
inline constexpr unsigned max_storage_vm_functions = 64;
inline constexpr std::uint32_t default_storage_vm_memory_mib = 4096;
inline constexpr std::string_view default_storage_vm_image = "/.extra/sysext/storage-vm.raw";
// The largest memory a storage VM may be given, in MiB (1 TiB), as a helm
// guest's or board's (kvm_config.hpp).
inline constexpr std::uint32_t max_storage_vm_memory_mib = 1U << 20U;

enum class StorageNetKind : std::uint8_t {
    pci,           // a NIC port or VF passed through whole
    oar_net_vlan,  // a VLAN on oar-net's uplink (kvm only)
};

struct StorageNetRule {
    StorageNetKind kind{StorageNetKind::oar_net_vlan};
    std::string bdf;                        // pci
    std::uint16_t vlan{0};                  // oar_net_vlan
    std::vector<proto::StorageVmIp> ips{};  // at most one per family
    friend auto operator==(const StorageNetRule&, const StorageNetRule&) -> bool = default;
};

struct StorageVmRule {
    std::uint8_t number{0};     // 1 to max_storage_vms
    std::vector<CpuId> cpus{};  // vCPU i runs on cpus[i]
    std::uint32_t memory_mib{default_storage_vm_memory_mib};
    std::uint8_t slot{0};
    std::uint16_t functions{0};
    std::filesystem::path image{default_storage_vm_image};
    std::vector<std::string> drives{};  // PCI addresses, in hull.conf order
    StorageNetRule net{};
    // `interrupts relay`: tenants' completions stay on the relay's notify
    // frames (phase 1) instead of the notify device (phase 2, the
    // default); harbor's latency comparison runs both.
    bool direct_interrupts{true};
    // `blank-drives format` (harbor and the bench): the storage VM makes a
    // volume store on a drive it finds without one (ak.format_blank)
    // instead of leaving it for the controller to assign.
    bool format_blank_drives{false};
    // Set for the storage VM that serves the host's storage target: on kvm
    // by KvmConfigParser::finish() (BoardRule::storage_target_port), on
    // bluefield2 the first storage VM. ak.target=1 on its command line.
    bool target{false};
    // Set on bluefield2 for every storage VM (storage-vm-nvme Requirement
    // 19.3): its sideband carries helm's Ethernet sideband frames, which
    // hull copies to and from the host port. ak.sideband=ether.
    bool ether_sideband{false};
    friend auto operator==(const StorageVmRule&, const StorageVmRule&) -> bool = default;
};

// Every keyword StorageVmLines reads.
inline constexpr std::string_view storage_vm_keywords[] = {
    "storage-vm",
    "storage-vm-drive",
    "storage-vm-net",
};
[[nodiscard]] constexpr auto is_storage_vm_keyword(std::string_view w) -> bool {
    for (const auto k : storage_vm_keywords) {
        if (k == w) {
            return true;
        }
    }
    return false;
}

// Collects the storage-vm lines of one hull.conf, then joins each VM's
// drive and network lines to it.
class StorageVmLines {
public:
    // std::nullopt when `words[0]` is not a storage VM keyword; otherwise
    // whether the line is well formed (the reason when not).
    [[nodiscard]] auto line(std::span<const std::string_view> words)
        -> std::optional<std::expected<void, std::string>>;
    // The storage VMs by number, each with its drives and network, or why
    // the lines do not fit together: a drive or network line with no
    // storage-vm line, a storage VM with no network, a function named
    // twice among them.
    [[nodiscard]] auto finish() const -> std::expected<std::vector<StorageVmRule>, std::string>;
    [[nodiscard]] auto any() const noexcept -> bool {
        return !_vms.empty() || !_drives.empty() || !_nets.empty();
    }

private:
    auto storage_vm(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto storage_vm_drive(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto storage_vm_net(std::span<const std::string_view> w) -> std::expected<void, std::string>;

    std::vector<StorageVmRule> _vms;
    // Drive and network lines, joined to their storage-vm line in finish()
    // so the lines may come in any order.
    std::vector<std::pair<std::uint8_t, std::string>> _drives;
    std::vector<std::pair<std::uint8_t, StorageNetRule>> _nets;
};

// The 1 GiB pages the storage VMs take, each one's memory rounded up to
// whole pages; locked, like helm seats', and subtracted from tenant memory
// in the capacity report (Requirement 8.4).
[[nodiscard]] auto storage_vm_hugepages(std::span<const StorageVmRule> vms) -> std::uint32_t;

// Every storage VM's CPUs, ascending: held back from tenants.
[[nodiscard]] auto storage_vm_cpus(std::span<const StorageVmRule> vms) -> std::vector<CpuId>;

// Each storage VM's emulated NVMe controllers as inventory entries: blk_fn
// in its slot, of kind storage_vm.
[[nodiscard]] auto storage_vm_inventory(std::span<const StorageVmRule> vms)
    -> std::vector<InventoryEntry>;

// The storage VM `number`, or null.
[[nodiscard]] auto find_storage_vm(std::span<const StorageVmRule> vms, std::uint8_t number)
    -> const StorageVmRule*;

}  // namespace ak::hull
