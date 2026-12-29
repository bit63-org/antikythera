// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The `kvm` profile's lines in hull.conf (.kiro/specs/helm-kvm-guests/
// task 3, Requirements 3.1, 3.4, 4.1-4.5; design "hull's helm
// supervisor"). On a server with no helm card, hull runs helm itself in
// one to three Cloud Hypervisor guests (the helm group) and the software
// boards beside them, all from what its signed hull.conf says:
//
//   profile kvm
//       this host runs helm in guests. Every other line here needs it,
//       and it replaces the `mailbox` line: the mailbox is a vsock;
//   helm-guest cpus <list> memory <MiB> [max <n> standby-cpus <list>[/<list>...]
//              standby-memory <MiB>] [image <absolute path>]
//       the helm group's budget (Requirement 4): the active guest's
//       pinned host CPUs and memory, and, when the group may grow past
//       one guest (max 2 or 3; 1 is the default), each standby's CPUs,
//       one list per standby separated by '/', and their memory. A guest
//       keeps its seat (CPUs and memory) for its life: a promoted standby
//       stays on its own CPUs, and its replacement takes the freed seat.
//       `image` is the helm guest image the boot loader delivered
//       (default /.extra/sysext/helm-guest.raw, where systemd-stub puts
//       the boot slot's extra file); its signed descriptor is beside it
//       with ".akhi.raw" appended (the stub passes only *.raw files);
//   helm-control-port pci <bdf> | helm-control-port oar-net vlan <1-4094>
//       how the active helm guest reaches the controller: a NIC function
//       passed through whole, or a VLAN on oar-net's uplink;
//   helm-disk pci <bdf>
//       the helm disk (boot slots, sealed store, image cache), passed
//       through whole to the active guest only;
//   board oar-net cpus <list> memory <MiB> uplink pci <bdf> driver vfio|xdp
//         slot <n> functions <n> [args ARG...]
//   board oar-blk cpus <list> memory <MiB> slot <n> functions <n> [args ARG...]
//       a software board (task 4): its exclusive CPUs, its memory limit,
//       for oar-net the uplink it drives, the backplane slot helm names
//       its functions by (not a `slot` line's), how many vfio-user
//       functions it serves (1 to 64; NICs for oar-net, disks for
//       oar-blk), and any arguments of the role's own that hull passes
//       after the sideband and function sockets;
//   storage-vm <n> cpus <list> [memory <MiB>] slot <n> functions <n>
//              [image <absolute path>] [interrupts relay|direct]
//              [blank-drives leave|format]
//       storage VM n (1 to 8; .kiro/specs/storage-vm-nvme/ task 5,
//       Requirements 1.1, 1.4, 8.1, 8.2, 9.3): oar-blk in a VM of its own
//       in place of the oar-blk board, which a host then may not have.
//       Its vCPUs are pinned one to one to `cpus` (at least three: control,
//       SPDK reactor, backend worker; the reactor is vCPU 1 and should be
//       alone on its core), its memory (default 4096 MiB) is locked 1 GiB
//       pages, the backplane slot helm names its emulated NVMe
//       controllers by (0 to 111: its sideband addresses are a board's
//       in that slot, proto/storage_vm_boot.hpp), and how many it may
//       serve at once (1 to 64); `image` is the storage VM image the boot
//       loader delivered (default /.extra/sysext/storage-vm.raw, where
//       systemd-stub puts the slot's extra file, its descriptor beside it
//       with ".akhi.raw" appended); `interrupts relay` keeps tenants'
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
//       port or VF passed through, or a VLAN on oar-net's uplink (the
//       default shape: an infrastructure NIC helm programs); at most one
//       IPv4 and one IPv6 `address`, each `gateway` after the address of
//       its family (task 10: hull hands them to the storage VM on its
//       command line; without an IPv6 address the storage VM's kernel
//       autoconfigures one from router advertisements);
//   tpm-proxy <absolute device path> nv-range 0x<first>-0x<last>
//       the host TPM helm keeps its keys in through hull's filtering proxy
//       (task 6), and the NV indices helm may use. Without it helm's keys
//       are software-held (KeyCustody::software).
//   service-vm-drive pci <bdf>
//   service-vm-net port <bdf> | service-vm-net vf <physical function bdf>
//   service-vm-tpm nv-range 0x<first>-0x<last>
//   service-vm-image <khold|s3_storage> <absolute path>
//       the allow-list for a storage host's service VMs
//       (.kiro/specs/hull-host-agent/ Requirement 11, task 12). Which
//       service VMs run, on which CPUs, memory, drives and function, is
//       per host and comes from the measured provisioning frame
//       (hull/service_vm_config.hpp); hull.conf, signed into the UKI,
//       bounds what those lines may name: the NVMe drives a service VM may
//       own (one line each; drives are matched to the frame's serials at
//       boot), the NIC functions its storage network may be (a whole port,
//       or any VF of a physical function hull splits with an `sriov`
//       line), the NV indices an S3 service VM's virtual TPM may use (it
//       needs tpm-proxy, and the range must not overlap helm's), and the
//       service VM image of each service (one image per service, since
//       each image runs one: kythira's S3 image carries its service in a
//       marker file; default /.extra/sysext/service-vm-<service>.raw, its
//       descriptor beside it with ".akhi.raw" appended). None of these
//       functions may be anything else's.
//
// Every CPU list is in the kernel's cpulist form ("0,48", "2-5") and
// strictly ascending. No CPU may be in two seats, boards or storage VMs,
// and no PCI function in two places. The CPUs are
// taken out of the tenant pool whether or not anything runs on them yet,
// so the cores the profile costs are fixed by the image, not by the
// group's current size.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "hull/cpu_topology.hpp"
#include "proto/storage_vm_boot.hpp"
#include "hull/device_inventory.hpp"
#include "hull/resource_allocator.hpp"
#include "proto/report.hpp"
#include "proto/service_vm.hpp"

namespace ak::hull {

// One helm guest's share of the host: its pinned CPUs and memory.
struct HelmSeat {
    std::vector<CpuId> cpus;  // ascending; vCPU i runs on cpus[i]
    std::uint32_t memory_mib{0};
    friend auto operator==(const HelmSeat&, const HelmSeat&) -> bool = default;
};

inline constexpr unsigned max_board_functions = 64;
inline constexpr std::string_view default_helm_guest_image = "/.extra/sysext/helm-guest.raw";
inline constexpr std::string_view helm_guest_descriptor_suffix = ".akhi.raw";
// The largest memory a helm guest or board may be given, in MiB (1 TiB):
// bounds the arithmetic, far above any real budget.
inline constexpr std::uint32_t max_kvm_memory_mib = 1U << 20U;

struct HelmGuestRule {
    HelmSeat active;
    // max - 1 entries; empty when max is 1.
    std::vector<HelmSeat> standbys;
    std::filesystem::path image{default_helm_guest_image};
    [[nodiscard]] auto max() const noexcept -> std::uint8_t {
        return static_cast<std::uint8_t>(1 + standbys.size());
    }
    friend auto operator==(const HelmGuestRule&, const HelmGuestRule&) -> bool = default;
};

enum class ControlPortKind : std::uint8_t {
    pci,           // a NIC function passed through whole
    oar_net_vlan,  // a VLAN on oar-net's uplink
};

struct ControlPortRule {
    ControlPortKind kind{ControlPortKind::pci};
    std::string bdf;        // pci
    std::uint16_t vlan{0};  // oar_net_vlan
    friend auto operator==(const ControlPortRule&, const ControlPortRule&) -> bool = default;
};

enum class UplinkDriver : std::uint8_t {
    vfio,  // userspace VFIO (virtio or a DPDK PMD)
    xdp,   // the kernel's driver with AF_XDP (the fallback)
};

struct BoardRule {
    proto::SoftwareBoard board{proto::SoftwareBoard::oar_net};
    std::vector<CpuId> cpus;
    std::uint32_t memory_mib{0};
    std::string uplink_bdf;  // oar-net only
    UplinkDriver driver{UplinkDriver::vfio};
    std::uint8_t slot{0};
    std::uint16_t functions{0};
    std::vector<std::string> args;
    // oar-net only. Set by finish() when the control port is a VLAN on
    // oar-net's uplink (task 9): the board serves that port as a function
    // of its own, bridged to the VLAN.
    std::optional<std::uint16_t> control_vlan{};
    // oar-net only. Set by finish() for each storage VM whose network is
    // a VLAN on the uplink (storage-vm-nvme task 5): the board serves its
    // port the same way, as storage_net_socket() of that VM's number.
    struct StorageVlan {
        std::uint8_t number{0};
        std::uint16_t vlan{0};
        friend auto operator==(const StorageVlan&, const StorageVlan&) -> bool = default;
    };
    std::vector<StorageVlan> storage_vlans{};
    // oar-net only. Set by finish(): which of storage_vlans (1-based)
    // belongs to the storage VM serving the storage target, the first
    // one (storage-vm-nvme task 17).
    std::optional<std::size_t> storage_target_port{};
    // oar-net only, filled from sysfs by resolve_board_uplinks(): what
    // --uplink names (vfio:BDF, dpdk:BDF, or the netdev for xdp) and, for
    // a VFIO uplink, its IOMMU group, which the board's jail is given.
    std::string uplink{};
    std::optional<std::uint32_t> uplink_group{};
    friend auto operator==(const BoardRule&, const BoardRule&) -> bool = default;
};

inline constexpr std::uint8_t max_storage_vms = 8;
inline constexpr std::size_t min_storage_vm_cpus = 3;
inline constexpr std::uint32_t default_storage_vm_memory_mib = 4096;
inline constexpr std::string_view default_storage_vm_image = "/.extra/sysext/storage-vm.raw";

enum class StorageNetKind : std::uint8_t {
    pci,           // a NIC port or VF passed through whole
    oar_net_vlan,  // a VLAN on oar-net's uplink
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
    // Set by finish() for the storage VM that serves the host's storage
    // target (BoardRule::storage_target_port): ak.target=1 on its
    // command line.
    bool target{false};
    friend auto operator==(const StorageVmRule&, const StorageVmRule&) -> bool = default;
};

struct TpmProxyRule {
    std::filesystem::path device;
    std::uint32_t nv_first{0};
    std::uint32_t nv_last{0};
    friend auto operator==(const TpmProxyRule&, const TpmProxyRule&) -> bool = default;
};

// Service `s`'s image when hull.conf names none:
// /.extra/sysext/service-vm-<service>.raw.
[[nodiscard]] auto default_service_vm_image(proto::ServiceKind s) -> std::filesystem::path;

// What a storage host's service VMs may be given (the service-vm-* lines).
struct ServiceVmAllowList {
    std::vector<std::string> drives;      // NVMe drives' PCI addresses
    std::vector<std::string> ports;       // whole NIC ports
    std::vector<std::string> vf_parents;  // physical functions whose VFs may be used
    std::optional<std::pair<std::uint32_t, std::uint32_t>> tpm_nv{};  // first, last
    std::map<proto::ServiceKind, std::filesystem::path> images{};     // service-vm-image lines
    // Service `s`'s image: its service-vm-image line's, else the default.
    [[nodiscard]] auto image(proto::ServiceKind s) const -> std::filesystem::path;
    [[nodiscard]] auto empty() const noexcept -> bool {
        return drives.empty() && ports.empty() && vf_parents.empty();
    }
    friend auto operator==(const ServiceVmAllowList&, const ServiceVmAllowList&) -> bool = default;
};

struct KvmConfig {
    HelmGuestRule helm;
    ControlPortRule control_port;
    std::string helm_disk;          // the helm disk's PCI address
    std::vector<BoardRule> boards;  // at most one per board, in board order
    std::optional<TpmProxyRule> tpm;
    std::vector<StorageVmRule> storage_vms;  // by number
    ServiceVmAllowList service_vms{};
    friend auto operator==(const KvmConfig&, const KvmConfig&) -> bool = default;
};

// TPM 2.0 NV index handles are 0x01xxxxxx (TPM_HT_NV_INDEX).
inline constexpr std::uint32_t tpm_nv_index_first = 0x0100'0000;
inline constexpr std::uint32_t tpm_nv_index_last = 0x01FF'FFFF;

// Every hull.conf keyword KvmConfigParser reads. A build without
// CONFIG_AK_CARDLESS_HOSTS has no parser and refuses these lines by name
// (.kiro/specs/cardless-host-option/ Requirement 2.3), so this list is
// kept in every build; kvm_config_test checks the parser takes each one.
inline constexpr std::string_view kvm_keywords[] = {
    "profile",        "helm-guest",     "helm-control-port", "helm-disk",      "board",
    "tpm-proxy",      "storage-vm",     "storage-vm-drive",  "storage-vm-net", "service-vm-drive",
    "service-vm-net", "service-vm-tpm", "service-vm-image",
};
[[nodiscard]] constexpr auto is_kvm_keyword(std::string_view w) -> bool {
    for (const auto k : kvm_keywords) {
        if (k == w) {
            return true;
        }
    }
    return false;
}

// Collects the kvm lines of one hull.conf, then checks them together.
// parse_host_config() hands it every line whose keyword it does not know
// itself.
class KvmConfigParser {
public:
    // std::nullopt when `words[0]` is not a kvm keyword; otherwise whether
    // the line is well formed (the reason when not).
    [[nodiscard]] auto line(std::span<const std::string_view> words)
        -> std::optional<std::expected<void, std::string>>;
    // The configuration, std::nullopt for a file with no kvm lines, or why
    // the lines do not fit together.
    [[nodiscard]] auto finish() const -> std::expected<std::optional<KvmConfig>, std::string>;

private:
    auto helm_guest(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto control_port(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto helm_disk(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto board(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto tpm_proxy(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto storage_vm(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto storage_vm_drive(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto storage_vm_net(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    auto service_vm_line(std::span<const std::string_view> w) -> std::expected<void, std::string>;
    [[nodiscard]] auto attach_storage_lines(KvmConfig& cfg) const
        -> std::expected<void, std::string>;

    bool _profile{false};
    bool _any{false};  // any kvm line other than `profile`
    std::optional<HelmGuestRule> _helm;
    std::optional<ControlPortRule> _control_port;
    std::optional<std::string> _helm_disk;
    std::vector<BoardRule> _boards;
    std::optional<TpmProxyRule> _tpm;
    std::vector<StorageVmRule> _storage_vms;
    // Drive and network lines, checked against their storage-vm line in
    // finish() so the lines may come in any order.
    std::vector<std::pair<std::uint8_t, std::string>> _drives;
    std::vector<std::pair<std::uint8_t, StorageNetRule>> _nets;
    ServiceVmAllowList _service_vms;
};

// Every host CPU the profile holds back from tenants: every seat's, every
// board's and every storage VM's, ascending.
[[nodiscard]] auto kvm_reserved_cpus(const KvmConfig& config) -> std::vector<CpuId>;

// The CPUs tenants may use: `guest_cpus` (normally the isolated set) less
// kvm_reserved_cpus(). The ResourceAllocator, built from these, then also
// refuses any core with a sibling held back, since cores are only handed
// out whole.
[[nodiscard]] auto kvm_tenant_cpus(std::span<const CpuId> guest_cpus, const KvmConfig& config)
    -> std::vector<CpuId>;

// The 1 GiB pages the helm seats take: each seat's memory rounded up to
// whole pages. Software boards share tenant memory through memfd and are
// limited by their cgroup, not given pages.
[[nodiscard]] auto kvm_helm_hugepages(const KvmConfig& config) -> std::uint32_t;

// The 1 GiB pages the storage VMs take, each one's memory rounded up to
// whole pages; locked, like the helm seats', and subtracted from tenant
// memory in the capacity report (Requirement 8.4).
[[nodiscard]] auto kvm_storage_vm_hugepages(const KvmConfig& config) -> std::uint32_t;

// The boards' vfio-user functions as inventory entries: oar-net's are
// nic_vf, oar-blk's blk_fn, in the board's slot, function i being the
// board's function i. Then each storage VM's emulated NVMe controllers,
// blk_fn in its slot, of kind storage_vm.
[[nodiscard]] auto kvm_board_inventory(const KvmConfig& config) -> std::vector<InventoryEntry>;

// The storage VM `number`, or null.
[[nodiscard]] auto find_storage_vm(const KvmConfig& config, std::uint8_t number)
    -> const StorageVmRule*;

// The seats in id order: guest 1 is the active seat, guests 2 and 3 the
// standbys'.
[[nodiscard]] auto kvm_seats(const KvmConfig& config) -> std::vector<HelmSeat>;

}  // namespace ak::hull
