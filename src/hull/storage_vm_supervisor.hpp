// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// hull's storage VM supervisor (.kiro/specs/storage-vm-nvme/ task 5,
// Requirements 1.2, 1.4, 4.1, 4.2, 7, 8.1, 8.2; design "Windows and the
// relay", "Failure, restart and update"). On `kvm` with `storage-vm`
// lines, hull runs each storage VM itself, as it runs the helm group:
//
// - The image. A storage VM boots only from a storage VM image whose
//   signed HostImage descriptor (kind storage_vm) verifies under the
//   image keys compiled into hull, and whose bytes match it
//   (verify_storage_vm_image, the helm guest check with the other kind).
// - The VM. A VMM from the existing jailed launcher, its vCPUs pinned one
//   to one onto the storage-vm line's CPUs, its memory 1 GiB pages faulted
//   in at creation, and a vsock device for the relay and the oar-blk
//   sideband (CID storage_vm_cid; ports below). Its VMM ID is
//   storage_vm_vm_id(n), inside the range tenants are refused. Before
//   boot it is given its drives and its network function when that is a
//   PCI function, all cold-plugged (task 2's rule: drives before
//   windows, so their BARs are placed first).
// - Windows. A tenant with one of its volumes attached has each of its
//   RAM files (hull/tenant_memory.hpp: power-of-two zones) added as a
//   memory window (Cloud Hypervisor's ivshmem device, patch 0001) before
//   its first controller, and removed after its last: open_window() and
//   close_window() count controllers per tenant. Window n of a storage
//   VM sits at a fixed PCI address (window_address), which is how its
//   agent finds it; the relay's window table names the same n. Before
//   adding windows the VMM's RLIMIT_MEMLOCK is raised to cover them,
//   since VFIO pins window pages as it pins the VM's own.
// - Restart. A storage VM whose VMM exits is reaped (its drives' groups
//   back with root) and started again after `retry`; it comes back
//   `recovering` with its windows re-added once it has booted, and helm
//   re-prepares its functions and keys. hull reports the exit as a host
//   fault; the agent does that from take_events().
// - Heartbeat (task 11, Requirement 7.1). A booted storage VM must beat
//   (note_heartbeat, from its heartbeat connection) within
//   heartbeat_grace of booting and then at least once every
//   heartbeat_misses heartbeat intervals; one that does not is fenced:
//   killed, reaped and restarted as after an exit. restart() is the
//   planned form (an image update): reaped at once and launched again
//   without the retry wait, from the image file as it is then.
//
// What this does not do yet: the relay process per storage VM and the
// attach of its controllers, and hull-init wiring.
//
// Single-threaded, like HelmSupervisor: the agent's loop calls poll()
// whenever a storage VM's pidfd is readable or its retry timer fires.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <expected>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "hull/ch_config.hpp"
#include "hull/host_image.hpp"
#include "hull/passthrough_function.hpp"
#include "hull/storage_vm_config.hpp"
#include "hull/resource_allocator.hpp"
#include "hull/tenant_memory.hpp"
#include "hull/vmm_launcher.hpp"
#include "proto/host_image.hpp"
#include "proto/report.hpp"
#include "proto/storage_vm_boot.hpp"
#include "proto/storage_vm_layout.hpp"

namespace ak::hull {

// --- The image ------------------------------------------------------------------

[[nodiscard]] auto verify_storage_vm_image(std::span<const std::byte> descriptor,
                                           std::span<const std::byte> image,
                                           const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;

[[nodiscard]] auto load_storage_vm_image(const std::filesystem::path& image,
                                         const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;

// How storage VM `rule` boots from its verified image: the image as the
// kernel and, on its command line, what the image cannot know
// (proto/storage_vm_boot.hpp: its number, slot and functions, 2 MiB pages
// for half its memory, and for network volumes this server's ID and the
// storage network's addresses from its storage-vm-net line).
[[nodiscard]] auto storage_vm_payload(const StorageVmRule& rule,
                                      std::optional<std::uint64_t> server_id = std::nullopt)
    -> BootPayload;

// --- Numbers ----------------------------------------------------------------------

// Storage VM n's VMM: in the helm range (is_helm_guest_vm_id), past the
// helm guests' 1 to 3.
[[nodiscard]] constexpr auto storage_vm_vm_id(std::uint8_t number) noexcept -> VmId {
    return helm_guest_vm_id_base | (0x10U + number);
}

// vsock ports, window and doorbell slots: proto/storage_vm_layout.hpp,
// which the storage VM shares. The storage VM's controller for function f
// listens on storage_vm_controller_port(f) (libvfio-user's vsock
// transport, one port per controller), where hull connects for the relay.
// The storage VM connects out to the notify port (hull's listener, handed
// to the relay) and listens on the oar-blk sideband port helm reaches
// through hull.
using proto::max_storage_vm_windows;
using proto::storage_vm_cid;
using proto::storage_vm_controller_port;
using proto::storage_vm_controller_port_base;
using proto::storage_vm_notify_port;
using proto::storage_vm_pci_segments;
using proto::storage_vm_sideband_port;
inline constexpr std::uint64_t storage_vm_memlock_margin = std::uint64_t{256} << 20U;

[[nodiscard]] auto window_device_id(std::uint32_t window) -> std::string;

struct WindowAddress {
    std::uint16_t segment{0};
    std::uint8_t device{0};
    friend auto operator==(const WindowAddress&, const WindowAddress&) -> bool = default;
};
[[nodiscard]] auto window_address(std::uint32_t window) -> WindowAddress;

// Doorbell pages (design "Doorbells"): one file per function, mirroring
// NVMe BAR0 as SPDK's vfio-user transport lays it out (16 KiB, doorbells
// from 0x1000). The relay gives the file to the tenant as BAR0's
// sparse-mmap area and the storage VM has it from boot as a window, so a
// doorbell write is a store its reactor sees. The files outlive storage
// VM restarts, since a tenant keeps its mapping: <dir>/sv-<n>/fn-<f>,
// directory 0711, files 0660 owned by root with the VMM's group.
using proto::storage_vm_doorbell_size;
[[nodiscard]] auto doorbell_device_id(std::uint16_t function) -> std::string;
[[nodiscard]] auto doorbell_address(std::uint16_t function) -> WindowAddress;
[[nodiscard]] auto doorbell_file(const std::filesystem::path& dir, std::uint8_t number,
                                 std::uint16_t function) -> std::filesystem::path;
// Storage VM n's window record table (proto/storage_vm_layout.hpp):
// <dir>/sv-<n>/records, root's with the VMM's group, 0660, device
// "ak-rec". Never given to a tenant.
[[nodiscard]] auto record_file(const std::filesystem::path& dir, std::uint8_t number)
    -> std::filesystem::path;
inline constexpr std::string_view record_device_id = "ak-rec";
// Creates storage VM `rule.number`'s doorbell files and record table, or
// keeps those that exist (their contents too), and gives them group
// `gid`: the ivshmem devices for its configuration. The errno on failure.
[[nodiscard]] auto prepare_doorbells(const std::filesystem::path& dir, const StorageVmRule& rule,
                                     gid_t gid) -> std::expected<std::vector<IvshmemDevice>, int>;

// --- The VM -----------------------------------------------------------------------

// One running storage VM. Destroying it kills and reaps its VMM.
class StorageVm {
public:
    StorageVm() = default;
    StorageVm(const StorageVm&) = delete;
    auto operator=(const StorageVm&) -> StorageVm& = delete;
    StorageVm(StorageVm&&) = delete;
    auto operator=(StorageVm&&) -> StorageVm& = delete;
    virtual ~StorageVm() = default;

    [[nodiscard]] virtual auto pidfd() const noexcept -> int = 0;
    [[nodiscard]] virtual auto booted() -> bool = 0;
    // Hot-adds `file` (`size` bytes) as window `window`; removes it.
    [[nodiscard]] virtual auto add_window(std::uint32_t window, const std::filesystem::path& file,
                                          std::uint64_t size) -> bool = 0;
    [[nodiscard]] virtual auto remove_window(std::uint32_t window) -> bool = 0;
    // Wires slot `slot` of the notify device to eventfd `fd`, or unwires
    // it (-1). False if the VMM refused, or has no notify device.
    [[nodiscard]] virtual auto notify_set(std::uint32_t /*slot*/, int /*fd*/) -> bool {
        return false;
    }
    // RLIMIT_MEMLOCK of the VMM.
    [[nodiscard]] virtual auto set_memlock(std::uint64_t bytes) -> bool = 0;
    // Why the last add_window or set_memlock failed (the VMM's reason or
    // the error), for hull-agent's log; empty if nothing says.
    [[nodiscard]] virtual auto last_failure() const -> std::string { return {}; }
    // The VMM's GID, which the tenants' memory files are shared with.
    [[nodiscard]] virtual auto gid() const noexcept -> gid_t = 0;
    [[nodiscard]] virtual auto vsock_socket() const -> std::filesystem::path = 0;
    // Gives every cold-plugged function's group back to root. Only after
    // the VMM is reaped.
    virtual auto revoke_all() -> void = 0;
    virtual auto kill() -> void = 0;
    [[nodiscard]] virtual auto wait() -> std::expected<int, int> = 0;
};

class StorageVmLauncher {
public:
    StorageVmLauncher() = default;
    StorageVmLauncher(const StorageVmLauncher&) = delete;
    auto operator=(const StorageVmLauncher&) -> StorageVmLauncher& = delete;
    StorageVmLauncher(StorageVmLauncher&&) = delete;
    auto operator=(StorageVmLauncher&&) -> StorageVmLauncher& = delete;
    virtual ~StorageVmLauncher() = default;

    // A booting storage VM with `functions` (its drives, then its network
    // function if that is PCI) cold-plugged.
    [[nodiscard]] virtual auto launch(const StorageVmRule& rule,
                                      std::span<const HelmFunction> functions)
        -> std::expected<std::unique_ptr<StorageVm>, LaunchFailure> = 0;
};

// What storage VM `rule` is given: its CPUs and memory in 1 GiB pages.
[[nodiscard]] auto storage_vm_allocation(const StorageVmRule& rule) -> Allocation;

// The real launcher, as JailedHelmGuestLauncher: `payload` boots the
// verified storage VM image as a kernel.
class JailedStorageVmLauncher final : public StorageVmLauncher {
public:
    JailedStorageVmLauncher(VmmLauncher& vmm, std::map<std::uint8_t, BootPayload> payloads,
                            std::filesystem::path run_dir,
                            std::filesystem::path doorbell_dir = default_doorbell_dir,
                            bool serial_tty = false)
        : _vmm{&vmm},
          _payloads{std::move(payloads)},
          _run_dir{std::move(run_dir)},
          _doorbell_dir{std::move(doorbell_dir)},
          _serial_tty{serial_tty} {}

    [[nodiscard]] auto launch(const StorageVmRule& rule, std::span<const HelmFunction> functions)
        -> std::expected<std::unique_ptr<StorageVm>, LaunchFailure> override;

private:
    VmmLauncher* _vmm;
    std::map<std::uint8_t, BootPayload> _payloads;  // by storage VM number
    std::filesystem::path _run_dir;
    std::filesystem::path _doorbell_dir;
    // The storage VM's console on its VMM's stdout (a debug build's
    // hull-agent --vmm-stderr, as for helm guests). Off everywhere else.
    bool _serial_tty{false};
};

// --- The supervisor ---------------------------------------------------------------

struct StorageVmPlan {
    StorageVmRule rule;
    std::vector<HelmFunction> functions;  // drives, then the network function
};

#if AK_CARDLESS_HOSTS
// Storage VM `number`'s network function served by oar-net on one VLAN
// of its uplink (`storage-vm-net <n> oar-net vlan <v>`, kvm only): its
// vfio-user socket in the board directory.
[[nodiscard]] auto storage_net_socket(const std::filesystem::path& board_dir, std::uint8_t number)
    -> std::filesystem::path;
#endif

// Every storage VM's plan from hull.conf: its drives ("ak-sv<n>-drive-<i>")
// and then its network function ("ak-sv<n>-net"). A PCI drive or NIC must
// be alone in its IOMMU group (Requirement 1.4: the storage VM reaches
// nothing else, and no tenant shares a group with it); the first that is
// not is named in the error. An oar-net function is its socket.
// (A VLAN on oar-net's uplink is kvm's, CONFIG_AK_CARDLESS_HOSTS: without
// it such a rule is an error, though hull.conf never parses to one.)
[[nodiscard]] auto storage_vm_plans(std::span<const StorageVmRule> rules,
                                    const std::filesystem::path& sysfs,
                                    const std::filesystem::path& board_dir)
    -> std::expected<std::vector<StorageVmPlan>, std::string>;

struct StorageVmSupervisorConfig {
    std::vector<StorageVmPlan> vms;
    std::chrono::milliseconds retry{std::chrono::seconds{1}};
    // Heartbeats: the first is due heartbeat_grace after boot (SPDK and
    // the drives come up first), then one per interval; this many missed
    // in a row fence the VM.
    std::chrono::milliseconds heartbeat_interval{proto::storage_vm_heartbeat_interval_ms};
    std::uint32_t heartbeat_misses{3};
    std::chrono::milliseconds heartbeat_grace{std::chrono::seconds{60}};
};

// What the agent acts on.
struct StorageVmUp {
    std::uint8_t number{0};
    bool restarted{false};  // false the first time this boot
    std::filesystem::path vsock_socket;
};
// Why a storage VM went down.
enum class StorageVmLostReason : std::uint8_t {
    exited = 1,   // its VMM exited (or was killed by something else)
    fenced = 2,   // it missed its heartbeats: hull killed it
    planned = 3,  // restart(): an update, or an operator's restart
};
[[nodiscard]] auto to_string(StorageVmLostReason r) noexcept -> const char*;
struct StorageVmLost {
    std::uint8_t number{0};
    std::uint8_t slot{0};  // its hull.conf slot, which helm's faults name
    StorageVmLostReason reason{StorageVmLostReason::exited};
    int wait_status{0};  // the VMM's, or -errno if it could not be reaped
};
using StorageVmEvent = std::variant<StorageVmUp, StorageVmLost>;

struct StorageVmStats {
    std::uint64_t launched{0};
    std::uint64_t launch_failures{0};
    std::uint64_t exits{0};  // every reap: exits, fences and planned restarts
    std::uint64_t fences{0};
    std::uint64_t planned_restarts{0};
    std::uint64_t heartbeats{0};
    std::uint64_t window_failures{0};
};

enum class WindowError : std::uint8_t {
    unknown_storage_vm,
    bad_size,  // no zones, more than 16, or one not a power of two
    mismatch,  // the tenant's windows are open with other zones
    full,      // no free window IDs
    not_open,  // close_window with no controller open
    vmm,       // the VMM refused a window or its memlock
};

[[nodiscard]] auto to_string(WindowError e) noexcept -> const char*;

class StorageVmSupervisor {
public:
    using Clock = std::chrono::steady_clock;

    StorageVmSupervisor(StorageVmSupervisorConfig config, StorageVmLauncher& launcher);

    // Reaps exited VMs, notes booted ones (re-adding their windows),
    // starts VMs that are down once their retry time has come. Whether
    // anything changed.
    auto poll() -> bool;

    // A controller of `tenant`'s is about to be attached on storage VM
    // `number`: the tenant's RAM `zones` must be windows there. The first
    // open adds them, all or none; later ones count. While the VM is down
    // the windows are kept and added once it is back. The window IDs, in
    // zone order, for the relay's window table.
    [[nodiscard]] auto open_window(std::uint8_t number, VmId tenant,
                                   std::span<const MemoryZone> zones)
        -> std::expected<std::vector<std::uint32_t>, WindowError>;
    // The GID tenants' memory files must have for storage VM `number`'s
    // VMM to open them, or nullopt while it is down.
    [[nodiscard]] auto memory_gid(std::uint8_t number) const -> std::optional<gid_t>;
    // A controller of `tenant`'s is gone; the last close removes the window.
    [[nodiscard]] auto close_window(std::uint8_t number, VmId tenant)
        -> std::expected<void, WindowError>;
    // How many of `tenant`'s controllers hold its window on `number`.
    [[nodiscard]] auto window_holders(std::uint8_t number, VmId tenant) const -> std::uint32_t;
    // Wires notify slot `slot` of booted storage VM `number` to `fd` (-1
    // unwires). False if it is down or its VMM refused.
    [[nodiscard]] auto notify_set(std::uint8_t number, std::uint32_t slot, int fd) -> bool;

    // running (up), recovering (up again after an exit, until
    // note_recovered), or nullopt while down or unknown.
    [[nodiscard]] auto state(std::uint8_t number) const -> std::optional<proto::StorageVmState>;
    // helm has re-prepared what the storage VM serves after a restart.
    auto note_recovered(std::uint8_t number) -> void;
    // Storage VM `number` beat. Ignored unless it is booted.
    auto note_heartbeat(std::uint8_t number) -> void;
    // A planned restart: a running VM is stopped now and launched again
    // on the next poll(). False for an unknown number or one that is down.
    auto restart(std::uint8_t number) -> bool;

    [[nodiscard]] auto exit_fds() const -> std::vector<int>;
    // The soonest retry or heartbeat deadline: when poll() is next due
    // without an fd waking it.
    [[nodiscard]] auto retry_deadline() const -> std::optional<Clock::time_point>;
    [[nodiscard]] auto take_events() -> std::vector<StorageVmEvent>;
    // Each launch since the last call, in order: the VM's number and,
    // when it failed, why. Only for the agent's log; a failed launch is
    // retried on its own.
    struct LaunchAttempt {
        std::uint8_t number{0};
        std::optional<LaunchFailure> failure;
    };
    [[nodiscard]] auto take_launches() -> std::vector<LaunchAttempt>;
    [[nodiscard]] auto stats() const noexcept -> const StorageVmStats& { return _stats; }
    // What the last refused window (open_window's WindowError::vmm) ran
    // into: the step, the window and the VMM's reason.
    [[nodiscard]] auto last_window_failure() const -> const std::string& { return _window_failure; }

    auto set_clock(std::function<Clock::time_point()> now) -> void { _now = std::move(now); }

private:
    struct Window {
        std::vector<MemoryZone> zones;
        std::vector<std::uint32_t> ids;  // one per zone
        std::vector<bool> in_vm;         // one per zone: added to the running VM
        std::uint32_t holders{0};
        [[nodiscard]] auto added() const -> bool {
            return std::ranges::all_of(in_vm, [](bool b) { return b; });
        }
    };
    struct Vm {
        StorageVmPlan plan;
        std::unique_ptr<StorageVm> vm;
        bool booted{false};
        bool ever_up{false};
        bool recovering{false};
        std::optional<Clock::time_point> retry_at;  // when down
        Clock::time_point beat_due{};               // when booted: fenced past this
        std::map<VmId, Window> windows;
    };

    auto find(std::uint8_t number) -> Vm*;
    [[nodiscard]] auto find(std::uint8_t number) const -> const Vm*;
    auto reap(Vm& v, StorageVmLostReason reason) -> void;
    auto add_windows(Vm& v) -> void;
    // Adds those of `w`'s windows the running VM lacks, all or none.
    auto add(Vm& v, Window& w) -> bool;
    // The memlock the VM needs with every window it holds plus `extra`.
    [[nodiscard]] auto memlock_for(const Vm& v, std::uint64_t extra) const -> std::uint64_t;
    // `count` free window IDs of `v`, or none if there are not enough.
    [[nodiscard]] auto free_ids(const Vm& v, std::size_t count) const
        -> std::optional<std::vector<std::uint32_t>>;

    std::vector<Vm> _vms;
    StorageVmLauncher* _launcher;
    std::chrono::milliseconds _retry;
    std::chrono::milliseconds _heartbeat_interval;
    std::uint32_t _heartbeat_misses;
    std::chrono::milliseconds _heartbeat_grace;
    std::deque<StorageVmEvent> _events;
    std::vector<LaunchAttempt> _launches;
    StorageVmStats _stats;
    std::string _window_failure;
    std::function<Clock::time_point()> _now{[] { return Clock::now(); }};
};

}  // namespace ak::hull
