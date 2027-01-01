// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// VmSupervisor: the VMs on this server (.kiro/specs/hull-host-agent/
// task 8, Requirements 6 and 8.1; design.md "VmSupervisor", "Reset",
// "Error handling").
//
//   CREATE_VM   allocate whole cores and 1 GiB pages (or refuse with
//               insufficient_resources, taking nothing), start a jailed
//               Cloud Hypervisor (VmmLauncher), give it the VM's
//               configuration with vm.create, cold-plug the direct drives
//               it names (storage-vm-nvme Requirement 20: each must be
//               ready, else conflict; none without set_direct_drives:
//               unsupported), answer ok. The VM is then `created`: it
//               holds only those drives and has not booted; it boots
//               from the volume the controller attaches next (task 9).
//               Any failing step undoes the ones before it. A drive's
//               release waits for its sanitize (DirectDriveHost), so its
//               DEVICE_RELEASED comes later than the other functions'.
//   DESTROY_VM  kill the VMM, reap it, answer ok, then reset every function
//               the VM held and send one DEVICE_RELEASED per function, then
//               return its cores, pages, cgroup and UID.
//   VMM exit    a VMM that exits without DESTROY_VM (the guest powered off,
//               the VMM crashed or was killed) produces VM_EXITED, then the
//               same reset and release sequence (Requirement 6.4).
//               A VM ID of helm's own guests (helm_guest_vm_id) is
//               refused with `conflict`, as is any CREATE_VM while the
//               start gate (set_start_gate) is closed.
//   LIST_VMS    the VMs by ID (mailbox.hpp, VmList).
//   VM_STATUS   one VM's state, vCPUs, pages and device count.
//
// On `kvm` (helm-kvm-guests task 4) a function may be a software board's
// vfio-user function: attach passes its socket with vm.add-user-device
// instead of handing over a VFIO group, and its board resets it. When a
// board restarts, replug_board() and poll_replugs() unplug and re-plug
// each of its functions in the VMs holding them.
//
// On a host with storage VMs (storage-vm-nvme task 5) every tenant's RAM
// is zone files, and a `vfio-user storage-vm` function attaches as a
// vfio-user socket the relay serves (StorageFunctions, set by
// set_storage_functions): its detach closes the controller instead of
// resetting a device.
//
// Attach and detach (task 9, Requirement 7):
//
//   ATTACH_DEVICE / ATTACH_VOLUME
//               the function must be in the boot inventory with the type
//               the command names (unknown_device) and held by no VM
//               (conflict). The agent hands its VFIO group node to the
//               VM's UID, then vm.add-device: a cold-plug while the VM is
//               `created`, a hot-plug once it runs. The first storage
//               function attached to a created VM is its boot volume: the
//               agent boots the VM right after (Requirement 6.2). With a
//               kernel payload (--kernel, harbor's tenants) there is no
//               boot volume, so the first function of any kind boots it
//               and the rest hot-plug. ok once
//               the VMM has the function open. A failure undoes the grant
//               (and the add, if the boot failed).
//   DETACH_DEVICE / DETACH_VOLUME
//               vm.remove-device. A created VM drops the function from its
//               configuration at once: reset, DEVICE_RELEASED, ok. A running
//               VM is asked to eject it (ACPI), and the agent answers
//               `accepted` and polls vm.info (poll_detaches). When the
//               function leaves the VM's configuration -- the guest
//               ejected it -- it is reset and released. If timeout_s passes
//               first, the command's policy applies:
//                 destroy_vm  the VM is killed: VM_EXITED (vmm_failure,
//                             128 + SIGKILL), then every function it held is
//                             reset and released;
//                 force       Cloud Hypervisor has no surprise removal, so
//                             the function cannot leave a running VMM
//                             without the guest. The agent resets it in
//                             place, which takes the device's state away
//                             from the guest, and releases it only when the
//                             guest finally ejects it or the VM ends; until
//                             then no other VM can be given it.
//               DETACH_VOLUME under `wait` (block-volume task 13) reaches
//               hull only after the guest released the disk: the timeout
//               and policy do not apply and the agent waits for the eject.
//
// Events are queued, never sent from inside a command: the mailbox client
// writes the command's response first, and only then does the agent's loop
// send what take_events() returns. helm therefore sees DESTROY_VM's ok
// before the DEVICE_RELEASED events it is waiting for, never the reverse.
//
// Single-threaded: the agent's loop calls the command methods, then
// poll_exits() whenever a VMM's pidfd is readable (or on a timer), then
// sends take_events().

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
#include <utility>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/ch_config.hpp"
#include "hull/device_inventory.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/resource_allocator.hpp"
#include "hull/tenant_memory.hpp"
#include "hull/vmm_launcher.hpp"

namespace ak::hull {

// The storage VMs' side of a tenant's `vfio-user storage-vm` function
// (storage-vm-nvme task 5; hull/storage_attach.hpp implements it).
class StorageFunctions {
public:
    StorageFunctions() = default;
    StorageFunctions(const StorageFunctions&) = delete;
    auto operator=(const StorageFunctions&) -> StorageFunctions& = delete;
    StorageFunctions(StorageFunctions&&) = delete;
    auto operator=(StorageFunctions&&) -> StorageFunctions& = delete;
    virtual ~StorageFunctions() = default;

    // Readies `entry` for tenant `vm_id`, whose RAM is `zones`: its windows
    // in the storage VM and its controller at the relay. The relay's
    // socket for it is then socket(entry), which the tenant's VMM adds.
    [[nodiscard]] virtual auto open(const InventoryEntry& entry, VmId vm_id,
                                    std::span<const MemoryZone> zones)
        -> std::expected<void, helm::mailbox::Status> = 0;
    // The tenant's VMM no longer holds it: the controller and, with the
    // tenant's last, its windows go.
    virtual auto close(const InventoryEntry& entry, VmId vm_id) -> void = 0;
    [[nodiscard]] virtual auto socket(const InventoryEntry& entry) const
        -> std::filesystem::path = 0;
    // Whether the relay has `entry`'s storage stream, so a VMM opening its
    // socket is answered at once. Until then the relay holds the VMM's
    // first message, and the storage VM brings a controller up only with
    // its key (storage-vm-nvme Requirement 7.3), which helm delivers once
    // the attach is answered: a boot or hot-add made before would wait on
    // itself.
    [[nodiscard]] virtual auto serving(const InventoryEntry& entry) const -> bool = 0;
};

// The direct drives' side of a tenant's nvme_drive devices
// (storage-vm-nvme Requirement 20; hull/direct_drives.hpp implements it,
// only with CONFIG_AK_DIRECT_DRIVES).
class DirectDriveHost {
public:
    DirectDriveHost() = default;
    DirectDriveHost(const DirectDriveHost&) = delete;
    auto operator=(const DirectDriveHost&) -> DirectDriveHost& = delete;
    DirectDriveHost(DirectDriveHost&&) = delete;
    auto operator=(DirectDriveHost&&) -> DirectDriveHost& = delete;
    virtual ~DirectDriveHost() = default;

    // Whether CREATE_VM may give `drive` to a VM: sanitized, firmware
    // unchanged, held by none.
    [[nodiscard]] virtual auto ready(const InventoryEntry& drive) const -> bool = 0;
    // VM `vm_id` holds it from now on.
    virtual auto taken(const InventoryEntry& drive, std::uint64_t vm_id) -> void = 0;
    // VM `vm_id`'s VMM is gone and the drive's group is back with root;
    // `reset_ok` is its function reset. The drive's DEVICE_RELEASED comes
    // out of take_events() once its sanitize and firmware check are done.
    virtual auto released(const InventoryEntry& drive, std::uint64_t vm_id, bool reset_ok)
        -> void = 0;
    // Advances every sanitize; whether any finished.
    virtual auto poll() -> bool = 0;
    // DIRECT_DRIVE, DRIVE_SANITIZED, DEVICE_RELEASED and HOST_FAULT
    // events, oldest first.
    [[nodiscard]] virtual auto take_events() -> std::vector<helm::mailbox::Body> = 0;
    // Every drive's DIRECT_DRIVE again (a new mailbox connection).
    virtual auto resend_states() -> void = 0;
};

struct SupervisorStats {
    std::uint64_t created{0};
    std::uint64_t destroyed{0};
    std::uint64_t exited{0};  // VMM exits hull did not cause
    std::uint64_t launch_failures{0};
    std::uint64_t api_failures{0};
    std::uint64_t reset_failures{0};
    std::uint64_t attached{0};
    std::uint64_t detached{0};         // functions released after a detach
    std::uint64_t detach_timeouts{0};  // policies applied
    std::uint64_t forced_in_place{0};  // force: reset while the guest still holds it
};

class VmSupervisor {
public:
    VmSupervisor(ResourceAllocator& allocator, VmmLauncher& launcher, FunctionResetter& resetter,
                 const DeviceInventory& inventory, BootPayload payload)
        : _allocator{&allocator},
          _launcher{&launcher},
          _resetter{&resetter},
          _inventory{&inventory},
          _payload{std::move(payload)} {}

    VmSupervisor(const VmSupervisor&) = delete;
    auto operator=(const VmSupervisor&) -> VmSupervisor& = delete;
    VmSupervisor(VmSupervisor&&) = delete;
    auto operator=(VmSupervisor&&) -> VmSupervisor& = delete;
    // Kills every VMM still running; sends nothing.
    ~VmSupervisor() = default;

    [[nodiscard]] auto create(const helm::mailbox::CreateVm& cmd) -> helm::mailbox::Status;
    [[nodiscard]] auto destroy(const helm::mailbox::DestroyVm& cmd) -> helm::mailbox::Status;
    [[nodiscard]] auto attach(std::uint64_t vm_id, const helm::mailbox::DeviceRef& ref)
        -> helm::mailbox::Status;
    [[nodiscard]] auto detach(std::uint64_t vm_id, const helm::mailbox::DeviceRef& ref,
                              std::uint16_t timeout_s, helm::mailbox::DetachPolicy policy)
        -> helm::mailbox::Status;
    // ATTACH_VOLUME and DETACH_VOLUME at a target function (NVMe/TCP or
    // iSCSI, storage-vm-nvme task 17): no device stands behind one, so
    // nothing is plugged. An iSCSI attachment that is a created VM's first
    // storage function, with a firmware payload, is its boot volume
    // (task 17d): the VM boots only at iscsi_boot() for it, and the
    // functions attached meanwhile are cold-plugged without booting it.
    // Its detach before then leaves the VM without a boot volume again.
    [[nodiscard]] auto attach_target(const helm::mailbox::AttachVolume& cmd)
        -> helm::mailbox::Status;
    [[nodiscard]] auto detach_target(const helm::mailbox::DetachVolume& cmd)
        -> helm::mailbox::Status;
    // ISCSI_BOOT (task 17d): the boot volume's logins. Writes the firmware's
    // settings (proto/iscsi_boot.hpp) to the file the VM's fw_cfg device
    // reads, then boots the VM, once its storage functions serve. conflict
    // unless the VM is created and cmd.volume_id is its iSCSI boot volume.
    [[nodiscard]] auto iscsi_boot(const helm::mailbox::IScsiBoot& cmd) -> helm::mailbox::Status;
    [[nodiscard]] auto list() const -> CommandOutcome;
    // Why the last create or attach answered internal_error (the step
    // and the VMM's reason), for the agent's log; take_failure() clears
    // it.
    [[nodiscard]] auto take_failure() -> std::string { return std::exchange(_failure, {}); }
    [[nodiscard]] auto status(const helm::mailbox::VmStatus& cmd) const -> CommandOutcome;
    // VM_CENSUS (bluefield2-control-card task 12): a page of every VM with
    // its size, for a helm that restarted in place.
    [[nodiscard]] auto census(const helm::mailbox::VmCensus& cmd) const -> CommandOutcome;

    // Handles every VMM that has exited since the last call: VM_EXITED, then
    // resets and releases. Returns how many it found.
    auto poll_exits() -> std::size_t;

    // Checks every pending detach once (one vm.info per VM that has one):
    // releases what the guest ejected and applies the policy of each
    // detach whose timeout has passed. Returns how many functions it
    // released. Call it periodically while has_pending_detaches().
    auto poll_detaches() -> std::size_t;
    [[nodiscard]] auto has_pending_detaches() const noexcept -> bool;

    // On `kvm`: asked before every CREATE_VM, which is refused with
    // `conflict` while it says no (HelmSupervisor::tenants_allowed, helm-
    // kvm-guests Requirement 3.1). None: every CREATE_VM may go ahead.
    auto set_start_gate(std::function<bool()> gate) -> void { _start_gate = std::move(gate); }

    // On `kvm` (task 4): what every tenant's configuration adds (shared
    // memory, so the software boards can map it), and where the boards'
    // vfio-user sockets are (vfio_user_socket()).
    auto set_vm_extras(VmExtras extras) -> void { _extras = std::move(extras); }
    auto set_user_device_dir(std::filesystem::path dir) -> void { _user_dir = std::move(dir); }

    // A host with storage VMs (storage-vm-nvme task 5): every tenant's RAM
    // is power-of-two zone files in `mem_dir` (hull/tenant_memory.hpp),
    // owned by its VMM, so a storage VM can map them once one of its
    // `vfio-user storage-vm` functions is attached; `storage` serves those
    // functions. Without it they are refused as unsupported.
    auto set_storage_functions(StorageFunctions* storage,
                               std::filesystem::path mem_dir = default_memory_dir) -> void {
        _storage = storage;
        _mem_dir = std::move(mem_dir);
    }

    // A host with direct drives (storage-vm-nvme Requirement 20): CREATE_VM
    // may name `drives`' nvme_drive functions, which are cold-plugged
    // before the VM boots and released through `drives` when it ends.
    // Without it a CREATE_VM naming any drive is refused as unsupported.
    auto set_direct_drives(DirectDriveHost* drives) -> void { _drives = drives; }
    // Advances the drives' sanitizes and queues their events with the
    // supervisor's. Call it on every loop turn while set.
    auto poll_drives() -> bool;
    // Every drive's state again, for a new mailbox connection.
    auto resend_drive_states() -> void;

    // A software board restarted: its functions vanished under the VMs
    // holding them. Asks each VMM to remove every such function (the guest
    // sees a hot-unplug), then poll_replugs() adds each back once the VMM
    // no longer lists it (the re-plug). Returns how many it asked about.
    auto replug_board(proto::SoftwareBoard board) -> std::size_t;
    // One vm.info per VM with a pending re-plug; returns how many it added
    // back. A function whose re-add fails is released (DEVICE_RELEASED,
    // reset failed), so helm faults it rather than waiting.
    auto poll_replugs() -> std::size_t;
    [[nodiscard]] auto has_pending_replugs() const noexcept -> bool;

    // A storage-VM function attached before its controller was serving
    // (StorageFunctions::serving) is answered `ok` at once and finished
    // here: a running VM's is hot-added, and a created VM that its attach
    // would have booted boots once every storage function it holds is
    // serving. A failed hot-add releases the function (DEVICE_RELEASED,
    // so helm faults it); a failed boot ends the VM (VM_EXITED). Either
    // leaves its reason for take_failure(). Returns how many functions
    // and boots it finished.
    auto poll_storage() -> std::size_t;
    [[nodiscard]] auto has_pending_storage() const noexcept -> bool;

    using Clock = std::chrono::steady_clock;
    // For tests: the clock detach deadlines are measured on.
    auto set_clock(std::function<Clock::time_point()> now) -> void { _now = std::move(now); }

    // The VMMs' pidfds, for the agent's poll set.
    [[nodiscard]] auto exit_fds() const -> std::vector<int>;

    // Events queued since the last call, oldest first.
    [[nodiscard]] auto take_events() -> std::vector<helm::mailbox::Body>;

    [[nodiscard]] auto vm_count() const noexcept -> std::size_t { return _vms.size(); }
    // Kills every tenant VMM and releases what it held, as DESTROY_VM
    // would, before the host powers off or reboots (helm-kvm-guests
    // Requirement 9.2, task 11). Sends nothing: helm is going too.
    // Returns how many it stopped.
    auto stop_all() -> std::size_t;
    [[nodiscard]] auto contains(std::uint64_t vm_id) const noexcept -> bool {
        return _vms.contains(vm_id);
    }
    [[nodiscard]] auto stats() const noexcept -> const SupervisorStats& { return _stats; }

private:
    // A detach the guest has been asked to complete.
    struct PendingDetach {
        helm::mailbox::DeviceRef ref;
        std::optional<Clock::time_point> deadline;  // none: wait for the eject
        helm::mailbox::DetachPolicy policy{helm::mailbox::DetachPolicy::force};
        bool forced{false};  // reset in place already
    };

    // What the supervisor keeps per VM. Task 9's attach and detach add and
    // remove functions; the state moves to running at boot.
    struct Vm {
        std::unique_ptr<VmmHandle> vmm;
        Allocation allocation;
        helm::mailbox::VmRunState state{helm::mailbox::VmRunState::created};
        std::vector<helm::mailbox::DeviceRef> devices;  // in attach order
        std::vector<PendingDetach> pending;
        std::vector<helm::mailbox::DeviceRef> replugs;  // removed, to add back
        std::vector<MemoryZone> zones;                  // its RAM files, if any
        // Storage functions attached while their controller was not
        // serving, to hot-add (running VM); and a boot waiting on them.
        std::vector<helm::mailbox::DeviceRef> awaiting;
        bool boot_waiting{false};
        // Its fw_cfg file of iSCSI boot settings (a firmware payload only),
        // and the iSCSI attachment it boots from, until it boots.
        std::optional<std::filesystem::path> iscsi_boot_file{};
        std::optional<std::uint64_t> iscsi_boot_volume{};
    };

    // Resets and releases every function `vm` held (DEVICE_RELEASED each),
    // then returns its resources. `vm` must already be dead and reaped.
    auto release_vm(std::uint64_t vm_id, Vm& vm) -> void;
    // Takes one function back from a VM whose VMM no longer has it:
    // revokes its group, resets it, queues DEVICE_RELEASED.
    auto release_function(std::uint64_t vm_id, Vm& vm, const helm::mailbox::DeviceRef& ref) -> void;
    // Kills a VM the agent decided to end (destroy_vm policy): VM_EXITED,
    // then release_vm. Erases it from _vms.
    auto kill_vm(std::map<std::uint64_t, Vm>::iterator it) -> void;
    [[nodiscard]] auto holder_of(const helm::mailbox::DeviceRef& ref) const -> const Vm*;
    // Whether every storage function `vm` holds is serving.
    [[nodiscard]] auto storage_serving(const Vm& vm) const -> bool;
    // Boots a created VM now, or once its storage functions serve
    // (boot_waiting). Errors: the VMM's refusal, for the caller's undo.
    [[nodiscard]] auto boot_or_wait(Vm& vm) -> std::expected<void, VmmApiFailure>;
    [[nodiscard]] auto socket_of(const InventoryEntry& e) const -> std::filesystem::path;
    auto queue_event(helm::mailbox::Body event) -> void { _events.push_back(std::move(event)); }

    ResourceAllocator* _allocator;
    VmmLauncher* _launcher;
    FunctionResetter* _resetter;
    const DeviceInventory* _inventory;
    BootPayload _payload;
    std::map<std::uint64_t, Vm> _vms;
    std::deque<helm::mailbox::Body> _events;
    SupervisorStats _stats;
    std::function<Clock::time_point()> _now{[] { return Clock::now(); }};
    std::function<bool()> _start_gate;
    VmExtras _extras;
    std::filesystem::path _user_dir{"/run/hull/boards"};
    StorageFunctions* _storage{nullptr};
    DirectDriveHost* _drives{nullptr};
    std::filesystem::path _mem_dir{default_memory_dir};
    std::string _failure;
};

// The exit reason and status VM_EXITED reports for a VMM wait status: a
// clean exit (status 0) is the guest powering off; any other exit code or
// a signal is a VMM failure, reported as the exit code or 128 + signal.
[[nodiscard]] auto exit_report(int wait_status) noexcept
    -> std::pair<helm::mailbox::ExitReason, std::uint32_t>;

}  // namespace ak::hull
