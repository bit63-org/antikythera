# Requirements Document — Storage VM: emulated NVMe without a DPU

## Introduction

On a BlueField-3, DOCA SNAP-4 gives every guest a real NVMe (or
virtio-blk) PCIe function whose back end runs on the card's Arm cores.
The guest uses its stock NVMe driver and never learns where its blocks
live. BlueField-3 is out of budget (Clark, 2026-11-30), BlueField-2
needs a SNAP-3 licence per card for the same thing, and Clark chose
NVMe/TCP and iSCSI to the guest on BlueField-2 instead (`dpu-profiles`
Requirement 7). Cardless hosts (`helm-kvm-guests`) serve virtio-blk from
an oar-blk process on the host.

Clark asked (2026-12-03) whether a BlueField SNAP device with NVMe
attached could be emulated by a very small guest VM on the bare metal.
This spec says how: a **storage VM** on the host plays the DPU. The
host's NVMe drives go into it by VFIO, it runs SPDK and oar-blk, and it
presents an emulated NVMe controller to each tenant guest. Where each
I/O goes (a local drive, khold over the network, an image in S3, or
hold) is decided inside the storage VM, as SNAP decides it on a card.

The interesting problem is one `helm-kvm-guests` recorded as a reason
not to put oar roles in a guest: a device served from inside a VM cannot
normally reach a tenant's memory, because the vfio-user protocol shares
guest memory by passing file descriptors to a host process, and Cloud
Hypervisor has no virtio-vhost-user. This spec closes that gap with a
small host-side **relay** and **memory windows** (design, "Data path").

Goals, in order:

1. A tenant guest sees an NVMe controller, the device it would see on a
   BlueField-3 under SNAP-4, with the stock NVMe driver of Linux,
   Windows and FreeBSD.
2. The storage stack (drive drivers, the khold and hold initiators, the
   S3 fetcher, the NVMe command parser) runs in a VM, not on the host,
   so a flaw in it needs a hypervisor escape to reach the host or helm.
3. The back end is written once and can move onto a real DPU later with
   the same guest interface.
4. The host attack surface grows as little as possible: hull still has
   no IP stack, no block drivers and no device emulation.

### What this spec does not cover

- Building anything now. Clark's standing rule (2026-12-01) allows one
  building thread at a time; this spec's tasks go to the queue.
- A block device for a bare-metal instance with no hull on it. Without
  a hypervisor there is nowhere to run a storage VM; only a real card
  (or NVMe/TCP from the network) can serve that host (Requirement 10).
- Inline crypto or RDMA offloads in hardware. The storage VM does XTS on
  host cores and talks TCP.
- NVMe reservations and multiple namespaces per controller beyond one
  per volume. They are listed as later work in the design.

## Glossary

- **Storage VM**: a Cloud Hypervisor guest started and fenced by hull
  whose only job is serving block functions. It holds the host's data
  NVMe drives by VFIO and runs SPDK with oar-blk's block layer as SPDK
  bdevs.
- **Emulated controller**: one NVMe controller (PCI class 01:08:02) shown
  to one tenant guest for one attached volume.
- **Relay**: a small jailed process on the host, one per storage VM,
  that is the vfio-user server for every emulated controller as far as
  the tenant's Cloud Hypervisor can tell. It forwards vfio-user messages
  to the storage VM and never parses NVMe commands or touches data.
- **Memory window**: a tenant guest's RAM, mapped into the storage VM as
  a shared-memory PCI BAR, so the storage VM can do the tenant's DMA.
- **Notify channel**: how the storage VM raises a tenant's MSI-X
  interrupt: a vsock message the relay turns into an `irqfd` write
  (phase 1), or an `ioeventfd` slot wired straight to the tenant's
  `irqfd` in KVM (phase 2).
- **AK bdev**: the SPDK bdev module that runs oar-blk's volume chain
  (owner check, XTS with the volume key, then a local, khold, hold or
  image backend) under an emulated controller.
- **Host export**: an NVMe/TCP target the storage VM may offer to a
  non-hull host (a developer workstation, a test harness), never to
  hull.

## Requirements

### Requirement 1: Storage VM placement of oar-blk

**User Story:** As an operator of a host with no card, I want guests to
get NVMe volumes with the storage stack out of the host, so that my
cardless servers look like card servers to guests.

#### Acceptance Criteria

1. The storage VM SHALL be a placement of the oar-blk role, selected per
   server in hull's signed configuration (`hull.conf` directive
   `storage-vm`), on the `kvm` profile (`helm-kvm-guests`) and in
   harbor. On `kvm` it SHALL replace the oar-blk software board; a host
   SHALL run one or the other, not both.
2. hull SHALL start the storage VM before opening the mailbox, as it
   starts the helm group and software boards (`helm-kvm-guests`
   Requirement 3), from an image whose signature verifies against keys
   compiled into the hull UKI.
3. The storage VM image SHALL be delivered like the helm guest image: in
   the helm disk's boot slot, measured by the boot loader, verified by
   hull-init, and updated by `boot_image` with a new host image kind
   `storage_vm`.
4. hull SHALL pass the storage VM only the devices configured for it:
   whole NVMe drives (each alone in its IOMMU group), one network
   function for storage traffic, the memory windows of tenants that have
   one of its volumes attached, and its vsock ports. A drive or function
   given to a service VM (`hull-host-agent` Requirement 11) SHALL never
   be given to the storage VM.
5. helm SHALL report the server's guest block interfaces in
   `hardware_identity` (`nvme`, `nvme_tcp`, `iscsi`, and `virtio_blk`
   where offered), and the controller SHALL choose an interface per
   attachment from them and from what the attachment asks for.

### Requirement 2: The guest-facing NVMe controller

**User Story:** As a tenant, I want an attached volume to be an ordinary
NVMe disk, so that my image needs no special driver and tools that read
the NVMe identify data find the volume ID.

#### Acceptance Criteria

1. Each attached volume SHALL be one emulated NVMe controller with one
   namespace, hot-plugged into the tenant at attach and unplugged at
   detach, the model EC2 uses for EBS volumes.
2. The controller SHALL implement NVMe base specification 1.4 for an I/O
   controller: the admin commands a stock driver issues (Identify,
   Get/Set Features, Create/Delete I/O SQ and CQ, Get Log Page, Abort,
   Async Event Request, Doorbell Buffer Config), and the NVM commands
   Read, Write, Flush, Dataset Management (deallocate) and Write Zeroes.
3. The identify data SHALL carry the volume ID in the serial number and
   a model string fixed per release, so a guest can map a device to its
   volume without the hypervisor's help.
4. The controller SHALL offer at least one I/O queue pair per tenant
   vCPU up to a configured cap (default 8), MSI-X per queue, and
   doorbells that cost the guest no VM exit: BAR0's doorbells mapped to
   memory the storage VM polls (SPDK then offers no shadow doorbells;
   design "Doorbells").
5. A volume's logical block size SHALL be its XTS data unit (512 B or
   4 KiB), fixed at creation, as for virtio-blk today.
6. virtio-blk SHALL remain available from the same storage VM (SPDK's
   virtio-blk over vfio-user) for images that prefer it and for parity
   with the software board.
7. A read-only attachment SHALL report the namespace write-protected and
   SHALL fail every write with a status, not by dropping it.

### Requirement 3: The relay

**User Story:** As the owner of the host, I want the only new host
process to be one that knows almost nothing about NVMe, so that the
host's attack surface stays close to what `kvm` already has.

#### Acceptance Criteria

1. The relay SHALL be the vfio-user server for each emulated controller
   that the tenant's Cloud Hypervisor connects to with `--user-device`,
   one socket per controller, in a jail as strict as a software board's
   (`helm-kvm-guests` Requirement 3.3).
2. The relay SHALL forward to the storage VM over vsock: PCI config
   space and BAR accesses, device reset, IRQ set-up and DMA map and unmap
   messages, rewritten so that every file descriptor is replaced by a
   memory window and offset (DMA) or a notify slot (IRQ).
3. The relay SHALL NOT parse NVMe commands, read submission or completion
   queues, or read or write tenant data. It SHALL keep a shadow of only
   the controller registers it needs to answer while the storage VM is
   away (CAP, VS, CC, CSTS, AQA, ASQ, ACQ) and SHALL set CSTS.CFS when
   the storage VM is gone (Requirement 7).
4. Every message the relay takes from a tenant or from the storage VM
   SHALL be treated as untrusted: length- and range-checked before use,
   parsed into `std::expected`, with unit tests and a fuzz target.
5. A DMA map whose file descriptor does not match the memory window hull
   attached for that tenant SHALL be refused, and SHALL be reported as a
   host fault.
6. The relay SHALL run event-driven, with no polling core of its own.

### Requirement 4: Memory windows and notifications

**User Story:** As a developer, I want the storage VM to do a tenant's
DMA as a DPU does, without copying every block through the host, and
without giving it more memory than a DPU would see.

#### Acceptance Criteria

1. Tenant guests with an emulated NVMe or virtio-blk volume from a
   storage VM SHALL have their
   RAM backed by files in a directory only hull and the two VMMs can
   open, with no memory hotplug while such a volume is attached.
2. Before attaching an emulated controller to a tenant, hull SHALL hot-
   add that tenant's RAM to the storage VM as a memory window, and SHALL
   remove the window only after the tenant's last emulated controller is
   detached and the storage VM has acknowledged that its queues for it
   are stopped.
3. The storage VM SHALL translate a tenant guest-physical address to a
   window offset only through the table built from the relay's
   rewritten DMA map messages, and SHALL refuse an address outside it.
4. The doorbell page of each controller SHALL be shared memory owned by
   hull, mapped into the tenant's BAR0 (vfio-user sparse mmap) and into
   the storage VM, so tenant doorbell writes reach the storage VM's
   pollers with no host process involved.
5. Interrupts SHALL go from the storage VM to the tenant's `irqfd` by a
   vsock message to the relay in phase 1, and by an `ioeventfd` slot in
   the storage VM wired to the tenant's `irqfd` by Cloud Hypervisor in
   phase 2, with no change to the guest-visible device.
6. The design SHALL record that a memory window gives the storage VM all
   of that tenant's RAM, as SNAP on a DPU can DMA all of it through the
   host IOMMU mapping, and no other tenant's and none of the host's.

### Requirement 5: Back ends

**User Story:** As an operator, I want local NVMe and khold volumes,
side by side, behind the same emulated controller, so that instance
store and network volumes look the same to the guest.

#### Acceptance Criteria

1. The AK bdev SHALL run oar-blk's existing volume chain: owner check
   against the volume header, XTS with the key helm delivers over the
   sideband, then the backend. Keys SHALL be held as `KeySlot` holds them
   today (locked, not dumpable, wiped on detach, FLR and `drop_key`).
2. Local volumes SHALL live on the storage VM's NVMe drives as thin-
   provisioned SPDK logical volumes, each with oar-blk's 4 KiB volume
   header (wrapped key, owner, size, checksum) in its first block, so a
   local volume has one format on a file or a drive.
3. Network volumes SHALL use oar-blk's khold initiator (and the hold
   initiator while hold exists) over the storage VM's network function,
   so khold sees only ciphertext, as from any other oar-blk.
4. Image volumes SHALL use oar-blk's lazy image backend with its overlay
   on a local logical volume.
5. Deleting a local volume SHALL crypto-erase it (helm destroys the
   key, the header block is overwritten) and SHALL unmap its blocks on
   the drive.
6. The storage VM SHALL drive the NVMe drives with SPDK's userspace NVMe
   driver; it SHALL NOT need a kernel NVMe driver in its own kernel.
7. Decommission SHALL sanitize the drives from the storage VM (NVMe
   Sanitize, crypto erase first) and report each result as
   `decommission_progress` step `media`.

### Requirement 6: helm integration

**User Story:** As helm, I want to treat the storage VM as one more
oar-blk, so that attach, keys and reporting do not change.

#### Acceptance Criteria

1. The storage VM's oar-blk SHALL speak helm's existing oar-blk sideband
   (`SocketBinding`) over a vsock port hull wires to the active helm
   guest, as a software board does.
2. `prepare_function`, `await_key`, `deliver_key`, `drop_key`,
   `clean_function`, `delete_volume` and `rewrap_volume` SHALL keep their
   meaning; prepare SHALL also name the interface (`nvme` or
   `virtio_blk`).
3. hull's inventory SHALL list emulated controllers as function kind
   `vfio-user storage-vm <n>`, and `attach_device` SHALL attach them with
   `--user-device` after hull has added the tenant's memory window.
4. helm SHALL report the storage VM's state, drive health (SMART), free
   space per drive and measured IOPS budget in its capacity report, and
   the controller SHALL place volumes against it.

### Requirement 7: Failure, restart and update

**User Story:** As a tenant, I want a storage VM crash to look like a
short stall and a controller reset, not like my disk vanishing.

#### Acceptance Criteria

1. When the storage VM's Cloud Hypervisor exits or misses three
   heartbeats, hull SHALL kill it, start a new one with the same devices
   and windows, and the relay SHALL keep every tenant's vfio-user socket
   open throughout.
2. While the storage VM is away the relay SHALL answer register reads
   from its shadow with CSTS.CFS set, so the tenant's NVMe driver resets
   the controller and retries its I/O once the controller is back.
3. The new storage VM SHALL get its keys again from helm over its
   reopened sideband before it accepts the controller's re-enable.
4. A tenant SHALL see no hot-unplug from a storage VM restart; a test
   SHALL show a Linux and a Windows guest finishing an fio run with no
   I/O errors across one.
5. A storage VM image update SHALL use the same path (planned stop, then
   restart on the new image); a later task MAY carry controller state
   across with SPDK's vfio-user migration support so the guest sees no
   reset.
6. Each restart SHALL be reported as a host fault in
   `helm_group_status`.

### Requirement 8: CPU and memory budget

**User Story:** As an operator, I want to know how many host cores the
storage VM takes and get them back from tenant capacity.

#### Acceptance Criteria

1. The storage VM's vCPUs SHALL be pinned to cores from `hull.conf`,
   kept out of the tenant pool, helm's cores and the other boards'.
2. The default SHALL be three vCPUs (one control, one SPDK reactor, one
   backend worker) and 4 GiB of locked huge-page memory, with the
   reactor alone on its physical core.
3. The design SHALL give a starting rule for cores per IOPS and per
   GB/s, to be replaced by measurements on reliant (Requirement 13.5).
4. hull SHALL subtract the storage VM's cores and memory from the
   capacity it reports, as for the helm group.

### Requirement 9: Trust and isolation

**User Story:** As the owner of the control plane, I want the storage
VM's isolation stated next to a DPU's and the software board's, so that
I can choose per server.

#### Acceptance Criteria

1. The design SHALL compare BlueField-3 SNAP, BlueField-2 NVMe/TCP, the
   `kvm` software board and the storage VM on: what a compromised host
   reaches, what a compromised storage stack reaches, where keys live,
   and what the guest sees.
2. The storage VM SHALL be treated as an untrusted, contained role
   (`product.md` threat model): it gets no helm credential beyond its
   sideband and its storage role certificate, and it can reach helm only
   through that sideband.
3. A storage VM SHALL be shared by all tenants of a server by default;
   `hull.conf` MAY configure more than one, and the controller MAY ask
   for a tenant's volumes to be served by a storage VM of its own.
4. The server's `hardware_identity` SHALL report the storage VM
   placement, so placement policy can tell it from a card.

### Requirement 10: Volumes for the host itself

**User Story:** As a developer, I want to know how a host that is not a
tenant guest reaches a volume, and where that is impossible.

#### Acceptance Criteria

1. hull SHALL never import a volume; it needs none, and it keeps no
   block or network driver.
2. On a non-hull host (a workstation running the storage VM directly,
   the test harness on reliant) the storage VM MAY offer a host export:
   an NVMe/TCP target on its own network function, reachable only from
   that host, which the host's kernel NVMe/TCP initiator connects to.
3. The design SHALL record ublk as an alternative for such hosts and why
   it is not chosen first.
4. The design SHALL record that a bare-metal instance with no hull gets
   no emulated controller, and which other paths reach it (a card, or
   NVMe/TCP from khold).

### Requirement 11: Path to a real DPU

**User Story:** As the owner of the hardware budget, I want the storage
VM to be a stand-in for a DPU, so that moving a server onto a card later
changes where the back end runs and not what the guest sees.

#### Acceptance Criteria

1. The AK bdev SHALL build for x86-64 and arm64, with no dependency on
   the storage VM's kernel or on the relay, so it can run on a
   BlueField's Arm cores.
2. The design SHALL give a binding of the AK bdev to SNAP that works with
   a stock SNAP release: oar-blk on the card exporting each volume as a
   loopback NVMe/TCP namespace, which SNAP attaches as an NVMe-oF bdev.
3. On `bluefield3`, network and local volumes SHALL be served as NVMe
   functions through SNAP-4 with this back end (`dpu-profiles`
   Requirement 7.3), with the same identify data as the storage VM.
4. On `bluefield2`, the design SHALL record that the same SNAP path needs
   a SNAP-3 licence per card, which Clark declined on 2026-11-30. A
   `bluefield2` server MAY instead run a storage VM on the host as an
   NVMe front end whose back end is the card's NVMe/TCP target, so
   guests can see NVMe while keys stay on the card (Requirement 14.5).
5. A move between the storage VM and a card SHALL be a drain,
   decommission and re-enrollment (`dpu-profiles` Requirement 1.5); the
   guest's view of a volume (NVMe, volume ID in the serial number, block
   size) SHALL be identical before and after.

### Requirement 12: Untrusted input

**User Story:** As a security reviewer, I want every new parser on the
data path tested and fuzzed, so that a hostile guest cannot reach the
host or another tenant.

#### Acceptance Criteria

1. The relay's vfio-user message rewriting, the window table and the
   notify protocol SHALL each have unit tests and a fuzz target.
2. The NVMe command path (SPDK's vfio-user NVMe-oF transport and the AK
   bdev's request handling) SHALL be fuzzed with hostile submission
   queue entries and PRP and SGL lists in harbor, and SHALL refuse any
   address outside the tenant's window.
3. SPDK SHALL be a QUIET optional dependency (`AK_HAS_SPDK`) through a
   vcpkg overlay port pinned to a release, listed in `DEPENDENCIES.md`,
   with any local patch carried in the overlay.

### Requirement 13: Testing

**User Story:** As a developer, I want the storage VM proven in harbor
and on reliant before it serves a tenant.

#### Acceptance Criteria

1. harbor SHALL offer a `storage-vm` mode on its `kvm` mode: L1 runs hull
   with a storage VM as an L2 guest holding a QEMU-emulated NVMe drive by
   VFIO through L1's virtual IOMMU, and tenants as L2 guests with
   emulated controllers.
2. harbor `storage-vm` mode SHALL run attach, I/O with data checked,
   detach, local and khold volumes side by side, image volumes, delete
   with crypto-erase, decommission sanitize, and moves of a guest between
   a `storage-vm` server and a software-board server with its volume
   contents checked.
3. Fault cases SHALL include: storage VM killed during I/O, hung (no
   heartbeat), and killed during attach; relay killed; a drive removed;
   the khold leader failing over; a tenant resetting its controller in a
   loop; a tenant issuing out-of-window PRPs.
4. khold back ends in tests SHALL use a kythira khold cluster in
   containers that works under Docker and rootless Podman.
5. A reliant run SHALL start the storage VM directly on reliant's Linux
   (no hull, a launcher doing hull's part) with a spare NVMe drive passed
   by VFIO, run fio from a tenant guest against local and khold volumes,
   compare with fio on the drive natively, and measure the core budget of
   Requirement 8. It needs a spare drive alone in its IOMMU group (on
   reliant, a PCIe adapter card and drive, since it has no spare drive
   or port) and Clark's typed go in the thread, as every reliant run
   does.

### Requirement 14: NVMe/TCP and iSCSI to guests

**User Story:** As a tenant, I want to attach a volume over NVMe/TCP or
iSCSI from my own initiator on a storage VM server, as I can on a
BlueField-2 server, so that one image and one way of attaching works on
every server (Clark, 2026-12-03).

#### Acceptance Criteria

1. The storage VM SHALL serve a volume to a guest as an NVMe/TCP
   namespace or an iSCSI LUN, beside emulated NVMe and virtio-blk, with
   the interface chosen per attachment. The same volume SHALL NOT be
   attached through two interfaces at once.
2. Both targets SHALL run on the AK bdev, so the owner check, XTS with the
   volume key and every back end are the same as for emulated NVMe.
3. A guest SHALL reach the targets only from its own NIC, at a reserved
   link-local service address that oar-net routes to the storage VM and
   to nothing else, and only for its own attachments: oar-net SHALL allow
   that NIC only the target address and ports, and the target SHALL check
   a per-attachment identity and secret (NVMe/TCP host NQN with
   DH-HMAC-CHAP, iSCSI initiator name with CHAP) that helm generates and
   the guest reads from its NIC's instance metadata (for an iSCSI boot
   volume, also from the firmware's iSCSI settings, which hull hands the
   firmware through fw_cfg).
4. iSCSI SHALL be usable as a boot volume through the guest firmware's
   iSCSI driver (`IScsiDxe`), as on `bluefield2` (`dpu-profiles`
   Requirement 7.1).
5. On a `bluefield2` server that runs a storage VM as an NVMe front end,
   guests SHALL still be able to attach volumes over NVMe/TCP and iSCSI
   straight from the card's targets, with no host storage VM in the path;
   the controller SHALL pick per attachment.
6. A tenant whose attachments are all NVMe/TCP or iSCSI SHALL get no
   memory window in the storage VM.
7. The NVMe/TCP and iSCSI PDU parsers on the guest side SHALL be fuzzed
   with hostile PDUs from a guest in harbor.

### Requirement 19: The storage VM in place of the card's oar-blk on a BlueField-2 server

**User Story:** As the operator of a BlueField-2 server, I want helm and
oar-net on the card and oar-blk in a storage VM on the host, so that the
card's eight Arm cores go to the control plane and networking while the
storage stack runs on host cores beside the host's own NVMe drives
(Clark, 2026-12-28).

#### Acceptance Criteria

1. A `bluefield2` server SHALL be able to run with helm and oar-net on
   the card, hull on the host, and oar-blk only in one or more storage
   VMs that hull starts on the host. The card then runs no oar-blk.
2. The choice SHALL be per server: a new `card_placement` kind
   `host_storage` (link record 26, signed, applied at the next card
   boot), and `storage-vm` lines in that host's `hull.conf`. A server
   without both SHALL run as it does today.
3. helm SHALL reach each storage VM's oar-blk over the host port, as the
   same authenticated `SocketBinding` sideband frames that join a
   control card to a data card (`bluefield2-control-card` Requirement
   7.4). hull SHALL only forward those frames between the storage VM's
   vsock port 2050 and the host port, and SHALL be unable to read or
   forge them.
4. The storage VM's storage network function SHALL be a host-side
   network function of the card (a virtio-net emulated function, or the
   VF fallback), which oar-net programs as an infrastructure function on
   the storage VLAN and as the target of the guest storage address
   (Requirement 14.3). It SHALL never be given to a tenant.
5. Guests SHALL get emulated NVMe and virtio-blk through hull's relay and
   memory windows, and NVMe/TCP and iSCSI from the storage VM's targets,
   exactly as on a `kvm` server. Host NVMe drives SHALL be local
   volumes in the storage VM (Requirement 6).
6. The storage VM image SHALL reach a host that boots over UEFI HTTP Boot
   without a second download: it SHALL be part of a hull UKI variant
   (`hull-storage`), measured into PCR 11 with hull, and updated as a
   hull image.
7. The design SHALL record that volume keys in use then live in host
   memory (in the storage VM), as on a `kvm` server, and not on the card.
   The controller SHALL see the placement in `hardware_identity`, so
   placement policy can keep tenants that require card-held keys off
   such a server.
8. This SHALL build only with the `AK_HOST_STORAGE_VM` option
   (`cardless-host-option` Requirement 5), and SHALL NOT need
   `AK_CARDLESS_HOSTS`.

### Requirement 20: Direct-attached drives (instance store)

**User Story:** As a tenant who wants raw local speed for scratch data, I
want a whole host NVMe drive passed straight into my VM, as EC2's
instance store, accepting that it has no encryption under my keys, no
snapshots and no moves, and that its data is lost when the instance
stops (Clark, 2026-12-28).

#### Acceptance Criteria

1. hull SHALL be able to give a tenant VM whole NVMe drives by VFIO, with
   no storage oar in the path, when `hull.conf` names them in
   `direct-drive` allow-list lines. A drive SHALL be alone in its IOMMU
   group and SHALL NOT also be a storage VM's or a service VM's drive.
2. A direct drive SHALL be given only at `CREATE_VM`, as a device of new
   type `nvme_drive`, and SHALL go back to hull's pool only when the VM
   is destroyed. It SHALL NOT be hot-plugged, moved, snapshotted or
   attached to two VMs.
3. Before a drive goes back to the pool, hull SHALL sanitize it over its
   own NVMe admin queue (crypto erase, else block erase), as for a
   service VM's drive, report the result as `DRIVE_SANITIZED`, and keep a
   drive whose sanitize failed out of the pool.
4. helm SHALL report the host's direct drives in capacity and set the
   `direct_drive` bit (interface 5) in `hardware_identity`'s
   `block_interfaces`, so the controller can see and refuse the mode
   (`cardless-host-option` Requirement 7).
5. This SHALL build only with the `AK_DIRECT_DRIVES` option
   (`cardless-host-option` Requirement 6). It needs neither
   `AK_HOST_STORAGE_VM` nor `AK_CARDLESS_HOSTS`, and works on card and
   cardless hosts alike.

