# Design Document — Storage VM: emulated NVMe without a DPU

## Overview

```
 bare-metal host, profile kvm                                     storage VLAN
 ┌─────────────────────────────────────────────────────────────────┐    │
 │ hull                                                            │    │
 │  ├─ CH: helm guest (active) ── vsock: mailbox, sidebands         │    │
 │  ├─ software board: oar-net ── vfio-user virtio-net ────────────┼────┤ VPC
 │  │                                                              │    │
 │  ├─ CH: storage VM  (vCPU 6 control, 7 reactor, 8 worker; 4 GiB)│    │
 │  │    VFIO: nvme0, nvme1 (whole drives) ── SPDK NVMe driver      │    │
 │  │    vfio-user: storage NIC from oar-net (or a VF/port by VFIO) ┼────┤ khold
 │  │    BAR: memory window T1 (tenant 1 RAM), window T2, ...       │    │
 │  │    BAR: doorbell pages, notify slots (phase 2)                │    │
 │  │    SPDK: nvmf vfio-user transport ─► AK bdev ─► lvol | khold  │    │
 │  │    vsock: relay control, oar-blk sideband ─► helm guest       │    │
 │  │                                                              │    │
 │  ├─ relay (jail, event-driven)                                  │    │
 │  │    vfio-user server sockets: ctrl-T1-vol-a, ctrl-T2-vol-b ... │    │
 │  │    rewrites DMA maps to window offsets, IRQs to notify slots  │    │
 │  │                                                              │    │
 │  └─ CH: tenant T1 ── --user-device ctrl-T1-vol-a ── nvme driver │    │
 │     CH: tenant T2 ── --user-device ctrl-T2-vol-b                │    │
 └─────────────────────────────────────────────────────────────────┘
```

A BlueField-3 under SNAP-4 does three things for a guest: it shows a PCIe
NVMe function, it reads and writes the guest's queues and buffers by DMA,
and it runs a block back end on its own cores. The storage VM does the
same three things on host cores:

| SNAP on a DPU | storage VM |
|---|---|
| PCIe NVMe function from the card's emulation hardware | vfio-user NVMe controller served by the relay to the tenant's Cloud Hypervisor |
| DMA to guest memory through the host IOMMU | the tenant's RAM mapped into the storage VM as a memory window |
| doorbell writes land in card memory | doorbell page shared between the tenant's BAR0 and the storage VM |
| MSI-X raised by the card | notify slot: vsock to the relay (phase 1) or `ioeventfd` to `irqfd` (phase 2) |
| SPDK-based back end on Arm cores | SPDK with the AK bdev on pinned host cores |

It is oar-blk in a new placement. On `kvm` it replaces the oar-blk
software board (`helm-kvm-guests` design, "Software boards"); helm talks
to it over the same sideband.

## Why not just a software board

`helm-kvm-guests` already serves virtio-blk from a jailed oar-blk process
on the host. That is cheaper (no VM, no windows) and stays the default.
The storage VM is for when the host should not run the storage stack:

- The storage stack parses the most untrusted input on the server:
  guest NVMe commands, network replies from khold and hold, S3 responses,
  and whatever a drive's firmware returns. In a jailed process a kernel
  bug reached through any of them owns the host. In the storage VM it
  needs a KVM or Cloud Hypervisor escape as well.
- The host kernel needs no NVMe driver. The drives go to the storage VM
  by VFIO, as the helm disk goes to the helm guest.
- It is the DPU's shape: one image with its own kernel and SPDK, which is
  the shape the back end needs on a card.
- Guests see NVMe, as on BlueField-3, instead of virtio-blk.

The cost is a few cores, a memory window per tenant, and one more hop on
the control path. The table under "Trust and isolation" has the rest.

## Data path

### The problem

A vfio-user server shares guest memory by receiving file descriptors in
`VFIO_USER_DMA_MAP` and `mmap`ing them, and raises interrupts by writing
eventfds it received in `VFIO_USER_DEVICE_SET_IRQS`. A server inside a
VM can do neither: file descriptors do not cross into a guest. That is
why `helm-kvm-guests` ("Alternatives not taken") ruled out oar roles in
guests; the usual fix, virtio-vhost-user, never reached QEMU or Cloud
Hypervisor upstream.

### Windows and the relay

The fix is to do on the host the two things only the host can do (hold
the file descriptors, wire eventfds) and nothing else:

1. **Tenant RAM is a file.** hull already backs tenant memory with
   shared memory, because vfio-user devices need it. For a tenant with a
   storage-VM volume it backs RAM with a file in `/run/hull/mem/<vm>/`
   (huge pages where configured), opened only by hull, the tenant's
   Cloud Hypervisor and the storage VM's.
2. **hull hot-adds the window.** Before the first emulated controller is
   attached, hull adds that file to the storage VM as a shared-memory PCI
   device (Cloud Hypervisor's ivshmem device; task 2 confirms its version
   and hot-plug, and adds them by a carried patch if missing). The
   storage VM's agent maps the window's BAR through sysfs (`resource2`)
   and tells SPDK the window's ID. Which windows a controller may map
   comes from hull: a window record in the function's slot of the storage
   VM's record table (`proto/storage_vm_layout.hpp`), an ivshmem device
   of its own that no tenant's VMM is given (each gets its whole doorbell
   file, so a record there could be rewritten), which the storage VM
   reads each time a client attaches, so a controller
   resolves only its own tenant's windows even if the relay were wrong.
3. **The relay is the tenant's vfio-user server.** It runs libvfio-user
   with a pass-through device: every message from the tenant's Cloud
   Hypervisor goes to the storage VM over vsock, after rewriting:
   - `DMA_MAP (iova, size, fd, offset)` becomes `DMA_MAP (iova, size,
     window, offset')`. The relay identifies the window by the fd's
     `(st_dev, st_ino)` against the one file hull named for that tenant,
     and refuses any other.
   - `DEVICE_SET_IRQS (fds)` becomes notify slots; the relay keeps the
     fds (the tenant's `irqfd`s).
   - `REGION_READ/WRITE` and config space pass through, except the few
     registers the relay shadows (below).
   - Sparse-mmap replies for BAR0's doorbell area carry the fd of a
     doorbell file hull created for that controller, which is also part
     of a small control window in the storage VM.
4. **Inside the storage VM**, libvfio-user runs with two small changes
   carried in the overlay port: a vsock transport (libvfio-user already
   has a transport interface beside its socket one) and a DMA controller
   that resolves `(window, offset)` to the window's BAR mapping instead
   of `mmap`ing an fd. SPDK's NVMe-oF vfio-user transport runs on top
   unmodified, so SPDK's NVMe controller emulation, queue handling and
   PRP and SGL walking are SPDK's, not ours.

```
 tenant CH ──vfio-user──► relay ──vsock (rewritten)──► libvfio-user (vsock tran,
   │                       │                             window DMA) ─► SPDK nvmf
   │ RAM file ──────────── hull ──hot-add window──────► storage VM BAR ◄─┘ DMA
   │ BAR0 doorbells ◄── doorbell file ──────────────► control window ◄─ reactor polls
   │ irqfd ◄── relay ◄── vsock notify (phase 1)
   │ irqfd ◄────────────── ioeventfd slot (phase 2, in KVM) ◄── storage VM write
```

### Doorbells

SPDK's vfio-user transport already serves BAR0's doorbells as a sparse-
mmap area and polls them. Here the doorbell page is a hull-owned file
mapped into the tenant's BAR0 and into the storage VM, so a doorbell
write is a store to shared memory the reactor is already polling: no VM
exit, and no host process wakes up.

Shadow doorbells (NVMe Doorbell Buffer Config, with event indexes) exist
to spare the guest that exit, so SPDK turns them off whenever BAR0 is
mappable (task 9 found this). Getting them would mean an unmappable
BAR0, which sends every doorbell the guest still writes through the
relay as a vfio-user message. The storage VM keeps BAR0 mappable and
offers no Doorbell Buffer Config; Requirement 2.4's aim, doorbells that
cost the guest nothing, is met by the mapping instead.

### Interrupts

- **Phase 1.** The storage VM writes `(controller, vector)` records to a
  notify ring on its relay vsock port; the relay writes the tenant's
  `irqfd`. Completions are coalesced per reactor poll, so one vsock
  wakeup can carry many interrupts. The cost is a host context switch
  per batch, estimated at 10 to 30 µs of added completion latency; it is
  measured in task 13.
- **Phase 2.** A small Cloud Hypervisor patch (upstreamable) gives the
  storage VM a "notify" BAR whose 4-byte slots are each an `ioeventfd`
  registered with an fd hull supplies; hull supplies the tenant's
  `irqfd` for each vector. A store to the slot exits to KVM, which
  signals the eventfd, which injects the tenant's MSI, all in the
  kernel. The relay leaves the interrupt path. The guest-visible device
  does not change between phases.

  As built (task 12): the relay stays in charge of which path each
  vector takes, so no new trust is needed. hull gives each storage VM
  one notify device, "ak-ntf", with 64 slots per function. When a tenant
  sets MSI-X vector v (v < 64) the relay forwards it with a phase 1 slot
  as before and offers hull the irqfd; hull wires slot `f * 64 + v` to it
  through `vm.notify-set` and answers. Only then does the relay give the
  storage VM the slot again with bit 31 set, and libvfio-user (patch
  0006) raises that vector with one store to its doorbell. Each offer
  has a generation, so an answer for an irqfd the tenant has since
  replaced upgrades nothing, and a storage VM that restarts starts on
  phase 1 again until hull has wired its new device. Vectors past 63,
  MSI and INTx stay on phase 1, as does everything when the device is
  absent. The store is a posted MMIO write that KVM takes through
  `KVM_IOEVENTFD`, so a vector costs the storage VM one VM exit and no
  host process wakes up.

### What the relay knows about NVMe

Only enough to keep a tenant's driver calm while the storage VM is away:
a shadow of CAP, VS, CC, CSTS, AQA, ASQ and ACQ, kept from the register
traffic it already forwards. When the storage VM is gone it answers
reads from the shadow with CSTS.CFS = 1 (controller fatal status) and
queues config writes. It never reads a queue entry or a data buffer.

## Back ends

```
 emulated controller (SPDK nvmf vfio-user, one subsystem per volume)
        │
        ▼
 AK bdev: owner check ─► XtsCipher(volume key from KeySlot) ─► BlockBackend
                                                             ├─ LvolBackend  (local NVMe, SPDK lvol, thin)
                                                             ├─ KholdBackend (oar-blk khold initiator)
                                                             ├─ HoldBackend  (while hold exists)
                                                             └─ LazyImageBackend (overlay on an lvol)
```

- **AK bdev** is an SPDK bdev module wrapping oar-blk's `BlockBackend`
  chain. oar-blk's backends are synchronous; the module hands each
  request to a worker thread pool (the "backend worker" vCPU) and
  completes on the reactor with `spdk_thread_send_msg`, so the reactor
  never blocks. A later task MAY make `LvolBackend` native (SPDK lvol I/O
  straight from the reactor, XTS through SPDK's accel framework), which
  is where most of the local-volume throughput is.
- **Keys** stay in oar-blk's `KeySlot` and `XtsCipher`, with the same
  rules (locked page, `MADV_DONTDUMP`, `MADV_WIPEONFORK`, wiped on
  `drop_key`, FLR, detach and exit). SPDK never sees a key.
- **Local volumes** are thin SPDK logical volumes on an lvol store per
  drive. The first 4 KiB block is oar-blk's volume header, unchanged, so
  local volumes have one format whether they sit in a file (harbor) or on
  a drive. Delete is crypto-erase in helm, header overwrite, then lvol
  delete with unmap.
- **khold and hold** use oar-blk's initiators over the storage VM's
  network function, so khold sees only ciphertext. As built, the
  network-volume half of harbor's BlkRole (`oar/blk/network_configs`:
  signed ReplicaConfigs and VolumeLayouts kept per volume, the
  attachment's backend, initiator faults as reports) is shared, so a
  network volume behaves the same behind either role. A later config
  re-routes the live attachment on its backend worker and grows the AK
  bdev, which the NVMe-oF target reports to the guest as a namespace
  attribute change.
- **Image volumes** are local volumes whose header names an image in
  object storage. As built, the image half of harbor's BlkRole
  (`oar/blk/image_volumes`: the manifest fetched and checked against the
  name, the chunk cache, the K_img rules) is shared too; the overlay is
  the volume's own thin data area, reached through its `LvolBackend`,
  discarded with the attachment's key and again when the next attachment
  opens it, so a guest's writes never leave the drive and never outlive
  the attachment. The overlay's I/O is synchronous on the backend worker
  and goes through the reactor, so an image volume's engine runs on a
  worker of its own and the role never waits for a worker from the
  reactor; a native async overlay is part of the later native lvol path.
- **"Both"** means local and network volumes side by side on one server,
  each its own controller. A write-through local read cache in front of
  khold, and running a khold node in the storage VM on the same drives
  (hyperconverged), are later options; neither changes the guest view.
- **Drives** are driven by SPDK's userspace NVMe driver; the storage VM
  kernel has no NVMe driver. SMART and Sanitize come from SPDK admin
  commands, for capacity reports and decommission.

## NVMe/TCP and iSCSI to guests

Clark asked (2026-12-03) that guests on a storage VM server can still
attach volumes with their own NVMe/TCP or iSCSI initiator, as on a
BlueField-2 server. The storage VM serves four interfaces from one AK
bdev per volume; the controller picks one per attachment:

| Interface | Guest needs | Memory window | Boot |
|---|---|---|---|
| `nvme` (emulated controller) | stock NVMe driver | yes | yes (OVMF NVMe) |
| `virtio_blk` | virtio-blk driver | yes | yes |
| `nvme_tcp` | NVMe/TCP initiator | no | no (no EDK2 driver) |
| `iscsi` | iSCSI initiator | no | yes (`IScsiDxe`) |

- **virtio-blk.** SPDK's virtio-blk over vfio-user endpoint (`vfu_tgt`,
  `vfu_device`) with the relay's options (SPDK patch 0008). BAR4 holds
  virtio-pci's common configuration, ISR, device configuration and, at
  `0x3000`, the notification area; the notification area is the
  function's doorbell page, mapped into the guest so a notify costs no
  exit, and SPDK polls the rings rather than reading it. The relay hands
  the doorbell file out for BAR4 as it does for an NVMe controller's
  BAR0.
- **Targets.** SPDK's own NVMe-oF TCP transport and iSCSI target, with a
  namespace or LUN on the volume's AK bdev. They come with SPDK, so the
  storage VM adds no target code of ours. `dpu-profiles` task 8 builds
  NVMe/TCP and iSCSI front ends for oar-blk on the card; it should use
  the same SPDK targets over the AK bdev (SPDK builds for arm64) so the
  card and the storage VM share one front end. That is a recommendation
  for task 8, not a change to it here.
- **Reachability.** The storage VM has a target address on a reserved
  link-local service subnet, beside the instance metadata address,
  routed by oar-net to the storage VM's infrastructure NIC and nowhere
  else. For each attachment helm programs oar-net to let that guest's
  NIC reach only the target address and the NVMe/TCP (4420) or iSCSI
  (3260) port, and tells the storage VM which host NQN or initiator name
  may log in to which volume. It is the same shape as the BlueField-2
  eswitch rule, done in oar-net.
- **Authentication.** helm draws a per-attachment DH-HMAC-CHAP secret
  (NVMe/TCP) or CHAP secret (iSCSI), delivers it to the storage VM over
  the sideband and to the guest with hull's launch parameters (cloud-init
  metadata, or the firmware's iSCSI configuration for boot), and drops it
  at detach. A guest that learns another attachment's address still has
  neither its NIC rule nor its secret.
- **The guest's half and the kvm route (as built, task 17c).** helm sends
  the logins to the net role of each of the VM's NICs (OarLink
  `storage_login`, vendor type 0x2B: fn, volume ID, then a
  `target_access` body, empty to remove; secret, wiped at both ends),
  and the NIC's metadata service serves them, behind the token, at
  `/<version>/storage-logins/<vol-id>` as key=value lines (volume,
  interface, target NQN or IQN, address, address6, port, then host NQN
  and DH-HMAC-CHAP secrets or initiator name and CHAP users and
  secrets). That is the same on both host kinds, so hull carries no
  secrets. On a kvm host one storage VM serves the target: hull marks
  the first one on an oar-net VLAN with `ak.target=1` and passes oar-net
  `--storage-target-port N`. oar-net's `StorageVmTarget` takes the
  VSwitch's storage intercept, NATs it as the card's TUN does (guest
  addresses become aliases in 100.64.0.0/10 and fd00:ec2:1::/96), sends
  it to that VLAN port from a gateway MAC of its own, answers the
  storage VM's ARP and neighbor solicitations for the aliases, and takes
  its replies back through `inject_storage`. The storage VM holds
  169.254.169.252/32 and fd00:ec2::252/128 and routes the alias
  prefixes on-link; SPDK listens on both addresses (patch 0009 lets one
  iSCSI portal group hold two).
- **Target functions (as built, tasks 17a and 17b).** An NVMe/TCP or iSCSI
  attachment is a *target function* of the blk role, numbered with
  `target_function_bit` (0x8000) set and listed after the emulated
  functions in the inventory, though no device stands behind it: the
  controller names one in ATTACH_VOLUME (interface `nvme_tcp` or `iscsi`,
  task 17b), hull plugs nothing for it, and helm drives it as any blk
  function, so keys and cleaning work as they do for an emulated
  function. `prepare_function` names `nvme_tcp` or `iscsi`. The OarLink
  request `target_access` (vendor type 0x29: fn, interface, then name,
  CHAP user, secret, peer user, peer secret, each up to 255 printable
  bytes; the body is wiped at both ends) says who may log in.
  `deliver_key` brings the target up, and a target without access
  refuses its key. `clean_function` takes it down and wipes the
  secrets. The storage VM holds 169.254.169.252 (and fd00:ec2::252) on
  its storage interface and offers 64 target functions there: NVMe/TCP
  on port 4420 through SPDK's TCP transport, iSCSI on port 3260 through
  one portal. A target function needs no endpoints and no memory window
  (Requirement 14.6). The same message serves a BlueField-2 card's blk
  role (`dpu-profiles` task 8).
- **Isolation.** A tenant whose attachments are all network interfaces
  gets no memory window, so the storage VM never sees its RAM; only its
  block traffic. That is a stronger choice than emulated NVMe for a
  tenant that wants it, at the cost of initiator CPU in the guest.
- **CPU.** The guest's initiator uses its own vCPUs (about one per
  150-250k IOPS for NVMe/TCP, less for iSCSI's 100-150k); the storage
  VM's TCP target uses about one core per 150-250k IOPS from its budget.
  No core polls for it.

### On a BlueField-2 server

A `bluefield2` server MAY run a storage VM purely as an NVMe front end
(below, "Path to a real DPU"). Its guests keep the card's own NVMe/TCP
and iSCSI targets, reached through the eswitch rule with no host code in
the path, and the controller picks per attachment between those and the
storage VM's emulated NVMe. A guest image that has an initiator need not
use the storage VM at all, and a server whose tenants never ask for NVMe
need not run one.

## Storage network

The storage VM needs one network function for khold and hold:

| Option | When |
|---|---|
| virtio-net from oar-net over vfio-user, on the storage VLAN, programmed by helm as an infrastructure NIC (never a tenant's) | default on `kvm`; one more user of oar-net's existing device |
| a spare NIC port or SR-IOV VF by VFIO | when storage throughput matters more than a uniform path |
| a ConnectX VF of the card, behind an eswitch rule | the `bluefield2` front-end option below |

The storage VM's TCP stack is its own kernel's; hull still has none.

As built (task 10b): hull.conf's `storage-vm-net` line takes the
function's addresses (`address A/LEN [gateway G]`, at most one per
family), and hull passes them with this server's ID on the storage VM's
command line (`ak.ip`, `ak.gw`, `ak.server_id`). `ak-storage-vm --boot`
brings up the VM's one Ethernet interface over rtnetlink with them;
without an IPv6 address the kernel autoconfigures one from router
advertisements. What network volumes trust is per deployment, not per
host, so it is compiled into the image as hull's controller keys are
into hull-agent: the controller keys (`AK_STORAGE_VM_CONTROLLER_KEYS`,
default hull's) and the storage CA (`AK_STORAGE_CA_FILE`). An image
built without them takes no network volumes and says so. The storage
key is made under /run at each boot and enrolled again through helm,
since nothing in the storage VM persists.

## helm integration

- The storage VM's oar-blk speaks helm's oar-blk sideband (`SocketBinding`)
  over a vsock port hull wires to the active helm guest, like a software
  board. As built: helm's guest dials host vsock port 1040 + n for
  storage VM n (`slot <n> vsock:<port>` in helm.conf), and hull connects
  each such stream to the storage VM's port 2050 (`hull/storage_vm_host`);
  both carry VsockLink frames, one packet each.
- `prepare_function` gains an interface field (`nvme`, `virtio_blk`).
  For `nvme` the storage VM creates an NVMe-oF subsystem with one
  namespace on the volume's AK bdev and a vfio-user listener on the
  control channel; the relay creates the matching tenant-side socket.
- Attach order: hull adds the tenant's memory window to the storage VM
  (if it is the tenant's first controller), helm prepares the function,
  hull attaches the relay socket to the tenant with `--user-device`, the
  tenant's VMM resets the function, helm delivers the key. Detach runs it
  backwards, and the window goes after the last controller, once the
  storage VM has let go of it: hull marks each function's slot of the
  record table held when it opens the windows, the storage VM clears the
  mark when helm cleans the function and its controller is gone, and hull
  unplugs a tenant's windows only when none of its slots is held (or the
  storage VM is down). Unplugging an ivshmem device the storage VM still
  maps revokes the mapping under SPDK, and a late DMA there would kill
  the storage VM. A function still releasing cannot be attached again.
- Identify data: serial = the volume ID (`vol-` and 17 hex digits, as
  kythira shows it) without its dash, since the field is 20 bytes
  (`vol0123456789abcdef0`, as EC2's EBS NVMe devices show it), model = `Kythira Block Volume` (fixed per release),
  firmware revision = the oar-blk release. PCI vendor and device IDs are
  open question 3; drivers bind by class code.
- hull's inventory gets function kind `vfio-user storage-vm <n>`.
- helm reports the storage VM in capacity: state, drives (model, size,
  free, SMART critical warnings), and the measured IOPS and bandwidth
  budget, which the controller places against.

## The storage VM image

One file, `storage-vm.raw`: the storage-vm kernel's vmlinux (PVH entry,
as Cloud Hypervisor boots it directly) with its initramfs built in, and
a HostImage descriptor of kind `storage_vm` beside it
(`storage-vm.raw.akhi.raw`), signed with the helm image keys
(`hull/build-storage-vm.sh`). hull verifies both before it boots a
storage VM from them (`load_storage_vm_image`), and hull-init reports
the match at boot.

- Kernel (`harbor/kernel/storage-vm.config`): a fragment of its own on
  allnoconfig, x86_64 only. PVH, x2APIC, ACPI and ECAM for Cloud
  Hypervisor's six PCI segments, the 8250 console, virtio-pci, vsock,
  virtio-net and IPv4/IPv6 for the storage network, vfio-pci with
  no-IOMMU mode (the storage VM has no vIOMMU, and SPDK's NVMe driver
  DMAs only to its own hugepages, by physical address), hugetlbfs and
  `/proc/self/pagemap`. No NVMe or other block driver and no modules
  (Requirement 1.2): nothing in the kernel can take a drive from SPDK.
  The block layer itself stays, since only EXPERT can remove it.
- Root: ak-card-init as `/init` with `hull/storage-vm-init.conf` (one
  cgroup, one service), `ak-storage-vm` (SPDK and DPDK linked in) and an
  OpenSSL configuration SPDK insists on. No shell.
- Nothing per host is in the image. hull appends `ak.storage_vm=N
  ak.slot=S ak.functions=F hugepages=P` to the image's built-in command
  line (`proto/storage_vm_boot.hpp`; P is half the storage VM's memory in
  2 MiB pages), and `ak-storage-vm --boot` reads it: its functions, its
  sideband addresses (a board's in slot S: 0x10 + S and EID 16 + S, helm
  0x08 and EID 8), the reactor on vCPU 1. It mounts hugetlbfs, hands
  every NVMe function to vfio-pci, writes SPDK's configuration attaching
  them (`nvme<i>`, bdev `nvme<i>n1`, in PCI address order), loads the
  volume store on each drive that has one and makes one on a drive with
  none only when the drive says it holds no data: its Sanitize Status log
  has Global Data Erased set (nothing written since it was made or last
  sanitized, as after metal's wipe) and no sanitize runs. hull gives it
  only the drives hull.conf assigns it. Any other drive is held as it is,
  never formatted (task 6d).
- Image stores are not in the image either: helm.conf's `image-store`
  lines name store files on helm's state partition, and helm sends the
  table (`image_stores`, with each store's CA certificates) every time
  the storage VM's sideband comes up. The storage VM keeps it only in
  memory (task 6d).
- SPDK is built for x86-64-v2, not the build host's CPU, because one
  image serves every server.
- Delivery: in the helm disk's boot slot beside the hull UKI and the
  helm guest image (systemd-stub copies the slot's `*.raw` extra files
  to `/.extra/sysext/`, hull.conf's default image path, and measures
  them into PCR 13), and updated by `boot_image` with kind `storage_vm`.
  It is the slot set's third member: helm writes the hull UKI, the helm
  guest image and the storage VM image to the inactive slot together,
  and promotes the slot only after keep_image for each of them, so a
  storage VM always boots the image its slot was written with. A host
  without storage VMs has slots without one.

## Failure, restart and update

```
 storage VM exits / 3 heartbeats missed
        │
        ▼
 hull kills its CH (fenced) ── relay: storage VM gone
        │                        └─ tenant register reads: shadow + CSTS.CFS=1
        ▼                           tenant driver times out, resets controller
 hull starts a new storage VM with the same drives and windows
        │
        ▼
 oar-blk reopens the sideband; helm re-prepares functions, re-delivers keys
        │
        ▼
 relay replays DMA maps and IRQ set-up, then forwards the tenant's CC.EN=1
        ▼
 controller ready; the guest's block layer retries its I/O
```

The guest sees a controller reset, which every NVMe driver handles
(Linux resets on timeout and requeues; Windows `stornvme` resets on CFS).
It does not see a hot-unplug, so a mounted file system survives. A
storage VM restart takes a guest boot of a small image (direct kernel
boot) plus SPDK start-up, a few seconds; Linux's default I/O timeout is
30 s.

As built (task 11a): the storage VM beats on vsock port 2051 every 5 s,
each beat only after a round trip through its SPDK reactor, so a wedged
reactor stops it as surely as a dead process; hull fences a storage VM
with no beat within 60 s of booting or for 15 s after. While a storage
VM is up, hull retries each of its controllers that has no stream, so
the relay joins them as helm prepares them again.

As built (task 11b): a controller exists only once its key is back. The
role registers the AK bdev on prepare and brings the controller up with
the first key, so the relay's retries find nothing to join before then.
helm keeps every committed ATTACH_VOLUME. hull's device_lost for a slot
with a role makes it drop that sideband and dial again on each check;
once the new role answers, helm prepares each volume still attached
there and delivers its key, as on the attach's commit. An image volume
is the exception: its key was made for the one attachment and is gone
with the old storage VM, so helm reports it device_lost (detail = the
volume ID) for the controller to detach rather than give the guest an
overlay it cannot read.

An image update is the same, started on purpose.

As built (task 11c): a virtio-blk volume on a storage VM is not
replayed. The relay keeps the guest's device, but Linux's virtio-blk has
no recovery for a device that lost its ring state (it ignores
`DEVICE_NEEDS_RESET`), so helm reports the volume device_lost for the
controller to detach. Ring resume is a follow-up in tasks.md.

### Carrying controller state (paper check, task 11c)

Requirement 7.5 allows a later task to carry each controller's state
across a planned update, so the guest sees no reset. Checked against
the pinned versions:

- **SPDK v26.09 has no vfio-user migration.** Its changelog records the
  old code's removal: it targeted libvfio-user's v1 interface, never
  worked, and SPDK plans to add v2-style support later. Nothing in
  `lib/nvmf/vfio_user.c` saves or restores a controller.
- **libvfio-user (our pin) has the v2 interface**: `DEVICE_FEATURE` for
  the state machine (running, stop, stop-copy, resuming) and
  `MIG_DATA_READ` / `MIG_DATA_WRITE` for the data, behind
  `vfu_setup_device_migration_callbacks`.
- **Cloud Hypervisor is not involved.** Its `VfioUserPciDevice`
  snapshots only its own PCI state, and the tenant's VMM does not move.
  The relay is the migration driver instead: it moves the old storage VM
  to stop-copy, reads each controller's state, starts the new storage VM
  in resuming, writes the state, and moves it to running, holding the
  tenant's messages meanwhile as it already does while replaying.
- **What the state is**: the shadowed registers the relay already
  keeps, plus each queue pair's base, size, head, tail and phase, the
  shadow doorbell addresses, outstanding AERs and the namespace list.
  The DMA maps and interrupts are replayed as today. The queues are in
  tenant memory, so commands the old storage VM had fetched but not
  completed must be drained before stop-copy (stop accepting doorbells,
  wait for completions), or their state carried too.
- **Only for planned updates.** A crash leaves no state to read, so
  crash recovery stays the reset path above.

Verdict: feasible, but it needs an SPDK patch adding v2 migration to the
nvmf vfio-user transport (most of the work) and a migration step in the
relay. Neither is needed for Requirement 7.1-7.4. It is left until
upstream SPDK re-adds support or a planned-update trigger exists.

## CPU and memory

Starting budget, to be replaced by the reliant measurements (task 13):

| vCPU | Job | Polls |
|---|---|---|
| 0 | control: kernel, agent, sideband, relay channel, khold TCP | no |
| 1 | SPDK reactor: doorbells, queues, completions | yes, alone on its physical core |
| 2 | backend worker: XTS, `BlockBackend` calls | no (sleeps on a queue) |

Memory: 4 GiB, locked, huge pages, on the NUMA node of the drives: 2 GiB
for SPDK's DMA pool and lvol metadata, the rest for the kernel, the agent
and khold buffers. Windows do not count: they are the tenants' own RAM.

Starting rules for sizing (estimates, Zen 3 class cores, 4 KiB I/O):

| Work | Per core |
|---|---|
| SPDK reactor, NVMe emulation, local drive | ~400-600k IOPS |
| AES-256-XTS with VAES | ~2-3 GB/s, ~500-700k IOPS |
| khold over kernel TCP | ~150-250k IOPS |

That gives the rule of thumb in the thread: one to two cores per few
hundred thousand IOPS, more on the khold path than on local drives. The
relay is event-driven and shares the system core (about 0.1 core at
phase 1 interrupt rates, near zero at phase 2).

On reliant (EPYC 7443, 24 cores) the `kvm` example in `helm-kvm-guests`
puts helm on core 0, oar-net on 2-5 and the oar-blk board on 6-7; the
storage VM takes 6-8 instead (three vCPUs on three physical cores, the
SMT siblings left idle so the reactor is not shared).

## Trust and isolation

| | BlueField-3 SNAP-4 | BlueField-2 NVMe/TCP | `kvm` software board | storage VM |
|---|---|---|---|---|
| Guest sees | NVMe | iSCSI / NVMe/TCP disk | virtio-blk | NVMe (virtio-blk optional) |
| Storage stack runs on | card Arm cores | card Arm cores | host, jailed process | host, in a VM |
| Volume keys in use live in | card | card | host process memory | storage VM memory |
| Compromised host reaches | guest RAM (it is the hypervisor), not keys | guest RAM, not keys | everything | everything |
| Compromised storage stack reaches | guest RAM via the host IOMMU mapping | guest network traffic | host, after a kernel exploit from the jail | served tenants' RAM; the host only after a KVM/CH escape |
| Host kernel needs | no NVMe or block driver | none | none | none |
| Host cores used | none | none | 2 | 3 |
| Inline crypto / RDMA | yes | no | no | no |

Points the design does not soften:

- The host is still the storage VM's hypervisor, so a compromised host
  owns the volumes' keys in use, as on any `kvm` server
  (`helm-kvm-guests` Requirement 2.1). Only a card fixes that.
- A memory window is the tenant's whole RAM. That matches a DPU, which
  can DMA everything the guest's IOMMU mapping covers, but it means a
  compromised storage VM reads every tenant it serves. Where that is too
  much, `hull.conf` can run several storage VMs and the controller can
  give a tenant one of its own, at three cores each.
- The relay and windows are new host code on the path of every tenant's
  device. They are small, fuzzed and never see data, but they are new.

The storage VM is "untrusted, contained" in `product.md`'s terms: it has
its sideband and a storage role certificate (`StorageRole::initiator`),
nothing else of helm's, and cannot reach the mailbox.

## Volumes for the host itself

- **hull** imports no volume. It boots from the helm disk's boot slot and
  keeps no block or network driver.
- **A non-hull host** (reliant running the storage VM directly for the
  test in task 15, or a developer workstation) can mount a volume through
  a host export: the storage VM serves an NVMe/TCP target on a network
  function that only that host reaches (a tap device or a VF), and the
  host's kernel `nvme-tcp` initiator connects. No new host code is
  needed.
- **ublk** (Linux's userspace block driver) is the alternative: a host
  daemon serves `/dev/ublkbN` and forwards to the storage VM over vsock.
  It avoids TCP but needs a daemon of ours on the host and the host's
  `ublk_drv`; NVMe/TCP needs neither, so it comes first.
- **A bare-metal instance with no hull** has no hypervisor, so there is
  nowhere to run a storage VM and no way to show it an emulated PCIe
  device. It can use NVMe/TCP from khold over the network, or a card:
  SNAP on a BlueField-3, or on a BlueField-2 with a SNAP-3 licence. This
  is the one thing a real DPU does that nothing in software can.

## Path to a real DPU

The parts split cleanly:

| Part | storage VM | BlueField |
|---|---|---|
| Guest-facing NVMe function | SPDK nvmf vfio-user + relay + windows | SNAP's hardware emulation |
| Back end | AK bdev in-process | AK bdev behind loopback NVMe/TCP |
| Keys | `KeySlot` in the storage VM | `KeySlot` on the card |
| Sideband to helm | vsock | in-process (combined placement) |

- The AK bdev builds for arm64 (CI cross-builds it), with no tie to the
  storage VM's kernel or the relay.
- **Binding to stock SNAP.** SNAP attaches NVMe-oF bdevs natively. oar-blk
  on the card exports each volume as an NVMe/TCP namespace on a loopback
  address (the NVMe/TCP target `dpu-profiles` task 8 builds for
  BlueField-2 guests), and SNAP's emulated controller uses it. This works
  with any SNAP release without loading code into SNAP. Loading the AK
  bdev into SNAP-4's SPDK directly would save the loopback hop. SNAP-4
  supports custom bdev modules (open question 1), but they are built
  against SNAP's SPDK fork for each release, so that stays an option to
  measure. `docs/storage-vm-dpu-binding.md` (task 16) has the RPC
  sequence, the identify data each path gives, and the gaps: firmware
  revision, NGUID and write protection are not settable through SNAP's
  RPCs.
- **bluefield3.** Volumes are SNAP-4 NVMe functions on this back end
  (`dpu-profiles` Requirement 7.3), with the same identify data, so the
  guest sees the same device as from a storage VM.
- **bluefield2.** The same SNAP path needs a SNAP-3 licence per card,
  which Clark declined on 2026-11-30 in favour of NVMe/TCP and iSCSI to
  the guest. The storage VM gives a licence-free way to NVMe on a
  BlueField-2 server: a storage VM on the host acts only as the NVMe
  front end, and its back end is an NVMe/TCP initiator to the card's
  oar-blk over a ConnectX VF that an eswitch rule lets reach only the
  card's target. Keys and XTS stay on the card; the storage VM handles
  plaintext the host could already read in guest RAM. It costs three host
  cores, is chosen per server in `hull.conf`, and sits beside the card's
  NVMe/TCP and iSCSI targets, which guests can still use directly ("NVMe/TCP
  and iSCSI to guests").
- **Moving a server** between the storage VM and a card is a drain,
  decommission and re-enrollment, as for every profile change. The
  guest's volume looks the same after: NVMe, the same serial number, the
  same block size.

## The storage VM on a BlueField-2 server (Requirement 19)

Added 2026-12-28 at Clark's request: helm and oar-net on the card, hull on
the host, and oar-blk (the "storage oar") only in a storage VM on the
host. This differs from task 18's NVMe front end, which keeps oar-blk and
the keys on the card and adds a host VM in front. Here the card runs no
oar-blk at all.

```
BlueField-2 card (Arm)                   host (x86, hull)
 helm ── controller link                  hull-agent
 oar-net ── uplinks, guest NICs            ├─ tenant VMs (CH)
   │  eswitch: storage VLAN,               ├─ storage VM (CH): ak-storage-vm (SPDK, AK bdev)
   │  guest storage address ──────────────►│    drives: host NVMe by VFIO
   │                                       │    net: card's host function (storage VLAN)
 host port ◄── Ethernet mailbox ──────────►│    vsock 2050 = oar-blk sideband
           ◄── sideband frames (AKSB) ────►│  hull forwards, cannot read
```

- **Placement.** `CardPlacementKind::host_storage = 3`: helm runs no
  oar-blk slot on the card and expects a storage VM's sideband per
  `slot S host-storage-vm:N ADDR PEER EID PEER_EID` line of `helm.conf`. Like `split`, it is
  signed by the controller, kept in helm's sealed store and applied at
  the next card boot. A move into or out of it is a drain, decommission
  and re-enrollment (Requirement 11.5), because a volume's keys would
  otherwise move between the card and the host. `hardware_identity`
  reports the placement, so kythira EC2 can see where keys live.
- **hull on `bluefield2`.** hull's storage VM host (`hull/storage_vm_host`,
  today `kvm` only) is split. Its relay, memory windows, drive and
  network checks stay as they are. Its helm side becomes a small
  interface with two ends: the vsock end of `kvm`, and a host-port end
  for `bluefield2`. `storage-vm`, `storage-vm-drive` and `storage-vm-net`
  are accepted under `profile bluefield2`. No helm guest, TPM proxy,
  software board or service VM is involved.
- **Sideband over the host port.** The split placement already carries
  `SocketBinding` packets between two cards as authenticated Ethernet
  frames (`helm/sideband_frame`, `sideband_ethernet`: ethertype 0x88B5
  with its own magic beside the mailbox's, X25519 session keys pinned
  from role enrollment). The storage VM's ak-storage-vm runs the same
  session end itself, inside the VM. hull copies frames between the VM's
  vsock port 2050 and the host port's AF_PACKET socket (the one its
  Ethernet mailbox already opens), filtered to that ethertype and magic,
  and only for the storage VM numbers in `hull.conf`. hull holds no
  session key, so it can drop frames but cannot read or forge them. On
  the card, helm's end binds the host port's representor instead of a
  data card cable.
- **Storage network.** The storage VM takes one of the host-side network
  functions the card presents (a virtio-net emulated function, or a VF
  on the fallback), named in `storage-vm-net` by its PCI address and
  passed by VFIO. oar-net marks that function's representor as
  infrastructure: storage VLAN in, the guest storage address
  (169.254.169.252, fd00:ec2::252, ports 4420/3260) routed to it, and
  never offered to a tenant. This is the same rule `kvm` uses for the
  storage VM's virtio-net, with the representor in place of a vfio-user
  port.
- **Image.** A BlueField-2 host boots over UEFI HTTP Boot, which fetches
  one object, and hull has no network stack to fetch a second. So the
  storage VM image is built into a hull UKI variant: `hull-storage.efi`
  is hull's UKI with `storage-vm.raw` and its descriptor in the
  initramfs at the path the allow-list names. It is measured into PCR 11
  with hull, and its signature is checked as on `kvm`. It is updated as a
  hull image (kind `hull`, a second release line), so `boot_image` kind
  `storage_vm` is not used on this placement. The cost is a bigger UKI,
  and a storage VM update needs a host reboot.
- **Keys and trust.** helm still unwraps volume keys in its secure
  element, but delivers them over the sideband to the storage VM, so
  keys in use are in host memory, as in the storage VM column of "Trust
  and isolation". A compromised host still cannot reach the card's
  secure element, controller link or oar-net. The `kvm` profile is not
  involved: a compromised host does not get helm.
- **Cores.** The card gives up its oar-blk cores (6-7 of 8 in the
  bluefield2-control-card budget) to oar-net and helm. The host gives
  the storage VM its three cores per VM (see "CPU and memory").

## Direct-attached drives (Requirement 20)

Added 2026-12-28. Clark compared the storage oar with direct connections
between host drives and VMs, and asked for the direct option as well,
behind its own switch. It is EC2's instance store: a whole drive goes to
one tenant by VFIO, fast and plain, and nothing else goes with it.

| | storage oar (storage VM, card oar-blk) | direct drive |
|---|---|---|
| Speed | close to the drive; 3 host cores per storage VM | the drive's own, no host cores |
| Encryption | per volume, helm's keys, XTS | only the drive's own, if any |
| Network volumes, S3 images, snapshots, moves, multi-attach | yes | no; the instance is pinned to the host |
| Guest sees | the same NVMe on every server | that drive's model and firmware |
| Tenant reaches | its own volumes | the drive's controller and firmware |

- **Allow-list.** `direct-drive <slot> port <bdf> id <vendor>:<device>`
  lines in `hull.conf` (inside the signed UKI) name the drives: a slot
  line whose functions are whole drives, numbered across its ports like
  any slot's, so a drive is a `DeviceRef` (slot, `nvme_drive`,
  function). A `slot` line cannot name type `nvme_drive`. hull-init
  binds the drives to `vfio-pci` with the other slots and checks each
  IOMMU group. A port or function that is a storage VM's, a service
  VM's, the kvm profile's helm disk or control port, or a board's uplink
  cannot also be a direct drive: checked when `hull.conf` is parsed and
  again on the functions discovery found.
- **Device.** `DeviceType::nvme_drive = 5` in the device pool, taken only
  by `CREATE_VM`, whose old reserved last byte now counts the drives
  (at most 16); their 4-byte device refs follow, so the body is
  16 + 4n bytes. The VM gets each drive's VFIO group as Cloud
  Hypervisor's `--device` (id `ak-s<slot>-nvme-f<fn>`), cold-plugged
  before boot. `ATTACH_DEVICE` and `DETACH_DEVICE` refuse the type, so a
  drive never changes hands while a VM runs.
- **State.** hull keeps each drive in one of four states and sends each
  change as a `DIRECT_DRIVE` event (`0x0208`, 84 bytes: slot u8, state
  u8 (1 ready, 2 in_use, 3 sanitizing, 4 held), function u16, rsvd [4],
  size u64 (TNVMCAP), serial [20], firmware [8], model [40], space
  padded printable text). It sends every drive's state again at each
  mailbox connection and every 60 s, so a restarted helm learns them.
  helm puts each drive in its pool and takes only a ready one for
  `CREATE_VM`.
- **Boot.** hull never wipes a drive at boot. It reads each drive's
  identity and its Sanitize Status log: a drive whose Global Data Erased
  bit says nothing was written since its last sanitize (or since
  manufacture) is ready; any other is held. A drive with data may be a
  tenant's from before a crash, but it may as well be a storage VM's or
  khold's drive, or the host's boot disk, named in a `direct-drive` line
  by mistake, and only an operator can tell. So the only drives hull ever
  sanitizes are ones it handed out empty.
- **Sanitize.** On `DESTROY_VM` (or the VM's exit), the VMM is gone and
  the group is back with root. hull resets the function, then runs
  `hull/nvme_admin`'s sanitize (the service VM plan: crypto erase, else
  block erase, else overwrite) and waits for Sanitize Status. It reports
  `DRIVE_SANITIZED` with service 0 and the drive's slot in the byte that
  was reserved, then the drive's state, and only then `DEVICE_RELEASED`.
  Report kind 44 carries the same: service 0 means a direct drive and
  its slot byte follows the action.
- **Firmware.** The tenant held the drive's admin queue, so after the
  sanitize hull reads Identify Controller's firmware revision and the
  firmware slot log's active slot again and compares them with boot's.
- **Held drives.** A drive whose identity cannot be read, that held data
  at boot, whose sanitize failed, whose firmware changed or whose reset
  failed is held for the rest of the boot: `DIRECT_DRIVE` held, a
  `device_lost` host fault (detail: function in bits 0-15, reason 1
  unreadable, 2 sanitize failed, 3 firmware changed, 4 reset failed, 5
  data present at boot in bits 16-23), and after a VM `DEVICE_RELEASED`
  failed, so helm faults it. A power cycle does not bring it back. A
  drive held for data stays held at every boot until an operator has
  checked it and sanitized it; a command for that is not built yet.
- **Not another part's.** A drive's port or function cannot be a storage
  VM's, a khold or S3 service VM's (`service-vm-drive`), the helm disk,
  the helm control port or a board uplink: refused when `hull.conf` is
  parsed and again on what discovery found.
- **Reporting.** helm reports each slot of direct drives in capacity:
  one row per drive (size, failed when held, allocated when in use).
  `hardware_identity`'s `block_interfaces` gets bit 0x10
  (`GuestBlockInterface::direct_drive = 5`) with virtio-blk's bit, once
  hull names any drive. The drives come from `hull.conf`, which PCR 11
  covers. The bit is the image's, not the hardware's, so the identity
  baseline does not compare it.
- **Not in this mode:** encryption under the tenant's or helm's keys,
  khold or hold behind the drive, snapshots and live moves. A tenant that
  needs any of those uses a volume.

## harbor `storage-vm` mode

```
L0 (reliant)
└── QEMU L1 (q35, intel-iommu, swtpm; NVMe drives emulated by QEMU)
     hull, profile kvm, hull.conf: storage-vm cpus 6-8 drives 0000:00:05.0,0000:00:06.0
     ├── CH L2: helm guest
     ├── oar-net software board
     ├── CH L2: storage VM (VFIO: L1's emulated NVMe through the vIOMMU)
     ├── relay
     └── CH L2: tenants (emulated NVMe controllers)
```

- The harbor topology gets `storage_vm: true` on a `kvm` server.
  `harbor/l1/run.sh` adds two QEMU NVMe drives, each in its own IOMMU
  group.
- A kythira khold cluster runs in containers on L0's datacenter bridge,
  following kythira's container rules (no static IPs, Docker and
  rootless Podman).
- The scenario test runs the lifecycle and fault cases of Requirement 13
  and checks data with a pattern written and read back through the guest
  NVMe driver, and with the ciphertext on the drive or in khold.
- The per-change job runs unit tests and fuzz smoke runs; the scenarios
  run on the scheduled nested job, since L2 inside L1 on a CI runner is
  three levels.

## reliant direct run

harbor proves function; it cannot measure performance through three
levels. The reliant run starts the storage VM on reliant's own Linux:
a launcher (`harbor/direct/storage-vm.sh`) does hull's part (backs a
tenant's RAM with a file, starts the storage VM with a spare NVMe drive
by VFIO, starts the relay and a tenant), and fio runs in the tenant
against local and khold volumes, compared with fio on the same drive
natively. It reports IOPS, bandwidth, latency percentiles and cores used
per configuration, at phase 1 and phase 2 interrupts. It needs a spare
drive alone in its IOMMU group and Clark's typed go. reliant has no
spare drive or port today (Clark, 2026-12-03), so the run is deferred
until a PCIe adapter and drive are fitted; harbor (task 14) does not
need one.

## Alternatives not taken

- **A bounce buffer instead of windows.** The relay (or a host process)
  copies data between tenant RAM and a buffer shared with the storage
  VM, so the storage VM never sees tenant RAM. The host process must
  then parse NVMe queues and PRP lists to know what to copy: that is the
  NVMe emulator on the host again, plus a copy of every byte.
- **virtio-vhost-user.** The intended fix for this exact problem, but
  its QEMU device never merged and Cloud Hypervisor has none.
- **QEMU as the storage VM's VMM** (it has ivshmem with doorbells).
  `tech.md` keeps QEMU off real hosts.
- **NVMe SR-IOV virtual functions straight to tenants.** Few drives
  support it, keys would be the drive's, and khold could not sit behind
  it.

## Later work

NVMe reservations (for multi-attach), several namespaces per controller,
SPDK lvol snapshots as a local snapshot source, a write-through local
read cache for khold volumes, a hyperconverged khold node in the storage
VM, and the native-lvol fast path.

## Number reservations

Checked against `main` and open drafts on 2026-12-03, and again in task 1
on 2026-12-25 against `main` and `helm-kvm-guests` task 1 (which took
`hardware_identity`'s `key_custody` and `guest_flags` bytes):

| Space | Numbers |
|---|---|
| Host image kinds | 7 `storage_vm` (5 `card`, 6 `helm_guest` are reserved by earlier specs) |
| Guest block interfaces (new `GuestBlockInterface`, `hardware_identity` and `prepare_function`) | 1 `virtio_blk`, 2 `nvme`, 3 `nvme_tcp`, 4 `iscsi` |
| `hardware_identity` | `block_interfaces` u8 (bit n-1 per interface n; 0 from an older helm: virtio-blk only) and `storage_vms` u8, after `guest_flags`; `rsvd [2]` left |
| Capacity report | the reserved byte after `slot` becomes `storage_vm` (0 or 1..8); a 20-byte storage VM part (state, vCPUs, IOPS and bandwidth budget) follows the header exactly when it is non-zero; each drive's first reserved byte becomes the NVMe SMART `critical_warning` |
| `StorageVmState` | 1 `running`, 2 `recovering`, 3 `draining` |
| `prepare_function` | blk_fn config's trailing reserved u32 becomes `interface u8` (0: none named, virtio-blk) + `rsvd [3]` |
| Decode errors | `bad_storage_vm` |
| Storage VMs per host | at most 8 |
| Inventory function kinds | `vfio-user storage-vm <n>` |
| `hull.conf` directives | `storage-vm`, `storage-vm-drive`, `storage-vm-net` |
| oar-net storage target | 169.254.169.252 and fd00:ec2::252 (beside the metadata address; .253 and .123 stay free for the meanings AWS gives them), NVMe/TCP port 4420, iSCSI port 3260 |
| `CardPlacementKind` (Requirement 19) | 3 `host_storage` |
| helm.conf (Requirement 19) | `slot S host-storage-vm:N ADDR PEER EID PEER_EID` |
| hull UKI variants | `hull-storage` (hull plus the storage VM image) |
| `GuestBlockInterface` (Requirement 20) | 5 `direct_drive` |
| Mailbox `DeviceType` (Requirement 20) | 5 `nvme_drive` |
| `hull.conf` directives (Requirement 20) | `direct-drive` |
| oar vendor types (task 6d) | 0x2C `image_stores` |
| helm.conf (task 6d) | `image-store ID PATH` |

helm leaves `interface` unnamed until the controller chooses one per
attachment, so a helm with this field still talks to an oar-blk without
it. The controller's choice reaches helm with the attach command:
`ATTACH_VOLUME` takes an optional `interface u8 | rsvd [3]` after the
device (24 bytes; 1 `virtio_blk` or 2 `nvme`, the two a function can
emulate), and the 20-byte shape names none. helm passes it to
`prepare_function` unchanged.

## Open questions

1. ~~Can SNAP-4 load a custom SPDK bdev module (the AK bdev) instead of
   using the loopback NVMe/TCP binding?~~ Yes, on paper (2026-12-27, the
   SNAP-4 service guide's "Custom Bdev Modules" appendix): a shared
   library built against SNAP's `spdk.nvda` headers and loaded with
   `SNAP_LD_PRELOAD`. The loopback binding stays the default
   (`docs/storage-vm-dpu-binding.md`); this is checked on a card when a
   BlueField-3 is in budget.
2. ~~BlueField-2 NVMe front end, or NVMe/TCP and iSCSI only?~~ Both
   (Clark, 2026-12-03): guests can still use NVMe/TCP and iSCSI
   themselves; the front end is a per-server option beside them.
3. Which PCI vendor and device IDs should the emulated controller
   report? Stock drivers bind by class, but the IDs show up in guest
   tools.
4. ~~Does reliant have a spare NVMe drive for the direct run?~~ No
   (Clark, 2026-12-03): no spare drive and no free M.2 or U.2 port. The
   direct run waits for a PCIe NVMe adapter card and a drive in one of
   reliant's empty x16 slots, alone in its IOMMU group.
5. ~~Which Cloud Hypervisor release has a hot-pluggable ivshmem device, or
   must the patch carry one?~~ None up to v54.0 and upstream main
   (2026-12-25): one cold-plugged device, behind a cargo feature the
   release binaries leave out. antikythera carries two patches on v54.0
   (task 2, `docs/storage-vm-cloud-hypervisor.md`).
