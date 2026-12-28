# Design Document — hull: the minimal host and its agent

## Overview

```
UEFI Secure Boot ─► UKI (kernel + initramfs + cmdline, measured into TPM)
                       │
                  /init (initramfs)
                    ├─ bind mailbox + all data-plane functions to vfio-pci
                    ├─ record inventory, check IOMMU groups
                    └─ exec hull-agent
                              │
     ┌────────────────────────┼─────────────────────────────┐
     │ MailboxClient          │ VmSupervisor                │
     │  VFIO BAR0 mmap        │  per VM: jail + cloud-      │
     │  MSI-X eventfd         │  hypervisor + API socket    │
     │  decode→verify→validate│  attach/detach/reset        │
     └────────────────────────┴─────────────────────────────┘
```

## Components

### Init

A small C++ binary (not a shell script — there is no shell). Steps:
mount `/proc`, `/sys`, `/dev`, hugetlbfs; write `driver_override` for each
function in the inventory allow-list; bind to `vfio-pci`; walk
`/sys/kernel/iommu_groups` and fail closed on a shared group; exec the
agent.

As built (task 3):

- The allow-list is `/etc/hull/hull.conf` inside the initramfs, so Secure
  Boot covers it. A slot is named by its PCIe downstream port plus the
  function type and PCI ID it carries; every matching function below
  the port belongs to it, numbered in address order. Matching by port
  rather than by address keeps the file valid when bus numbers move.
- A shared IOMMU group stops the boot rather than only that function, and
  the mailbox's group is checked too: a host whose topology is not what
  the image expects should not run guests at all.
- SR-IOV boards (Requirement 5.3) get an allow-list line
  `sriov port <bdf> pf <vendor>:<device> vfs <n>`. Before discovery init
  finds that one PF below the port (none or two stops the boot), binds it
  to `vfio-pci`, writes `1` to `/sys/module/vfio_pci/parameters/
  enable_sriov` (writable at run time, so the UKI command line needs no
  extra word) and sets `sriov_numvfs`, clearing a different non-zero
  count first and checking against `sriov_totalvfs`. The kernel creates
  the VFs before the write returns, and `vfio-pci` sets their
  `driver_override` itself, so the ordinary slot lines then find and bind
  them. Init never opens the PF, so it has no IOMMU container and no DMA
  mapping, and it is not in the inventory: a slot whose ID equals the PF's
  on the same port is refused, so no command can name it. The PF's own
  IOMMU group is not checked, since nothing is ever assigned from it.
- Open: a VF whose PF is bound to `vfio-pci` can only be opened with a VF
  token (the PF's token, all zeros until someone sets it). Cloud
  Hypervisor's VFIO open path is not known to pass one, so a VM may fail
  to take such a VF with `EACCES` (kernel log: "VF token required").
  This needs checking on the first real SR-IOV board; the likely fixes
  are a Cloud Hypervisor change, or the agent opening the VF cdev with
  the token and handing the fd over (the `SCM_RIGHTS` path above).
- Init writes the inventory to `/run/hull/inventory`
  (`<slot> <type> <function> <bdf> <group> <reset>` per line) and execs
  the agent with `--mailbox`, `--inventory` and `--server-id`; the agent
  parses the file as strictly as anything else.
- The agent keeps CAP_SYS_ADMIN, CAP_SETUID, CAP_SETGID, CAP_CHOWN,
  CAP_FOWNER, CAP_SYS_RESOURCE and CAP_KILL after setup, all for building
  jails and handing over group nodes, and sets no_new_privs. Running it
  unprivileged (a VMM under a fixed UID, groups pre-chowned) is possible
  but not built.

### MailboxClient

- Opens the mailbox's VFIO group/device, maps BAR0 read-write, sets up one
  MSI-X vector with an eventfd. No `VFIO_IOMMU_MAP_DMA` is ever issued.
- On doorbell: `memcpy` the 256-byte slot with 32-bit MMIO reads into a
  local `Slot`, then `decode` → `verify(signature, controller_keys)` →
  sequence check → body decode → dispatch.
- Responses and events are encoded into local buffers and written with
  MMIO, then the doorbell is written.

### SignatureVerifier

OpenSSL EVP Ed25519 verify over slot bytes `[0, 0xC0)`. Public keys are a
compiled-in table (supports rotation: up to N keys, selected by the
`key_id` field of the signed slot header — see `controller-interface`).
Before verifying, `authenticate` compares the signed header's `server_id`
(mailbox protocol v3) with the server ID the agent was provisioned with
and refuses a mismatch as `wrong_server`. An agent with no server ID (0)
refuses every command. Init hands the agent its server ID at boot; the
allow-list says where init reads it from (`server-id cmdline` for
`hull.server_id=` on the signed UKI's command line, or `server-id file
<path>` for a provisioning file, which production must measure). Both
are supported, so one image per server and one image per fleet plus a
measured file both work.

### VmSupervisor

Per VM: allocate cores (cpuset) and huge pages, create the jail
(`clone3` with new user/pid/mount/ipc namespaces, Landlock allowing only
`/dev/kvm`, the VM's `/dev/vfio/<group>` nodes and its API socket path),
exec `cloud-hypervisor` with:

```
--cpus boot=N --memory size=M,hugepages=on,hugepage_size=1G
--firmware rust-hypervisor-firmware   (or --kernel in harbor)
--device path=/sys/bus/pci/devices/<bdf>   (one per function)
--api-socket path=<jail>/api.sock --serial off --console off
--seccomp true
```

Attach/detach use Cloud Hypervisor's `vm.add-device` / `vm.remove-device`
over the API socket.

`DETACH_VOLUME` under the `wait` policy (Requirement 7.2) reaches the
agent only after helm has seen the guest release the function through
the oar-blk vendor capability (block-volume-service design "Detach
blocked while mounted"), so `vm.remove-device` completes without a guest
eject wait and the timeout and policy are not applied. helm answers a
guest that never releases with `busy` itself; the agent never sees that
command. Nor does it see `WITHDRAW_DETACH`, with which the controller
cancels a busy request: helm clears the request on the storage role and
answers it. One that reaches the agent anyway is answered
`unsupported`. `CONVERT_VOLUME` (a local volume copied to network
storage or back) needs nothing from the agent: it answers ok once the
signature checks, and helm runs the copy on the storage role.

As built (task 8):

- The VMM starts with only `--api-socket` and `--seccomp true`; the VM
  arrives over the socket with `vm.create` (`vm_config_json`): vCPU *i*
  pinned to the *i*-th allocated core thread, 1 GiB pages, serial and
  console off. `CREATE_VM` answers `ok` once `vm.create` has succeeded;
  the VM is then `created` (configured, not booted, no devices).
  Booting waits for the boot volume, which arrives with the attach
  commands (task 9).
- Cloud Hypervisor always adds a virtio-rng backed by `/dev/urandom` (its
  `RngConfig` cannot be turned off), so that one emulated device remains
  and the jail allows reading `/dev/urandom`. Requirement 6.1's "no
  emulated virtio devices" holds for everything the agent configures.
- Landlock cannot be widened after exec and functions are hot-plugged
  later, so the jail allows the whole of `/dev/vfio`. A group node stays
  root-owned and 0600 until its function is assigned, and the VMM has no
  capabilities, so it can open only the groups the agent hands to its UID
  (task 9). Cloud Hypervisor can also take an already-open VFIO cdev over
  `SCM_RIGHTS`, which would let the jail drop `/dev/vfio` entirely; that
  needs iommufd and is left for later.
- The VMM's replies are untrusted: one request per connection, a deadline
  on every exchange, a strict HTTP reply parser and a strict bounded JSON
  reader (`fuzz_vmm_reply`).
- `LIST_VMS` and `VM_STATUS` answer with payloads defined in
  `helm/mailbox.hpp` (`VmList`, `VmStatusInfo`).
- Events are queued and sent after the command's response, so helm sees
  `DESTROY_VM`'s `ok` before the `DEVICE_RELEASED` events it waits for.
- `VM_EXITED`: exit status 0 is reported as `guest_shutdown` (Cloud
  Hypervisor exits cleanly when the guest powers off), any other exit or a
  signal as `vmm_failure` with the exit code or 128 + signal.

As built (task 9):

- A function's VFIO group node is handed to the VM's UID (0600) for
  exactly as long as the VM holds it, and back to root afterwards; this
  is what confines the VMM to its own functions inside the jail's
  `/dev/vfio` rule.
- The VM boots right after its first storage function is attached:
  before that the firmware has nothing to boot. Functions attached
  before boot are cold-plugged into the configuration; after, hot-plugged.
- Detach on a running VM answers `accepted`; completion is the
  `DEVICE_RELEASED` event, sent once `vm.info` no longer lists the
  function. helm waits `timeout_s` beyond its `release_timeout` for it.
- Cloud Hypervisor has no surprise removal: `vm.remove-device` only asks
  the guest, and a function leaves a running VMM only when the guest
  ejects it. So `force` cannot free the function on time. At the timeout
  the agent resets it in place (the guest loses the device's state and
  sees a function that no longer answers as before) and releases it when
  the guest finally ejects it or the VM ends; until then it stays booked
  to that VM and no other VM can be given it. `destroy_vm` is the policy
  that frees a function on time. A real forced unplug needs upstream
  Cloud Hypervisor support.
- `destroy_vm` reports the VM it killed with `VM_EXITED` (`vmm_failure`,
  128 + SIGKILL), the only event that tells helm a VM is gone.

### Reset

- Whole-slot functions: secondary bus reset through the downstream port's
  bridge control register (via sysfs `reset_method=bus` on the device).
- VFs: FLR (`reset_method=flr`).
- After reset: `DEVICE_RELEASED {function}` event to helm.

## Error handling

Every command produces exactly one response. Partial failures roll back
(kill VMM, release cores and pages, reset functions). The agent never
blocks the mailbox while a VM boots: long operations respond `accepted`,
then emit a completion event.

## Testing strategy

- Unit: verifier (known vectors), body validation, resource allocator.
- Fuzz: whole MailboxClient path from slot bytes.
- harbor: phase 2 (passthrough of the test device to an L2 guest), then
  full lifecycle loops; measure host overhead.

## The image (Requirement 1, task 10)

As built (`docs/hull-image.md`):

- One UKI per host build: systemd's EFI stub (v255), the strict kernel,
  a zstd cpio initramfs and the command line, signed with a fleet db key
  by sbsign. The initramfs is written by `hull/mkcpio.py` rather than
  `cpio`, so the build needs no root (it adds `/dev/console`, which the
  kernel needs before devtmpfs is mounted) and the same inputs give the
  same bytes: every entry 0:0, mtime `SOURCE_DATE_EPOCH`, sorted.
- The fixed command line is `intel_iommu=on iommu.strict=1 pci=noats
  hugepagesz=1G`; without `hugepagesz=1G` x86 registers no 1 GiB hstate
  and hull-init cannot mount `/dev/hugepages`. Per-machine words
  (`hugepages=N`, isolated cores, `hull.server_id=`) come from the
  build. The agent's `--firmware` reaches it through the command line's
  `--` (kernel to init) and hull-init's own `--` (init to agent).
- Lockdown is `CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY`, not a
  command line word, so an unsigned command line (Secure Boot off) cannot
  lower it either. Nothing hull does needs what it blocks: VFIO maps BARs
  through the device fd, not sysfs `resource` files, and
  `vfio_pci.enable_sriov` is an ordinary parameter.
- Measured boot: firmware PCRs 4 and 7, the stub's PCR 11 (UKI
  sections), hull-init's PCR 15 (provisioning frame). hull runs no
  systemd, so PCR 11 is the stub's alone; `hull/pcr11.py` predicts it and
  hull-init prints the TPM's value first thing, for the boot log.
- Open: the provisioning frame on a server that boots over UEFI HTTP
  Boot. hull-init reads it from helm's boot function as a block device,
  but `CONFIG_BLOCK` is forbidden in the strict kernel.

## Service VMs (Requirement 11)

Added 2026-12-08 for kythira metal-host-lifecycle Requirement 17. A
service VM is the storage VM's pattern (`storage-vm-nvme`) applied to a
Kythira storage node: hull starts it at boot from a signed image, gives it
whole drives and a storage function by VFIO, and keeps it out of the
controller's reach. It differs from the storage VM in three ways: it
serves no tenant (no relay, no memory windows), its configuration is per
host and comes from the provisioning file rather than `hull.conf` (the
allow-list still bounds which devices it may name), and it may carry a
vTPM for its own enrollment with kythira's metal module.

```
provisioning file (PCR 15)       hull.conf (in the UKI)
 service-vm khold cpus 8-10 mem 8G drives nvme2,nvme3 net vf 0000:41:00.0/3
 service-vm s3_storage cpus 11-12 mem 6G drives nvme4,nvme5 net vf .../4
        │                                │ allow-list: which drives and VFs exist
        ▼                                ▼
 hull-init: match lines to the inventory, refuse unknown or shared-group devices
        │
        ▼
 VmSupervisor: one jailed Cloud Hypervisor per service VM, before the mailbox
   khold → vsock to helm's sideband (ak-khold inside)
   s3_storage → vTPM socket on the host TPM proxy, NV range per VM
```

The khold service VM runs `ak-khold` and `khold_node` exactly as a
storage board does (block-volume-service design, "The khold role on
antikythera"), which answers that spec's open question on a storage
manager VM for dense servers. Sanitize mode is a kernel command-line flag
in the measured boot of the same image, so no second image is needed.

**Dedicated by default (Requirement 11.9-11.10, Clark 2026-12-09).** With
drives passed 1:1 by VFIO from the host's own PCIe (for example an
R740xd with a BF2 for network and helm), no card separates the storage
stack from tenants; only Cloud Hypervisor does. So a host with service
VMs takes no tenants unless metal marks it mixed, and a mixed host must
give the service VMs the socket that owns the drives' lanes, with whole
cores, node-local locked memory and a strict IOMMU, leaving tenants the
other socket. That removes shared-core, SMT and L3 side channels and the
IOMMU's lazy-flush window; the hypervisor remains the boundary.

### Number reservations

Checked against `main` and open PRs on 2026-12-08:

| Space | Numbers |
|---|---|
| Host image kinds | 8 `service_vm` (5 `card`, 6 `helm_guest`, 7 `storage_vm` reserved by earlier specs) |
| Mailbox commands | 0x0062 `service_vm` (0x0060 `host_power`, 0x0061 `helm_group`, 0x0063 `helm_disk_boot` reserved by `helm-kvm-guests`) |
| Provisioning file keys | `service-vm`, `service-vm-mixed` |

The first task re-checks them against `main`.

Re-checked 2026-12-28 (task 12a): all three free; also taken are event
0x0205 `drive_sanitized` and `DecodeError::bad_service_vm`, and
provisioning frame version 3.

### Decisions made building task 12

- **Where the layout travels.** hull's provisioning file is the binary
  `AKPV` frame, not kythira's text file, so the `service-vm` lines ride
  in it: frame version 3 is version 2's head (the cell word, with a flag
  saying whether a cell is set) plus the layout's bytes, at most 2 KiB,
  printable ASCII lines exactly as kythira's `render_service_vm_lines`
  writes them. The whole frame is what PCR 15 measures, so the layout a
  host quotes is the one it runs. Whoever writes the frame (helm, from
  what kythira metal's helm driver sends it: metal task 16) copies the
  lines through unchanged. The mailbox carrier for HTTP-booted hosts
  holds 64 bytes, so a host that boots that way cannot have service VMs
  until that answer is chunked.
- **The allow-list** is four `hull.conf` lines (`hull/kvm_config.hpp`):
  `service-vm-drive pci`, `service-vm-net port|vf`, `service-vm-tpm
  nv-range` (the S3 VM's NV indices, apart from helm's) and
  `service-vm-image`. Service VMs need `profile kvm` for now: the TPM
  proxy and the vsock sidebands they use are the kvm host's. A
  BlueField-2 storage host is a follow-up.
- **Drive serials.** The strict kernel has no block layer, so hull reads
  each allow-listed drive's serial itself over VFIO (`hull/nvme_admin.hpp`:
  a one-page admin queue, Identify Controller, then the controller is
  disabled again), and matches the frame's serials against them.
- **Sanitize is hull's, not the image's.** The same admin queue runs NVMe
  Sanitize, with the service VM stopped and its drives back with root, and
  reads the Sanitize Status page until each drive finishes. A service VM
  is untrusted (Requirement 11.7), so a per-drive result it reported would
  be only as good as the VM; hull's comes from the drive. That replaces
  the image's "sanitize mode" in 11.6: no second boot path, nothing in the
  measured image to keep in step. Results go to the controller as one
  `DRIVE_SANITIZED` event per drive (service, result, last action, the
  20-byte serial); `SERVICE_VM` itself answers at once with the VM's state.
- **One image per service** (task 12b). kythira's S3 service VM image
  names its service in a marker built into its root, and the khold one is
  antikythera's own `ak-khold` image (khold task 32), so the allow-list's
  image line is `service-vm-image <service> <path>`, default
  `/.extra/sysext/service-vm-<service>.raw`.
- **The frame is the VM's initrd** (task 12b). kythira's service VM init
  reads the host's provisioning file from `/kythira/host-provisioning`,
  unpacked from its initrd. hull writes a one-file newc archive
  (`hull/initrd_cpio.hpp`) holding the `AKPV` frame exactly as PCR 15
  measured it. The VM's TPM is the host's own TPM through hull's
  filtering proxy (no swtpm): it sees the host's EK and quotes the host's
  PCRs, and PCR 15 there is SHA-256(zeros || SHA-256(frame)), so the
  quote covers the bytes the VM read. metal cannot predict that value
  (helm adds boot_epoch and sequence_floor to the frame, and no report
  carries the frame back), so it takes PCR 15 from the host's own
  attested enrollment in the current boot and holds the VM to it
  (kythira metal task 16). kythira's
  init therefore reads the binary frame, version 3 with its layout, not
  metal's text file: that is a kythira change.
- **Numbers** (task 12b, `proto/service_vm.hpp`): VMM IDs
  `helm base | 0x30 + service`; vsock CID 3, khold's sideband on port 2050
  reached from the active helm guest's port 1056 + service, and a
  heartbeat connection to port 2051 (one byte per 5 s, three missed after
  60 s of grace fence the VM), the storage VM's own numbers so one
  guest-side helper serves both. A `net vf <pf>/<n>` names the kernel's
  `virtfn<n>`, counted from 0. Restarts back off from 1 s, doubling to a
  minute, and start over once a VM has stayed up five minutes.
- **The socket split is checked in hull-agent** (task 12d,
  `hull/socket_split.hpp`), not hull-init: which drive is whose comes from
  the serials, which only the agent reads over VFIO. Nothing has started
  when it runs, so the effect is the one Requirement 11.10 asks for. All
  service VMs must share one node (with two VMs on two nodes there is no
  "other node" for tenants). Tenant CPUs on the service node are dropped
  from the pool rather than refused; a pool left empty fails
  `tenant_node`. Placement is cgroup `cpuset.mems`: the service VMs' is
  their node, the tenants' the other nodes; the helm guests, boards and
  storage VMs keep node 0 as before. Tenant pages are the other nodes'
  free 1 GiB pages less every non-service reservation, as if the helm
  seats, boards and storage VMs all drew from there. An unreadable node
  directory counts as `numa_nodes`. The IOMMU check reads
  `/proc/cmdline` (the UKI's measured line, which sets `iommu.strict=1`):
  the last `iommu.strict` word must be 1, with no passthrough or IOMMU
  off. Reporting the failed check to helm is task 12e.
- **How helm learns the service VMs** (task 12e). helm cannot ask: a
  `SERVICE_VM` status is a signed controller command. So hull pushes
  `SERVICE_VM_STATE` (event 0x0206, 32 bytes: service, state, restarts,
  drives, split byte, cpus, memory, network function) for each VM when
  anything in it changes and for every VM after each mailbox
  connection, and helm reports it as `service_vm_state` (kind 43). A
  `DRIVE_SANITIZED` becomes `drive_sanitized` (kind 44), its serial
  trimmed of the NVMe field's space padding so it matches
  `hardware_identity`'s drives. `hardware_identity` takes the last two
  reserved bytes: `service_vms` (kvm only, at most 2) and the split
  byte (`proto/service_vm.hpp`: 0 not mixed, 1 held, 0x80 | check
  refused). These are the layout's, so they never count as a hardware
  change against the enrollment baseline. "Capacity" in Requirement 11.4
  is the khold role's own capacity report from inside its VM; helm adds
  nothing to it. No signing vectors: reports are not signed, and
  kythira's decoder comes with metal task 16.
- **The image names its service** (task 12e-2). One kind,
  `service_vm`, carries both services' images, so the descriptor's
  byte 0x19 (`HostRelease` 0x1A) is the service for that kind and zero
  for every other. The image key signs it: a compromised controller can
  still only assign signed releases, and now cannot have the khold image
  started as the S3 service or the reverse, because helm files an
  assignment under the service its descriptor names and hull checks the
  descriptor beside each image against the service it starts. Older
  descriptors had zero there, which every other kind still requires, so
  nothing already signed changes meaning. The release pipeline (kythira
  metal) passes `--service` to `ak-image-pack --host --kind service-vm`.
- **khold's sideband needs no helm code** (task 12e-2). helm already
  serves a khold role on any slot, and a kvm slot is `vsock:PORT`, so
  the storage host's helm.conf names `slot S vsock:1057 ...` and hull
  joins that port to the VM's 2050. What changed is ak-khold's end: it
  listens on AF_VSOCK with VsockLink framing, like the storage VM, and
  beats hull's port 2051 only while its khold node runs, so a dead node
  gets the VM restarted, not only a dead kernel. The image that runs it
  (kernel, init, ak-khold, kythira's `khold_node`) is built with
  kythira's khold task 32.


