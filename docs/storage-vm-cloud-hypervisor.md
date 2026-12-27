# Cloud Hypervisor for the storage VM

The storage VM (`.kiro/specs/storage-vm-nvme/`, Requirement 4) sees each
tenant's RAM as a **memory window**: a PCI device whose BAR is the
tenant's RAM file, hot-added before the tenant's first emulated controller
and removed after its last. This page records what Cloud Hypervisor v54.0
gives for that, the two patches antikythera carries, how to build and
check the result, and the phase 2 patch that is written down but not
built yet (task 2).

## What v54.0 has

Cloud Hypervisor v54.0 (harbor's pin, `harbor/lib.sh`) has an
**ivshmem-plain** device (`1af4:1110`): BAR2 is a `MAP_SHARED` mapping of
a file, so stores on either side reach the same pages. Read from the
v54.0 source (`vmm/src/device_manager.rs`, `vmm/src/vm_config.rs`):

| Need | v54.0 | Carried |
|---|---|---|
| file-backed shared device memory | yes, `--ivshmem path=,size=` | - |
| in the release binaries | **no**: cargo feature `ivshmem`, off by default; the upstream static release is built with `--features mshv` only | build from source with `--features ivshmem` |
| more than one device per VM | **no**: `ivshmem: Option<IvshmemConfig>` | patch 0001 |
| hot-add | **no**: cold-plug only, no API or `ch-remote` command | patch 0001 |
| hot-remove | **no**: the device has no `PciDeviceHandle`, so `remove-device` cannot find it | patch 0001 |
| DMA from passed-through drives into the window | **no**: the BAR is a KVM slot only, never mapped into the VFIO container | patch 0002 |
| file-backed memory zones for the tenant | yes, `--memory-zone id=,size=,file=,shared=on` (`hugepages=on` for hugetlbfs) | - |
| sizes | must be a power of two, and the file at least that size | - |

Upstream `main` (checked 2026-12-25 at `f6dd099`) still has one optional
cold-plugged device, so the patches are needed on any current release.

## Patches

`hull/cloud-hypervisor/patches/`, made with `git format-patch` on tag
v54.0 and applied in order by `build.sh`. Both are written to go upstream.

- **0001 vmm: allow several ivshmem devices and add or remove them at
  runtime.** `--ivshmem` repeats and the config holds a list; default ids
  are `_ivshmem<N>`; ids are checked for clashes with every other device.
  New `PUT /api/v1/vm.add-ivshmem` and `ch-remote add-ivshmem` (HTTP only;
  over D-Bus it says so). The device gets a `PciDeviceHandle::Ivshmem`, so
  `remove-device <id>` ejects it through ACPI like any PCI device, and the
  eject releases its KVM slot, its guest address range and its mapping.
  Config parsing and validation tests cover the list.
- **0002 vmm: let VFIO devices DMA into ivshmem memory.** When the VM
  already has a VFIO container, the window is DMA-mapped into it at its
  guest address before the KVM slot is added (and unmapped if the slot
  fails), and unmapped first on removal. A passed-through NVMe drive in
  the storage VM can then read and write a tenant's buffers directly: SPDK
  hands the drive window addresses and no block is copied.

### Rules the patches impose on hull

- **One window per power-of-two piece of tenant RAM.** A window cannot be
  padded to a power of two without wasting RAM that VFIO would pin, so
  hull gives a tenant with a storage-VM volume its RAM as memory zones of
  power-of-two sizes (8 GiB is one zone; 12 GiB is 8 + 4; 48 GiB is 32 +
  16), one file each, and hot-adds one window per zone. The storage VM's
  agent joins a tenant's windows by their order in hull's table.
- **Drives before windows.** The VFIO container is created when the first
  drive is added, and maps guest RAM then; windows added while it exists
  are mapped by patch 0002, and a later drive joins the same container
  and sees them. A window added while the storage VM has no VFIO device is
  not mapped for drives added after it. hull starts a storage VM with its
  drives cold-plugged and never removes its last one while windows remain
  (a storage VM whose volumes are all khold has no drives and needs no
  mapping).
- **Pinning.** VFIO pins every window's pages, so the storage VM's
  `RLIMIT_MEMLOCK` covers its own RAM plus every window. The pages are the
  tenant's own, already pinned by the tenant's VFIO devices: no extra
  memory, only accounting.
- **Notifications stay phase 1.** The doorbell page is a small window of
  its own (Requirement 4.4); interrupts go over vsock to the relay until
  the patch below exists.

## Building

```
hull/cloud-hypervisor/build.sh [--out DIR]
```

Downloads `cloud-hypervisor-v54.0.tar.xz` (the release's source archive
with every crate vendored, pinned by `CH_SRC_SHA256`), applies the
patches, and builds static `cloud-hypervisor` and `ch-remote` offline with
Rust 1.89.0 and `x86_64-unknown-linux-musl` (the upstream release's
toolchain and target) and `--features ivshmem`. The archive's tree is
identical to tag v54.0 outside `vendor/` and `.cargo/`. The build is
reproducible (fixed `SOURCE_DATE_EPOCH`, remapped paths, stripped
symbols, no build ID and no `.comment`, which records the host gcc's
package version for the vendored zstd C code), and the script fails unless both binaries match
`CH_AK_BIN_SHA256` and `CH_AK_REMOTE_SHA256` in `harbor/lib.sh`. A
patch change moves both pins: the script prints the new values. About two
minutes on four cores.

## Checking

```
hull/cloud-hypervisor/window-check.sh [--bin DIR] [--kernel BZIMAGE]
```

Needs `/dev/kvm`. Boots the host's own kernel with a busybox initramfs
(`window-init.sh` as `/init`) and checks, from both sides:

1. two windows given at boot (2 MiB and 4 MiB) appear with those BAR2
   sizes; the guest reads each file's first eight bytes through
   `/dev/mem` and writes them back at offset 8, and the host sees the
   store in the file;
2. a third window is hot-added with `ch-remote add-ivshmem` and passes the
   same checks;
3. a 3 MiB window and a duplicate id are refused;
4. `remove-device` takes a window out, the guest sees it ejected, the VM
   config drops it, and the same id and file go in again;
5. the notify device given at boot (`--notify slots=8,id=ntf`) has a
   4 KiB BAR; after `ch-remote notify-set id=ntf,slot=3,fd=N` a guest
   store to slot 3 signals the eventfd passed with it; a store to an
   unwired slot, or to slot 3 once unwired again, signals nothing; slot 8
   and an unknown id are refused. The host asks the guest to ring a slot
   through a word at offset 16 of a window.

CI runs both scripts in the `storage-vm-cloud-hypervisor` workflow on a
hosted runner. Patch 0002 needs a VFIO device and an IOMMU, which a hosted
runner has not got; it is exercised when the storage VM's drives run in
harbor (task 14) and on reliant (task 15).

## Phase 2: the notify device (patch 0003)

Requirement 4.5 moves interrupts out of the relay: a store by the storage
VM signals the tenant's `irqfd` inside KVM. Patch 0003 (task 12a), for
upstream:

- **Device.** `--notify slots=<n>[,id=..,pci_segment=..,pci_device_id=..]`
  (cold-plugged, behind the `ivshmem` feature) adds a PCI function,
  1af4:1120 (a placeholder ID), with one 64-bit non-prefetchable BAR of
  `n` 4-byte slots, rounded up to a power of two of at least a page, and
  no memory behind it. At most 2^18 slots.
- **Wiring.** `PUT /api/v1/vm.notify-set {"id", "slot"}` with an eventfd
  passed over the API socket (`SCM_RIGHTS`, as `add-net` does for taps)
  registers `KVM_IOEVENTFD` on the slot's guest address, any length, no
  data match. A request with no fd unwires the slot; a new fd replaces
  the old one, which is unregistered and closed. `ch-remote notify-set
  id=..,slot=..[,fd=..]` sends an fd it holds. Unwired slots read as
  zero and ignore writes.
- **BAR moves and removal.** A BAR move re-registers every wired slot at
  the new address; freeing the BARs unwires them all.
- **hull's part (task 12b).** Every storage VM gets one device,
  `ak-ntf`, with 64 slots per function. The relay offers hull the
  tenant's irqfd for each MSI-X vector below 64 (it has them from the
  tenant's `DEVICE_SET_IRQS`); hull wires slot `function * 64 + vector`
  to it and answers, and only then does the relay tell the storage VM's
  libvfio-user (patch 0006) to store to the slot instead of sending a
  notify frame. docs/storage-vm-relay.md "Direct interrupts" has the
  protocol.
- **Path.** Storage VM store, VM exit to KVM, `ioeventfd` signals the
  eventfd, which is the tenant's `irqfd`, which injects the MSI into the
  tenant: no user-space process wakes up. The guest-visible device does
  not change.
- **Why upstream wants it.** It is a generic "guest-to-guest doorbell"
  that also helps any shared-memory transport between VMs (the ivshmem-
  doorbell use case without a server process).
