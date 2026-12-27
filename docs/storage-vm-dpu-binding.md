# The AK bdev under SNAP: binding a volume to a DPU's NVMe function

`.kiro/specs/storage-vm-nvme/` Requirement 11 and task 16. On a server
with a BlueField-3, SNAP-4's hardware emulation provides the guest's NVMe
function that the storage VM emulates in software. This page explains
how oar-blk's back end (the AK bdev, `oar/blk/spdk/ak_bdev`) sits behind
that function. It is paper until a BlueField-3 is in budget: nothing
here has run against SNAP. The RPC names are from NVIDIA's SNAP-4
service guide, checked on 2026-12-27 (DOCA 3.5/3.6 archives). Check them
again against the release on the card before the first run.

## Two bindings

| | Loopback NVMe/TCP (the default) | AK bdev inside SNAP |
|---|---|---|
| What SNAP sees | an NVMe-oF bdev (`bdev_nvme`) to 127.0.0.1 | bdev module `ak`, loaded with `LD_PRELOAD` |
| SNAP build | stock container | SNAP's container rebuilt with our module |
| SPDK the AK bdev builds against | ours (v26.09 and our patches, `vcpkg-overlays/spdk`) | SNAP's fork (`spdk.nvda`, v25.05.x in SNAP 4.9) |
| Cost | one loopback TCP hop per I/O, in the card's Arm cores | none past SNAP's own |
| Breaks on a SNAP update | no | yes, if the bdev module ABI moved |

**The loopback binding is the one the design relies on (Requirement 11.2).**
The in-SNAP binding is an optimisation to measure once a card is here.

## Loopback NVMe/TCP

oar-blk on the card already serves a volume as an NVMe/TCP controller
for BlueField-2 guests (`dpu-profiles` task 8). The SNAP binding is the
same `VolumeController` (`oar/blk/spdk/volume_controller.hpp`) with a
different listener and host, so it needs no new code in oar-blk:

- listener `trtype:TCP adrfam:IPv4 traddr:127.0.0.1 trsvcid:4420`. That
  is the card's loopback, so nothing off the card can reach it. A
  network listener requires a host anyway.
- host: one NQN per card for SNAP's initiator, with a DH-HMAC-CHAP
  secret made at boot and kept only in the card's memory (the in-memory
  keyring of `oar/blk/spdk/attach_keys`). The loopback is already
  private, so the secret protects against another process on the card,
  not against the network.
- subsystem NQN `nqn.2026-12.org.bit63.kythira:<volume id>`, one
  namespace, the AK bdev of the volume. Keys and XTS stay in oar-blk's
  `KeySlot`, as in the storage VM. SNAP handles plaintext only, as the
  storage VM does.

Then SNAP, driven by helm on the card through SNAP's JSON-RPC socket
(`snap_rpc.py`), one volume at a time:

```
# the back end: SPDK's NVMe-oF initiator inside SNAP
spdk_rpc.py bdev_nvme_attach_controller -b vol0123456789abcdef0 -t tcp \
    -a 127.0.0.1 -f ipv4 -s 4420 -n nqn.2026-12.org.bit63.kythira:vol-0123456789abcdef0 \
    -q <snap host nqn> --dhchap-key <keyring name>
# the guest's function
snap_rpc.py nvme_subsystem_create --nqn nqn.2026-12.org.bit63.kythira:vol-0123456789abcdef0 \
    --serial_number vol0123456789abcdef0 --model_number "Kythira Block Volume"
snap_rpc.py nvme_namespace_create --nqn <same> --bdev_name vol0123456789abcdef0n1 \
    --nsid 1 --uuid <volume uuid>
snap_rpc.py nvme_controller_create --nqn <same> --pf_id <n> [--vf_id <n>] \
    --num_queues <cap> --mdts 7
snap_rpc.py nvme_controller_hotplug --ctrl <name> --mode 1 --wait_for_done
```

Detach runs these backwards: `nvme_controller_hotunplug`, the
controller, the namespace and the subsystem are destroyed,
`bdev_nvme_detach_controller`, and then oar-blk cleans the function (its
keys are wiped).

### What the guest sees, against the storage VM

Requirement 11.5 asks for the same view before and after a move:
NVMe, the volume ID in the serial number and the block size.

| Identify field | storage VM | SNAP-4 |
|---|---|---|
| Serial number | `vol` + 17 hex digits (20 bytes) | same, through `nvme_subsystem_create --serial_number` (at most 20 characters) |
| Model number | `Kythira Block Volume` | same, through `--model_number` |
| Namespace UUID | the volume's | same, through `nvme_namespace_create --uuid` |
| Block size, size | the volume's | carried over by `bdev_nvme` from our controller |
| Firmware revision | the oar-blk release (SPDK patch 0005) | SNAP's; the RPCs set none |
| NGUID | set | SNAP's RPCs take none |
| PCI vendor and device ID | open question 3 | NVIDIA's emulated function |
| Write protect for image volumes | NSATTR.CWP, writes fail with Namespace Is Write Protected (SPDK patch 0004) | not settable: writes fail, but with the error `bdev_nvme` maps our status to, and the namespace does not show as write protected |

The serial, model, UUID, block size and size all match, so Requirement
11.5 holds. The firmware revision, NGUID and PCI IDs differ, and guest
tools that print them will show it. Write protection is the real gap: a
guest that checks NSATTR before mounting an image volume read-only
would not see it on SNAP. That has to be checked against a card,
including what status a write gets back through `bdev_nvme`.

## The AK bdev inside SNAP

Open question 1 asked whether SNAP-4 can load a custom bdev module. It
can. The SNAP-4 service appendixes ("Custom Bdev Modules", "Building
SNAP Container with Custom SPDK") build an external SPDK bdev module as
a shared library against SNAP's SPDK headers (`/opt/mellanox/spdk`,
SNAP's fork of SPDK, `spdk.nvda`). It goes into a container derived from
SNAP's image and is loaded with `SNAP_LD_PRELOAD`, and its RPCs come in
through `SPDK_RPC_PLUGIN`.

The AK bdev is a good candidate. It uses only the bdev module API
(`spdk_bdev_register`, the function table, I/O channels and
`spdk_thread_send_msg`), with no nvmf code and none of our SPDK patches
(0004 and 0005 change nvmf, not the bdev layer). The costs are:

- it has to build against SNAP's fork at every SNAP release, and the
  bdev module ABI is not stable between SPDK releases;
- the shared library brings oar-blk's C++ back end with it (volume
  engine, key slot, khold and hold initiators, TLS), which then runs in
  SNAP's process: a fault in it takes every emulated function down, not
  only one volume's controller;
- SNAP's own release notes say nothing on support for custom modules.

So the loopback binding stays the default. The in-SNAP module becomes
worth building only if a measurement on a card shows the loopback hop
costs more than the budget allows (`design.md`, "CPU and memory
budget"), and then as a per-card option with the loopback kept as the
fallback.

## BlueField-2

Unchanged from the design: SNAP on a BlueField-2 needs a SNAP-3 licence
per card, which Clark declined on 2026-11-30. A BlueField-2 server gets
NVMe from a storage VM on the host whose back end is the card's NVMe/TCP
target (Requirement 11.4, task 18), or NVMe/TCP and iSCSI to the guest
directly.

## Sources

- NVIDIA DOCA SNAP-4 Service Guide and its appendixes, "SNAP-4 Service
  RPC Commands", "Custom Bdev Modules", "Building SNAP Container with
  Custom SPDK" (docs.nvidia.com/doca, DOCA 3.5 and 3.6 archives).
