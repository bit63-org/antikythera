# Implementation Plan — harbor: the virt-on-virt prototype

## Status: 6/10 tasks complete

## Tasks

- [x] 1. vfio-user test device `ak-testdev`: BAR0 registers, MSI-X, DMA
  fill, FLR, reconnect loop (`src/oar/testdev/`). Built against the
  vcpkg `vfio-user` feature with `-DAK_VFIO_USER=ON` and exercised by
  harbor phase 1 on nested KVM (2026-11-18).
  _Requirements: 5.1, 5.2_
- [x] 2. `check-host.sh` and `deps.sh` (pinned QEMU 10.2.4 by SHA-256;
  Ubuntu 24.04 image verified against `SHA256SUMS`; libvfio-user comes
  from the vcpkg feature). `check-host.sh` is a read-only PASS/WARN/FAIL
  preflight with a fix per failure and `--report-only` for CI. It checks
  CPU virtualization, nested KVM, `/dev/kvm`, the host IOMMU, hugepages,
  kernel modules, free RAM and disk, and the cores k3s pods have not
  requested. `deps.sh` has idempotent `system` (Debian 13, Ubuntu 24.04),
  `qemu`, `image` and `ch` steps. Both ran end to end on reliant
  (Debian 13, EPYC 7443) on 2026-12-01: the pinned QEMU 10.2.4 built
  from the SHA-256-checked tarball (whose upstream GPG signature was also
  checked) with `vfio-user-pci`, and a second `deps.sh` run skipped every
  step. CI's `harbor-host` job runs shellcheck and the report-only check.
  This unblocks tasks 6 and 7, and the host side of task 8.
  _Requirements: 1_
- [x] 3. `l1/run.sh` / `l1/stop.sh` with switch and root-port topologies
  and a cloud-init seed that sets the IOMMU command line. Run on nested
  KVM (2026-11-18). `rootports` is the default; `switch` is opt-in because
  QEMU 10.2's emulated xio3130 downstream ports have no ACS, so endpoints
  share an IOMMU group with their port (an emulation limit, not a client
  bug). _Requirements: 2_
- [x] 4. `l1/phase1-check.sh` + `testdev_mmio.py` and the `phase1.sh`
  driver (IOMMU/ATS/ACS/group checks, MMIO, reset propagation confirmed
  from both sides). All 21 checks pass on the `rootports` topology with
  two slots (2026-11-18, main at ceafb62): IOMMU command line, each device
  alone in its group with ACS and no ATS, BAR0 magic, slot IDs, scratch
  read/write, and in-L1 resets. The host-side reset check only counts
  slot-log lines written after the checks start, so the attach-time reset
  no longer satisfies it. _Requirements: 2.4, 5.1, 6.1_
- [x] 5. Phase 2: L2 passthrough, guest-side test program, hot-plug.
  `phase2.sh` + `l1/phase2-check.sh`, `l1/l2-image.sh`/`l2-init.sh` (L2 is
  L1's kernel with a busybox initramfs) and `ak-guest-testdev`
  (`src/harbor/guest_testdev.cpp`, vfio in no-IOMMU mode). All checks pass
  on tikhov with two slots (2026-11-19): MMIO, all four MSI-X vectors, DMA
  fill with exact bounds, reset from L2, and hot-plug then unplug of the
  second slot under Cloud Hypervisor v54.0. Fixed on the way: the 64-region
  DMA cap in `ak-testdev` and `VirtioBinding`, and `ak-testdev`'s DMA by
  vfio-user command. _Requirements: 5.2_
- [x] 6. Topology file format; combined vs split placement.
  `harbor/topology.py` parses topology files (1-3 servers, boards in
  slots, mailbox/nic/blk functions) and enforces the placement rules:
  combined puts every NIC on the control board, beside helm's mailbox;
  split gives each network role a board, process and VTEP of its own. It
  renders each server's `helm.conf`, QEMU devices, hull allow-list and
  expected PCI tree. `harbor/placement.sh` runs `ak-helm` on each render
  and checks L0 (slots booted, one process per board, one VTEP per network
  role) and L1 (`l1/topology-check.sh`: every function at its port and
  number, alone in its IOMMU group, and inventoried by `hull-init` from the
  rendered allow-list). Both `topologies/combined.topo` and
  `topologies/split.topo` pass on reliant (2026-12-01): 42 checks, 0
  failures. Two fixes were needed on the way (design "Topologies and
  placements"): an ACS extended capability on every vfio-user function
  (libvfio-user patch 0002), without which a multi-function board's
  functions share an IOMMU group, and per-board placeholder MACs in
  oar-net. One server per run until task 7. `tests/topology_test.py`
  covers the parser and render. Requirement 4.1 was reworded to match
  helm-control-plane Requirement 7.2.
  _Requirements: 4.1_
- [x] 7. Multi-server network namespaces and the datacenter bridge.
  `harbor/dcnet.sh` makes a `dc` namespace holding `br-dc` and one
  namespace per server with a veth onto it (user namespaces, or plain
  network namespaces as root), on fd61:6b68:6172::/64: server N is
  ::N:1, its VTEPs ::N:(10+slot). Only board processes run in a
  server's namespace (`dcnet.sh exec`); helm, L1 and the controller
  stay on L0's network. `topology.py dc-plan` and `render --dcnet`
  wire it, `placement.sh` runs several servers, and
  `topologies/two-server.topo` and `three-server.topo` pass on reliant,
  each VTEP answering from every other server.
  _Requirements: 4.2_
- [x] 8. Phases 3–5 drivers (depend on helm, hull, oar tasks).
  `harbor/servers.sh` starts one ak-test-controller and one ak-helm per
  server, L1, and hull inside it (`l1/hull-setup.sh`); `phase3.sh`
  (VM lifecycle, NIC hot-plug and detach), `phase4.sh` (a volume on
  oar-blk boots a VM) and `phase5.sh` (two servers' tenants ping over
  Geneve on `br-dc`) all passed on reliant (#369's harbor run 9,
  2026-12-29). Network roles run Geneve in the clear
  (`--tunnel-overhead 0`): WireGuard needs a controller that certifies
  every server's VTEP key and hands out the peers', which one
  controller per server cannot. Runs 5-8 found a mailbox command sent
  before hull enabled MSI-X, no isolated CPUs in L1, hull-agent's jail
  paths under a 0750 home, Ubuntu's 0660 `/dev/kvm`, and tcpdump in a
  user namespace; all fixed in the harness.
  _Requirements: 5.3, 5.4_
- [x] 9. Self-hosted runner job for nested phases. `harbor.yml`'s
  `phases` job runs on `[self-hosted, harbor]` when
  `vars.AK_HARBOR_RUNNER` is set: phases 1 and 2, placement, faults and
  phases 3 to 5, each reported even if an earlier one failed, with the
  logs as an artifact. _Requirements: 6.2_
- [x] 10. Fault injection: kill board processes, drop sideband, stall
  resets. `harbor/board.py` wraps each slot's process (sideband relay
  that SIGUSR1 drops, stalls before link-ready, and QMP re-plug after a
  power cycle, since QEMU's vfio-user cannot reconnect) and
  `harbor/faults.sh` (`placement.sh --faults`) runs kill, drop, stall
  and stuck. It found a helm bug (a sideband closed under a live board
  was never dialled again) and a QEMU 10.2.4 abort on vfio-user
  hot-unplug, fixed by `harbor/qemu-patches/0001`. All four cases pass
  on reliant. _Requirements: 5.4_
