# Implementation Plan — harbor: the virt-on-virt prototype

## Status: 5/10 tasks complete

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
- [ ] 6. Topology file format; combined vs split placement.
  _Requirements: 4.1_
- [ ] 7. Multi-server network namespaces and the datacenter bridge.
  _Requirements: 4.2_
- [ ] 8. Phases 3–5 drivers (depend on helm, hull, oar tasks).
  _Requirements: 5.3, 5.4_
- [ ] 9. Self-hosted runner job for nested phases. _Requirements: 6.2_
- [ ] 10. Fault injection: kill board processes, drop sideband, stall
  resets. _Requirements: 5.4_
