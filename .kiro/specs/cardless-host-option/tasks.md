# Implementation Plan — A build option for cardless hosts

Build after antikythera #363 and #353 merge (design "Sequencing").

- [x] 1. antikythera Kconfig: root `Kconfig`, `cmake/Kconfig.cmake`,
  `scripts/kconfig/` (requirements, defaults reader), generated
  `ak/autoconf.hpp`, menuconfig/guiconfig/savedefconfig/kconfig-check
  targets, `configs/ci_full_defconfig`, docs in README and
  DEPENDENCIES.md (kconfiglib, optional). _Requirements: 1_
- [x] 2. antikythera option `AK_CARDLESS_HOSTS` (default n): move the
  gated sources into their area libraries and link them only when it
  is on; `#if` at the branch points; the refusals and `unsupported`
  answers; gate the tests, fuzz targets and image scripts.
  `cardless_off_test`. _Requirements: 2_
- [x] 3. antikythera CI: `ci_full_defconfig` on the existing legs,
  clang-tidy and fuzz; the `build (default config)` leg; harbor-kvm,
  storage-vm-cloud-hypervisor, vfio-user and hull-image on the
  defconfig; `harbor/kvm.sh` passes it. _Requirements: 4_
- [x] 4. kythira option `ANTIKYTHERA_CARDLESS_HOSTS` (default n,
  depends on METAL) in "Service Modules": gate metal's hosted trusts,
  service VM support and images, EC2's `host_power` relay to hull, and
  khold's service VM image; enrollment refusal with tests.
  _Requirements: 3_ (bit63-org/kythira#1424)
- [x] 5. kythira CI: on in `ci_full_defconfig`; new
  `ci_no_cardless_defconfig` with a module-off configure and the
  refusal test; `scripts/check-build-config.py` and the defconfig
  usage allow-list updated. _Requirements: 4_ (bit63-org/kythira#1424)
- [x] 6. `AK_HOST_STORAGE_VM` (antikythera) and
  `ANTIKYTHERA_HOST_STORAGE_VM` (kythira), default n: move the storage
  VM area under it, split its helm-side ends, the combination checks in
  hull-init, `configs/ci_storage_vm_only_defconfig` and its CI leg.
  Do it with tasks 2-5 if they are not built yet. _Requirements: 5, 4_
  - Built 2026-12-30 with storage-vm-nvme task 19. The helm-side ends
    are `GuestSidebands` (kvm, needs both options) and
    `HostPortSidebands` (bluefield2, storage VM option only). Checked
    locally in four trees: both options (265 tests), storage VM only
    (251), cardless only (256), and neither (241).
- [ ] 7. `AK_DIRECT_DRIVES` (antikythera) and `ANTIKYTHERA_DIRECT_DRIVES`
  (kythira), default n, with their refusals and CI coverage in
  `ci_full_defconfig`. _Requirements: 6, 4_
- [ ] 8. kythira EC2 acceptance policy: `accept_direct_drives` and
  `accept_host_storage_vm` (default false) in the EC2 profile and admin
  API, audited; storage modes from `hardware_identity`; refuse new
  servers, cordon servers in use; pinned false by the build options;
  unit tests. _Requirements: 7_

