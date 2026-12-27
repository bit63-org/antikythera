# libvfio-user overlay port

libvfio-user is not in the vcpkg registry, so this overlay builds it from
upstream at tag `v0.8` (commit `37491ed9af828fc161238dacd82e83ea35a09f87`).

- **Fetch:** `vcpkg_from_git` pinned to the commit. The commit hash is the
  integrity check, so there is no archive SHA512 to maintain.
- **Build:** meson, with the pipe transport, debug logs and the flaky
  client/server test turned off.
- **cmocka:** upstream's `meson.build` requires it unconditionally, even
  though only its own unit tests use it.
- **pkg-config:** upstream installs no `libvfio-user.pc`, so the portfile
  writes one (skipped if upstream ever ships its own). On static triplets
  json-c and `-pthread` are public (`Requires:`/`Libs:`), because CMake's
  `pkg_check_modules(IMPORTED_TARGET)` ignores the `.private` fields.
- **Removed from the package:** sample binaries under `bin/`.
- **Patch `0001`:** DMA unmaps over an address range remove every region
  inside it, as the kernel's VFIO type1 does, instead of failing with
  ENOENT unless the range matches one region exactly. QEMU's intel-iommu
  sends such range unmaps once the guest enables its IOMMU; without the
  patch, stale regions make the next map of a reused IOVA fail and QEMU
  drops the device. It touches upstream's unit and Python tests too; drop
  it once upstream behaves the same.
- **Patch `0002`:** adds the ACS extended capability, which v0.8 cannot
  add (only DSN and Vendor-Specific). Linux puts every function of a
  multi-function endpoint without ACS into one IOMMU group, which hull
  refuses, so harbor's multi-function boards (harbor-virt-on-virt task 6)
  need it on every function. It is 8 bytes with no Egress Control Vector:
  the capability register is read-only, and only the control bits it
  advertises are writable. A function with no internal peer-to-peer path
  advertises none, which Linux reads as isolated. Drop it once upstream
  supports ACS.

- **Patch `0003`:** a vsock transport, `VFU_TRANS_VSOCK` (the path is
  the port to listen on). Same stream protocol as the Unix socket; vsock
  passes no file descriptors, so replies go without them. The storage VM
  (storage-vm-nvme task 3) serves its emulated NVMe controllers this way,
  behind hull's relay.
- **Patch `0004`:** memory windows. `vfu_setup_dma_windows()` makes a
  context accept only DMA maps that name a window it registered with
  `vfu_add_dma_window()` (flag `VFIO_USER_F_DMA_REGION_WINDOW`, then
  `struct vfio_user_dma_map_window`) and lie inside it, with no fd; the
  region points into the window's existing mapping, so nothing is
  `mmap`ed. The relay rewrites tenants' DMA maps into this form.
  `vfu_setup_device_dma()` and SPDK need nothing else.
- **Patch `0005`:** interrupts as notify records. With
  `vfu_setup_irq_notify(ctx, fd, controller)`, a `DEVICE_SET_IRQS`
  with `DATA_EVENTFD` and no fds carries one u32 notify slot per vector
  (the relay keeps the tenant's eventfds), and triggering such a vector
  writes `{u16 1, u16 0, u32 controller, u32 slot}` to `fd` for the
  relay to turn into an irqfd write. Without the call nothing changes.
- **Patch `0006`:** direct doorbells (storage-vm-nvme task 12).
  `vfu_setup_irq_direct(ctx, doorbells, count)` gives a notify-mode
  context one 4-byte register per vector, a slot of the hypervisor's
  notify device that the host wired to the tenant's eventfd. A notify
  slot with `VFU_IRQ_SLOT_DIRECT` (bit 31) set is signalled by a store
  of 1 to its vector's register after a full barrier; without one the
  bit is cleared and a frame goes as in 0005.
  antikythera's `tests/vfu_storage_test.cpp` covers patches 0003-0006,
  0005 end to end with the relay's session.

This is third-party content, so per the copyright-header rules the portfile
carries no antikythera copyright notice.

To bump the version, change `REF` and `version-string` together, reset
`port-version`, and check whether patch `0001` still applies or is still needed. The QEMU
vfio-user client and libvfio-user must speak the same protocol version, so
re-run the harbor phase 1 checks afterwards.
