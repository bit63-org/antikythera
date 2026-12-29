# SPDK overlay port

SPDK is not in the vcpkg registry. This overlay builds **v26.09** (commit
`0bbb7fe4dccfb31e8d446da8822360704949d1e9`) for the storage VM
(`.kiro/specs/storage-vm-nvme/`, task 3): the NVMe driver, bdev layer,
lvol, the NVMe-oF target with its TCP and vfio-user transports, and the
iSCSI target.

- **Fetch:** `vcpkg_from_git` pinned by commit, for SPDK and for the two
  submodules it needs, which `vcpkg_from_git` does not fetch: DPDK
  (`spdk/dpdk`, the commit v26.09 pins) and ISA-L. The pins are the
  `set(*_REF ...)` lines at the top of `portfile.cmake`.
- **libvfio-user:** not SPDK's submodule copy. SPDK is configured with
  `--with-vfio-user=` the libvfio-user overlay port's commit with that
  port's patches, so the storage VM's emulated controllers get the vsock
  transport and memory windows, and the host and the storage VM run the
  same library. SPDK does not install libvfio-user; consumers link it
  from that port (antikythera's `ak::spdk` does), hence the dependency.
- **Patch `0001`:** upstream SPDK commit `ee1fc13` ("libvfio-user: update
  to v0.8"), from SPDK master. v26.09 calls the pre-v0.8 interface;
  v0.8's `vfu_setup_device_dma()` takes a region limit, which SPDK sets
  to 64. SPDK master's submodule is exactly the libvfio-user port's
  commit. Drop it at the next SPDK release.
- **Patch `0002`:** upstream SPDK commit `f7e69c9`, which aligns the
  `dma_sg_t` array in vfio-user requests (misaligned under UBSan). Drop
  it at the next SPDK release.
- **Patch `0003`:** ours, not upstream's: leaves the `python` directory
  out of the top-level build. Nothing here uses SPDK's Python RPC
  client, and its install step runs `uv pip install`, which needs uv on
  the build host and would put a Python package in the prefix. Keep it
  across releases.
- **Patch `0004`:** ours, meant for upstream: a namespace whose bdev
  takes no writes is write protected. Identify Namespace reports
  `NSATTR.CWP`, and Write, Write Uncorrectable, Write Zeroes, Dataset
  Management and Copy fail with Namespace is Write Protected before
  reaching the bdev. The storage VM's read-only attachments are AK bdevs
  without writes (storage-vm-nvme Requirement 2.7).
- **Patch `0005`:** ours, meant for upstream: `spdk_nvmf_subsystem_opts`
  gains `fr`, the firmware revision Identify Controller and the Firmware
  Slot Information log page report (empty keeps SPDK's version). The
  storage VM reports the oar-blk release (Requirement 2.1).
- **Patch `0006`:** ours: `spdk/iscsi_target.h`, four calls that create
  and remove iSCSI portal groups and single-initiator, CHAP-only target
  nodes from C, taking the steps the iSCSI RPCs take (and wiping CHAP
  secrets on removal, which the RPC path does not). oar-blk creates one
  target node per volume attachment in-process; without it the target
  can only be configured over JSON-RPC.
- **Patch `0007`:** ours, not upstream: a vfio-user listener can serve
  the host relay over vsock (listen opts `vsock_port`, `doorbells`,
  `dma_windows`, `irq_notify_fd`, `irq_notify_controller`), and
  `spdk/nvmf_vfio_user.h` adds a callback run when a client attaches, so
  the storage VM adds the windows that client may map. It needs the
  libvfio-user overlay's patches 0003 to 0005. (`0006` is the iSCSI
  target's.)
- **Patch `0008`:** ours, not upstream: SPDK's virtio-blk over
  vfio-user endpoint (`vfu_tgt`, `vfu_device`) serves the host relay the
  same way: `spdk_vfu_endpoint_opts` (`vsock_port`, `bar4_file`,
  `dma_windows`, `irq_notify_fd`, `irq_notify_controller`) for
  `spdk_vfu_create_endpoint_ext`, an attach callback, a delete with a
  completion, a public `spdk/vfu_virtio_blk.h`, and `VIRTIO_BLK_F_RO`
  for a bdev without writes. BAR4 is then the function's doorbell file
  rather than a file of SPDK's. It also fixes BAR4 accesses a tenant can
  reach: an access over 4 bytes to the common configuration overflowed
  a 4-byte value, and one to the notification area or past BAR4
  asserted; both now fail with `EINVAL` (the storage-vm-nvme virtio-blk
  option). A device stopped on its own thread stops its ring poller at
  once, before the device is freed.
- **Patch `0009`:** ours, not upstream: a portal group made through
  `spdk/iscsi_target.h` can listen on more than one address
  (`spdk_iscsi_target_add_portal_group_hosts`), so the storage target
  answers guests on its IPv4 and IPv6 addresses (storage-vm-nvme task
  17) with one target node per attachment.
- **Options:** `configure-options.cmake`, shared with
  `.github/scripts/build-spdk.sh`. Everything that needs hardware or
  libraries the storage VM does not have is off (RDMA, FC, io_uring, Ceph,
  DAOS, OCF, xNVMe, crypto, FUSE, CUSE, ublk, vhost, virtio), and so are
  SPDK's apps, examples and tests.
- **Static only:** the shared DPDK libraries are removed, so linkers take
  the archives. `spdk_syslibs.pc` names ISA-L by its build-tree path; the
  portfile rewrites it to `-lisal`.
- **System packages:** SPDK's build still takes `libaio`, `libnuma`,
  `libuuid`, `nasm`, `python3-pyelftools` and `python3-tabulate` from
  the system (the registry has no libaio or libnuma port, and its
  `libuuid` port is the old standalone 1.0.3 release, which lacks the
  `uuid_generate_sha1` SPDK calls).
- **Policies:** one release build, so the mismatched debug/release
  check is off; `spdk/config.h` and `rte_build_config.h` record build
  paths as strings nothing reads at run time, so the absolute-path check
  is off too.

This is third-party content, so per the copyright-header rules the
portfile carries no antikythera copyright notice.

To bump SPDK, change the three `*_REF` lines together (DPDK and ISA-L to
the commits the new release's tree pins), set `version-string`, check
whether patches `0001`, `0002`, `0004` and `0005` are upstream, refresh `0003` and `0006` to `0009`, and re-run
`.github/scripts/build-spdk.sh` and `spdk_link_test`.
