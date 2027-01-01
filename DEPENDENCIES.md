# Dependencies

Everything antikythera needs to build, test and run harbor, in the format
kythira's `DEPENDENCIES.md` uses. Library dependencies come from vcpkg
manifest mode (`vcpkg.json`, pinned to kythira's `builtin-baseline`); the
build also works against system packages. See
`.kiro/specs/build-and-ci/`.

## Required

### C++ compiler
- **GCC 14+** or **Clang 19+**, each with **libstdc++ 14+**.
- **Why not Clang 18**: it reports `__cpp_concepts 201907`, and libstdc++
  only declares `std::expected` when `__cpp_concepts >= 202002`. Every
  parser here returns `std::expected`, so Clang 18 cannot compile the
  project. Configure fails with that reason.

### Build system
- **CMake 3.28+** and **Ninja**.
- C++20 module scanning is turned off, so `clang-scan-deps` is not needed.

### Python 3
- **Status**: Required to configure. `cmake/Kconfig.cmake` runs
  `scripts/kconfig/defaults.py` (standard library only) to read the
  Kconfig defaults when kconfiglib is not installed.
- **Installation**: `sudo apt-get install python3` (in every Ubuntu image).

### Boost.Test
- **Status**: Required when `AK_TESTS=ON` (the default).
- **Purpose**: unit test framework, matching kythira (one executable per
  test file, each with `BOOST_TEST_MODULE`).
- **Minimum version**: 1.89 from vcpkg (`boost-test`). System Boost 1.83
  (Ubuntu 24.04) also works; `tests/CMakeLists.txt` adds
  `BOOST_TEST_DYN_LINK` when it finds a shared library.
- **Installation**: `vcpkg install`, or `sudo apt-get install libboost-test-dev`.

### OpenSSL
- **Status**: Required. `ak_tls` links `OpenSSL::SSL` for the mutually
  authenticated TLS 1.3 ControllerLink, and `ak_helm` for TLS 1.2+ to the
  server's BMC (Redfish host power on DPU profiles). `ak_hull` links `OpenSSL::Crypto`
  for command signature verification, `ak_helm` for the key store (AES-256-GCM
  key wrapping, `RAND_bytes`, `OPENSSL_cleanse`), HPKE for network volume
  keys (X25519, HMAC-SHA256, AES-256-GCM; built from these primitives
  because `OSSL_HPKE` needs OpenSSL 3.2) and the VTEP WireGuard key
  pairs (X25519 generation), `ak_oar_blk` for AES-256-XTS volume
  encryption, `ak_objstore` for image and chunk digests (and
  `ak-image-pack` for encrypting images and wiping the image key),
  `ak_objstore_s3` (`OpenSSL::SSL`) for TLS to object stores and SigV4
  HMAC-SHA256 and payload hashes, and
  `ak_oar_net` for the WireGuard underlay (X25519, ChaCha20-Poly1305,
  BLAKE2s). CI uses
  Ubuntu 24.04's OpenSSL 3.0 (`libssl-dev`), so 3.0 is the configure
  floor.
- **Purpose**: TLS 1.3 with mutual authentication (controller link),
  Ed25519 command signatures, AES-256-GCM key wrapping in
  the helm key store, AES-256-XTS for oar-blk, WireGuard's primitives for
  oar-net, `OPENSSL_cleanse` for key zeroization.
- **Minimum version**: 3.6.5, taken from the `microsoft/vcpkg` git
  registry in `vcpkg-configuration.json` (the same pin kythira uses for
  its crash fixes), leaving every other port on the baseline.

## Optional

### libvfio-user — harbor device servers
- **Status**: Optional. Enabled by the `vfio-user` vcpkg feature
  (`vcpkg install --x-feature=vfio-user`). Linux only.
- **Purpose**: the vfio-user server library behind `ak-testdev` and,
  `ak-oar-net` (the shared `VirtioBinding` transport), and later helm's mailbox and oar-blk.
  Real boards use Linux `pci-epf` instead.
- **Version**: v0.8, commit `37491ed9af828fc161238dacd82e83ea35a09f87`,
  from the overlay port in `vcpkg-overlays/libvfio-user/` (it is not in
  the vcpkg registry), with five local patches (each described in the
  port's `README.md`): DMA range unmaps behave as in VFIO type1, which
  QEMU's intel-iommu needs; the ACS extended capability; and, for the
  storage VM (storage-vm-nvme tasks 3 and 4), a vsock transport, memory
  window DMA, and interrupts as notify records. A library without the
  last three still builds the device servers; CMake reports
  `AK_HAS_VFU_WINDOWS` (or `AK_HAS_VFU_NOTIFY`) off and skips
  `vfu_storage_test` (or its notify cases).
  CI builds it the same way, without vcpkg, in `.github/workflows/vfio-user.yml`
  (`.github/scripts/build-libvfio-user.sh`). Pulls in `json-c`, plus `cmocka`, which upstream's
  meson build requires unconditionally. The BlueField-2 card links it
  too (its ak-oar-net and ak-oar-blk): `build-libvfio-user.sh --cross
  aarch64` cross-builds the same commit and patches against the arm64
  json-c and cmocka of `.github/scripts/arm64-multiarch.sh`, for the
  arm64 CI job and the release's card image (`release/build-images.sh`).
- **Notes**: detected through `libvfio-user.pc`. Upstream v0.8 installs no
  `.pc` file, so the overlay port generates one (json-c under `Requires:`,
  since the library is static); a plain upstream `meson install` is found by
  a `find_path`/`find_library` fallback instead. `AK_VFIO_USER` (`AUTO`,
  `ON`, `OFF`) controls a missing library: under `AUTO`, the default, the
  device servers are skipped with a warning and `AK_HAS_LIBVFIO_USER` is
  `OFF`, unless the vcpkg `vfio-user` feature is installed, in which case
  configure fails. C++ code includes it
  only through `src/oar/vfu/libvfio_user.hpp`, which maps the headers' C11
  `_Static_assert` to `static_assert` for the include.

### SPDK — the storage VM
- **Status**: Optional, QUIET. Enabled by the `spdk` vcpkg feature
  (`vcpkg install --x-feature=spdk`), or built without vcpkg by
  `.github/scripts/build-spdk.sh PREFIX`. Linux x64, and Linux arm64
  cross-built by `build-spdk.sh PREFIX --cross aarch64` for the
  BlueField-2 card's storage target (dpu-profiles task 8; the vcpkg port
  is x64 only). `AK_HAS_SPDK`
  is ON when CMake finds `spdk_nvmf.pc`, `spdk_env_dpdk.pc`,
  `spdk_event.pc`, `spdk_event_bdev.pc`, `spdk_event_nvmf.pc` and
  `spdk_syslibs.pc` (put the prefix's `lib/pkgconfig` on
  `PKG_CONFIG_PATH`) and libvfio-user has the storage VM's patches
  (`AK_HAS_VFU_WINDOWS`). Otherwise nothing that needs it is built.
- **Purpose**: the storage VM (`.kiro/specs/storage-vm-nvme/`): SPDK's
  NVMe driver, bdev layer and lvol, its NVMe-oF target over vfio-user
  (the emulated controllers) and TCP, and its iSCSI target.
- **Version**: **v26.09** (`0bbb7fe4dccfb31e8d446da8822360704949d1e9`),
  from the overlay port in `vcpkg-overlays/spdk/`, with its DPDK and
  ISA-L submodule commits, with two upstream SPDK commits from master
  that move it to libvfio-user v0.8, and with a patch of ours that
  write-protects a namespace whose bdev takes no writes (read-only
  attachments). It builds against the libvfio-user
  port's commit and patches, not its own submodule copy. Static.
  Built for `-march=x86-64-v2` (SPDK's and DPDK's default is `native`):
  the storage VM image is one file for every server of a release, and a
  native build on a host with AVX-512 dies with SIGILL elsewhere. The
  arm64 cross build is for `-march=armv8-a` with DPDK's `generic`
  platform, through a meson cross file for `aarch64-linux-gnu-gcc-14`
  that the script puts in place of SPDK's refusal to cross-build DPDK
  and hands libvfio-user's sub-build too; ISA-L gets the host triplet.
  The CMake toolchain file names `aarch64-linux-gnu-pkg-config`, which
  Ubuntu doesn't ship, so configure that tree with
  `-DPKG_CONFIG_EXECUTABLE=/usr/bin/pkg-config` (the arm64 workflow's
  storage target job).
- **Prerequisites**: `nasm`, `python3-pyelftools`, `python3-tabulate`,
  `libaio-dev`, `libnuma-dev`, `uuid-dev`, `autoconf`, `automake`,
  `libtool`, plus what libvfio-user needs. libuuid comes from the
  system (`uuid-dev`, util-linux), not vcpkg: vcpkg's `libuuid` port is
  the old standalone 1.0.3 release, which lacks `uuid_generate_sha1`.
  The arm64 build needs the `:arm64` headers of libaio, libnuma, uuid,
  openssl, json-c and cmocka (`.github/scripts/arm64-multiarch.sh`). About 75 seconds on four
  cores (DPDK is built with only what SPDK uses).
- **Notes**: `ak::spdk` links SPDK's and DPDK's archives whole, because
  their transports, bdev modules and drivers register from constructors,
  then libvfio-user (from `ak_libvfio_user`, since SPDK installs no copy)
  and the system libraries. The event framework and its bdev and nvmf
  subsystems are in it too (the storage VM's agent runs as an SPDK app,
  and its controllers are NVMe-oF target subsystems).
  `spdk_bdev` brings every bdev module the port builds and the
  blobstore. `tests/spdk_link_test.cpp` checks that the vfio-user and
  TCP transports are registered; `tests/ak_bdev_test.cpp` and
  `tests/lvol_backend_test.cpp` run the AK bdev and the local volume
  store in an SPDK app with no hugepages or PCI (1 GiB of anonymous
  memory, no root; malloc bdevs stand in for drives), and
  `tests/drive_admin_test.cpp` sends drive admin commands (Identify,
  SMART, Sanitize) to an NVMe/TCP loopback drive: the test's own NVMe-oF
  target over a malloc bdev, with SPDK's NVMe driver attached to it. CI runs them in
  `.github/workflows/vfio-user.yml`.

### libbpf — AF_XDP ports
- **Status**: Optional, QUIET, from the system for now (Ubuntu's
  `libbpf-dev`, which CI installs). Linux only. `AK_XDP=OFF` skips the
  search. The vcpkg registry has no libbpf port, and an overlay port
  needs libelf and zlib beside it; it is a follow-up (an `xdp` feature
  backed by `vcpkg-overlays/libbpf/`), not done yet.
- **Purpose**: loads and attaches the XDP program of the edge role's
  AF_XDP outside port (`src/oar/net/xdp.*`, vpc-internet-gateways task
  16) and creates its maps. The program itself is assembled in C++, so
  the build needs no BPF compiler, and the AF_XDP rings are driven from
  the kernel UAPI (`linux/if_xdp.h`); libxdp is not used (its xsk helpers
  wrap the same UAPI, and vcpkg has no port for it).
- **Version**: 1.0 or later (`bpf_prog_load`, `bpf_xdp_attach`); CI and
  the measurements use Ubuntu 24.04's 1.3.0.
- **Notes**: detected through `libbpf.pc` (pkg-config). When found,
  `AK_HAS_XDP` is 1 and `XdpPort` works; otherwise `oar/net/xdp.cpp`
  builds stubs that refuse and the edge role's `io auto` falls back to
  AF_PACKET. At run time AF_XDP needs CAP_NET_ADMIN, CAP_BPF (or
  CAP_SYS_ADMIN) and CAP_NET_RAW, and a kernel with
  `CONFIG_XDP_SOCKETS`.

### DPDK — poll-mode uplink
- **Status**: Optional, QUIET. Linux only. Found through `libdpdk.pc`
  (pkg-config): Ubuntu's `libdpdk-dev` (which the main CI build
  installs) or the vcpkg `dpdk` feature (the registry's `dpdk` port).
  `AK_DPDK=OFF` skips the search.
- **Purpose**: `VfioPmdUplink` (`src/oar/net/vfio_pmd_uplink.*`,
  helm-kvm-guests task 8c), oar-net's uplink on a kvm host whose NIC has
  a DPDK poll-mode driver that runs on vfio-pci alone (Intel X710/E810,
  ixgbe): `ak-oar-net --uplink dpdk:BDF`.
- **Version**: 22.11 or later (LTS); CI and the tests use Ubuntu 24.04's
  23.11.
- **Notes**: DPDK's flags (`-march=corei7`, a forced `rte_config.h`
  include) apply only to the one source that includes it, built as an
  object library of its own, so the rest of oar-net keeps the default
  target. Without DPDK, `AK_HAS_DPDK` is 0 and every call refuses. The
  test runs on the `net_ring` virtual device with `--no-huge`, so it
  needs no NIC, hugepages or root. In production the EAL runs with
  `--in-memory` and needs hugepages and the NIC bound to vfio-pci. The
  storage VM's SPDK carries its own DPDK; the two are not linked
  together.

### libzstd — ak-image-sign's compressed service VM roots
- **Status**: Optional, QUIET. Found through zstd's CMake package (the
  vcpkg `zstd` feature, or Ubuntu's `libzstd-dev`), or `libzstd.pc`
  (pkg-config). `AK_ZSTD=OFF` skips the search.
- **Purpose**: kythira's service VM images are a vmlinux whose built-in
  root is a zstd-compressed newc cpio
  (`CONFIG_INITRAMFS_COMPRESSION_ZSTD`). `ak-image-sign` inflates each
  zstd frame in the image that is a newc archive to read
  `/etc/kythira/service-vm` and check it names the service the
  descriptor claims (kythira image-release-pipeline task 5).
- **Version**: 1.4 or later (`ZSTD_decompressStream`); CI and the tests
  use Ubuntu 24.04's 1.5.5.
- **Notes**: linked only into `ak_image_sign`, a library of its own, so
  hull's host binaries never carry a decompressor. Inflation stops at
  512 MiB (`root_too_large`), and a frame that does not start with a
  newc header is dropped after its first block. Without libzstd,
  `AK_HAS_ZSTD` is 0 and a service VM image whose marker is not in its
  plain bytes but which holds a zstd frame is refused (`no_zstd`), never
  passed unchecked. The release pipeline must build ak-image-sign with
  it.

### ipmitool — BMC power fallback
- **Status**: Optional, runtime only, on the DPU card that runs helm.
  `IpmiPower` (`src/helm/host_power.hpp`, dpu-profiles task 4) runs it
  for BMCs without Redfish; Redfish needs nothing beyond OpenSSL.
- **Purpose**: IPMI 2.0 lanplus `chassis power` and `chassis bootdev`.
  The password is passed in `IPMI_PASSWORD` (`ipmitool -E`), never on the
  command line. Any 1.8.x release works; nothing links against it.

### Card image tools — BlueField card image
- **Status**: Optional, needed only to build the card image
  (`card/build-image.sh`, bluefield2-control-card task 5); not a build
  dependency of the C++ tree. Ubuntu 24.04 packages:
  - `erofs-utils` (`mkfs.erofs`, 1.7 or later) and `cryptsetup-bin`
    (`veritysetup`) for the root and its dm-verity tree; the arm64 CI
    job installs both and builds the root (`--root-only`);
  - `systemd-ukify` with `systemd-boot-efi` (the x86_64 EFI stub) or
    `systemd-boot-efi:arm64` (the aarch64 one, `linuxaa64.efi.stub`),
    and `sbsigntool` (`sbsign`) for the signed UKIs;
  - `busybox-static` for the debug image's shell (`--debug`), built for
    the image's architecture;
  - `gdisk` and `qemu-system-x86` for `card/boot-smoke.sh` and
    `card/install-smoke.sh`;
  - `dosfstools` (`mkfs.fat`, built for the card's architecture and
    copied into the installer) and `cpio` for the factory installer
    (`card/build-installer.sh`, task 7).
- The kernel is the card variant of `harbor/kernel/build.sh` (see "hull
  kernel source"); an arm64 build needs `gcc-aarch64-linux-gnu`.
- harbor's bluefield2 mode (`harbor/bluefield2.sh`, task 10) also needs
  `ovmf` (and `qemu-efi-aarch64` with `qemu-system-arm` for an arm64
  card), `python3-virt-firmware` (`virt-fw-vars`, to enroll the Secure
  Boot keys) and `mtools` (the installer's boot media). `openssl` makes
  the throwaway keys.

### hull image tools — the host UKI
- **Status**: Optional, needed only to build and boot-test hull's host
  image (`hull/build-image.sh`, `hull/boot-smoke.sh`, hull task 10); not
  a build dependency of the C++ tree. Ubuntu 24.04 packages:
  - `systemd-ukify` with `systemd-boot-efi` (the x86_64 EFI stub,
    systemd 255) and `sbsigntool` (`sbsign`) for the signed UKI; `zstd`
    for the initramfs. `hull/pcr11.py` follows the stub's PCR 11 order
    of v255; a newer stub that measures another section changes it, and
    `hull/boot-smoke.sh` is what notices;
  - `qemu-system-x86`, `ovmf` (`OVMF_CODE_4M.secboot.fd`), `swtpm` and
    `swtpm-tools`, `python3-virt-firmware` (`virt-fw-vars`, to enroll
    test keys), `dosfstools` and `mtools` (the ESP) for the boot test;
  - Cloud Hypervisor's static binary goes into the image, checked
    against the v54.0 pin below.
- The kernel is the hull (or hull-packet) variant of
  `harbor/kernel/build.sh --build` (see "hull kernel source").
- A kvm host's installer (`hull/build-installer.sh`,
  `hull/install-smoke.sh`, helm-kvm-guests task 10c) also needs `cpio`,
  `e2fsprogs` (`mke2fs`, staged into the installer) and `gdisk`
  (`sgdisk`, to read the written table back), and the host-installer
  kernel variant.
- A kvm host's helm guest image (`hull/build-helm-guest.sh`,
  `hull/helm-guest-smoke.sh`, helm-kvm-guests task 12) needs the
  helm-guest kernel variant and the same QEMU; nothing new.
- The storage VM image (`hull/build-storage-vm.sh`,
  `hull/storage-vm-smoke.sh`, storage-vm-nvme task 6) needs the
  storage-vm kernel variant, a build tree with SPDK (`ak-storage-vm`;
  see "SPDK") and the same QEMU, whose emulated NVMe drive SPDK's own
  driver takes in the smoke; nothing new.
- A release build of every image (`release/build-images.sh`, kythira's
  image-release-pipeline task 1, `docs/release-images.md`) needs all of
  the above, the card image tools and an arm64 cross toolchain with the
  arm64 multiarch libraries, kconfiglib, and the packages listed in
  `release/packages.txt`. It downloads nothing by URL at present
  (`release/pins` is empty), and builds SPDK, libvfio-user, the tenants'
  firmware (see "EDK2") and the patched Cloud Hypervisor from their
  pinned commits and patches, as CI does.

### NVIDIA virtio-net controller — vendored into the card image
- **Status**: not yet vendored. `card/vendor.manifest` lists vendored
  files by SHA-256, source name and destination; it is empty until
  bluefield2-control-card task 13 picks the newest BFB release with
  BlueField-2 virtio-net emulation and checks that its licence allows
  shipping the controller in our image (design, open question 4). If it
  does not, dpu-profiles' VF fallback becomes the default and nothing
  is vendored.
- **Purpose**: emulates the guests' virtio-net functions on the card.
  Never built here and never committed: the files come from the BFB,
  are given to `card/build-image.sh --vendor-dir`, and are refused on a
  digest mismatch.

### Python 3 and the openssl CLI — harbor's Redfish case
- **Status**: Optional, test only. `redfish_harbor` (ctest) runs
  `harbor/redfish_mock.py` (standard library only) as the BMC and makes
  its certificates with `openssl`; it is skipped when either is missing.

## Development tools

### clang-format
- **Version**: 22.1.5, from PyPI (`pip install clang-format==22.1.5`),
  the version kythira pins and generated `.clang-format` with.

### clang-tidy
- **Version**: 19. clang-tidy 18 cannot parse code that uses libstdc++'s
  `std::expected`, for the same reason Clang 18 cannot compile it.
  Kythira's `.clang-tidy` is used unchanged.

### kconfiglib
- **Status**: Optional. Needed to apply a `.config` or defconfig
  (`-DAK_KCONFIG=`, `build/.config`) and for the `menuconfig`,
  `guiconfig`, `savedefconfig` and `kconfig-check` targets. Without it a
  configure uses the Kconfig defaults, and naming a config file is a
  configure error rather than a silent fall-back.
- **Version**: 14.1.0, pinned in `scripts/kconfig/requirements.txt` (the
  version kythira pins).
- **Installation**: `pip install -r scripts/kconfig/requirements.txt`
  (CI installs it in a venv, since the runner's Python is externally
  managed).

### libFuzzer
- **Status**: Optional, `AK_FUZZ=ON`. Ships with Clang; requires a Clang
  build.

### ccache / sccache
- **Status**: Optional accelerants, selected by `AK_COMPILER_LAUNCHER`
  (see `cmake/CompilerLauncher.cmake`). CI uses sccache: on the
  self-hosted runner against the kythira-cache cluster, on GitHub-hosted
  runners against kythira's shared OCI bucket with antikythera's own keys
  (`.github/actions/oci-build-cache`, sccache 0.17.0 pinned by checksum).
  A missing cache never fails a build.

## Claude Code cloud sessions

Cloud containers run Ubuntu 24.04, whose default GCC 13 is too old.
`.claude/hooks/session-start.sh` runs at session start (only when
`CLAUDE_CODE_REMOTE=true`) and installs from the Ubuntu archive: GCC 14,
Clang 19 with clang-tidy 19 and the libFuzzer runtime, CMake, Ninja,
Boost.Test 1.83, OpenSSL and shellcheck, plus clang-format 22.1.5 from
PyPI. It exports `CC=gcc-14`, `CXX=g++-14` and `CMAKE_GENERATOR=Ninja`,
so `cmake -S . -B build && cmake --build build && ctest --test-dir build`
works with no vcpkg step. Packages already present are skipped, so a warm
container starts in well under a second.

## harbor (virt-on-virt prototype)

Needed only on the workstation that runs harbor; none of these are build
dependencies. `harbor/check-host.sh` checks them all.

### KVM with nested virtualization
- `/dev/kvm` readable and writable, and `kvm_intel` or `kvm_amd` loaded
  with `nested=1`.

### QEMU
- **Version**: 10.1 or newer, with the `vfio-user-pci` device. The client
  is built by default on Linux; distribution packages may still be older.
- **Pinned build**: `harbor/deps.sh` builds QEMU **10.2.4** (SHA-256
  `821b545b92f165e57dddccac5077d76d4d436a226595b8813ad59306bbfd0746`)
  into `harbor/.prefix/` without touching the system.
- **Build prerequisites** (Ubuntu): `ninja-build`, `meson`, `pkg-config`,
  `libglib2.0-dev`, `libpixman-1-dev`, `libslirp-dev`, `python3-venv`,
  `flex`, `bison`.

### L1 guest image
- **Ubuntu 24.04 server cloud image (amd64)**, verified against the
  release's `SHA256SUMS` when downloaded by `harbor/deps.sh`.
- **cloud-image-utils** (`cloud-localds`) to build the cloud-init seed.
- **OpenSSH client** to reach L1 during phases 1 to 5 (the strict hull
  image of phase 6 has no network stack).

### Cloud Hypervisor (phase 2 on)
- **Version**: **v54.0**, the upstream static release binaries
  `cloud-hypervisor-static` (SHA-256
  `4f4f98a3d661a40f3e5272627cc895a1b2e525f2f6bedf5f895f9cd21ba5c65b`) and
  `ch-remote-static` (SHA-256
  `acd5be240d5c73373effbe818908fc03e313ec8486237904bff11d93b71b1c83`), the
  digests GitHub publishes for the release assets. `harbor/deps.sh ch`
  downloads and verifies them into `harbor/.prefix/`; `phase2.sh` copies
  them into L1, which runs the L2 guests with them. Static, so they need
  nothing from L1's userspace.
- **In L1**: the cloud-init seed installs `busybox-static`, `cpio` and
  `zstd`, which `harbor/l1/l2-image.sh` uses to build the L2 initramfs
  from L1's own kernel and modules.

### Cloud Hypervisor for the storage VM
- **Status**: needed only to build and check the storage VM's VMM
  (`.kiro/specs/storage-vm-nvme/` task 2); not a build dependency of the
  C++ tree. See `docs/storage-vm-cloud-hypervisor.md`.
- **Version**: **v54.0** from its release source archive
  `cloud-hypervisor-v54.0.tar.xz` (SHA-256
  `72681ec9c85fe7a456f21eb9e716c690ff1e16a154e396fb8d0cc42e89b3db7f`,
  every crate vendored, so the build is offline), with the patches in
  `hull/cloud-hypervisor/patches/` and the `ivshmem` and `fw_cfg` cargo
  features, which the upstream release binaries leave out. `fw_cfg`
  carries an iSCSI boot volume's settings to the tenant's firmware
  (storage-vm-nvme task 17d), so release hull images carry this build on
  every profile, not only those with storage VMs.
- **Why patched**: v54.0's ivshmem device is one per VM and cold-plug
  only, and passed-through devices cannot DMA into it. The patches allow
  several, add and remove them at runtime, and map them into the VFIO
  container; both are meant for upstream.
- **Prerequisites**: `rustup` (`build.sh` installs Rust **1.89.0** and the
  `x86_64-unknown-linux-musl` target, the release's own), `musl-tools`, `binutils`,
  `curl`, `xz`, `patch`. The output is pinned by `CH_AK_BIN_SHA256` and
  `CH_AK_REMOTE_SHA256` in `harbor/lib.sh` (built on Ubuntu 24.04).
- **Check**: `hull/cloud-hypervisor/window-check.sh` needs `/dev/kvm`,
  `busybox-static`, `cpio`, `zstd` (to unpack Ubuntu's kernel) and Python
  3. CI runs both in `.github/workflows/storage-vm-cloud-hypervisor.yml`.

### EDK2 — the tenants' firmware
- **Status**: needed only to build the firmware hull images carry
  (`hull/guest-firmware/build.sh`, storage-vm-nvme task 17d); not a build
  dependency of the C++ tree. See `docs/guest-firmware.md`.
- **Version**: **edk2-stable202611** (commit
  `556dcfb466e9f05affeaff881d738807f8156d3c`, checked after the clone)
  with its submodules, BSD-2-Clause-Patent, and the patch in
  `hull/guest-firmware/patches/`: IScsiDxe takes one boot attempt from a
  platform library, which OvmfPkg's fw_cfg instance reads from the file
  hull writes. The build is CloudHvX64 RELEASE with
  `NETWORK_ISCSI_DEFAULT_ENABLE=TRUE` (IScsiDxe on without a fw_cfg
  switch), reproducible, and held to
  `FW_SHA256` in `harbor/lib.sh` (Ubuntu 24.04: gcc 13, nasm 2.16).
  It replaces rust-hypervisor-firmware 0.5.0, which has no iSCSI
  initiator.
- **Prerequisites**: `git`, `build-essential`, `nasm`, `acpica-tools`
  (`iasl`), `uuid-dev`, Python 3.
- **Check**: `hull/guest-firmware/check.sh` boots a disk from the
  storage VM's own iSCSI target (`ak-iscsi-boot-target`, a build with
  SPDK) with `gdisk`, `dosfstools` and `mtools` for the disk, and either
  QEMU (`qemu-system-x86`, TCG, the OvmfPkgX64 build of the same code) or
  the patched Cloud Hypervisor under `/dev/kvm` with `dnsmasq`, `iproute2`
  and sudo. CI runs both in `.github/workflows/guest-firmware.yml`.

### kythira's service VM images — harbor's kvm service VM case
- **Status**: needed only by `harbor/kvm.sh build --service-vms`
  (hull-host-agent task 12f, the `service-vms` job of
  `.github/workflows/harbor-kvm.yml`); not a build dependency.
- **What**: a kythira checkout (its `services/metal/images/uki/build.sh`,
  kernel config and image init source) and its `khold_node` and
  `s3_gateway_node`, which need kythira's vcpkg tree, so they come from
  the `service-vm-nodes` artifact of a kythira Metal Module run (kept 30
  days from main). The job takes the newest successful main run, or the
  one `KYTHIRA_METAL_RUN` names, and checks kythira out at that run's
  commit (or at `KYTHIRA_REF`, while both sides are in review), so the
  init, the script and the nodes match.
- **Prerequisites**: `g++-14` (the init is C++23), `libboost-json-dev`,
  `liblzma-dev` and the hull kernel source below (each image is a kernel
  with its root built in).

### hull kernel source
- **Status**: needed only to resolve or build the hull kernel
  (`harbor/kernel/build.sh`); not a build dependency of the C++ tree.
- **Version**: any tree from **6.8** on. CI and cloud threads use
  Ubuntu 24.04's `linux-source-6.8.0` package (signed by the archive);
  the kernel version the UKI pins is chosen with hull task 10.
- **Prerequisites**: `flex`, `bison` and `bc` to resolve the config; a
  full build (`--build`) also needs `libelf-dev` and `libssl-dev`.
- **Python 3** runs `harbor/kernel/check-config.py` and its test
  (`tests/kernel_config_test.py`, skipped by CTest without Python).
