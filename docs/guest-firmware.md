# Tenants' firmware and iSCSI boot

Cloud Hypervisor boots every tenant (a VM with a firmware payload, hull's
`--firmware`) with EDK2's Cloud Hypervisor platform, CloudHvX64, built by
`hull/guest-firmware/build.sh`. It replaced rust-hypervisor-firmware
0.5.0, which boots virtio-blk and NVMe disks but has no network stack, so
a guest could not boot from an iSCSI volume
(`.kiro/specs/storage-vm-nvme/` Requirement 14.4, task 17d;
`dpu-profiles` Requirement 7.1).

## The build

- EDK2 `edk2-stable202611`, cloned by tag and checked against its
  commit (`EDK2_COMMIT` in `harbor/lib.sh`), with its submodules.
- One patch, `hull/guest-firmware/patches/0001-*.patch`:
  - a library class `IScsiBootConfigLib` in NetworkPkg: one boot
    attempt's settings (target address, port, LUN, target and initiator
    names, CHAP, mutual CHAP). Its Null instance, NetworkPkg's default,
    offers none;
  - IScsiDxe asks it once, when it starts on its first NIC, and turns
    the answer into attempt 1 on that NIC (DHCP for the NIC's own
    address, the target as given), as if someone had typed it into the
    iSCSI setup form. Without an answer IScsiDxe is upstream's;
  - OvmfPkg's `IScsiBootConfigLibFwCfg` answers from the fw_cfg file
    `opt/org.bit63.antikythera/iscsi-boot`, which it parses strictly and
    wipes after use; OvmfPkg's network components give IScsiDxe that
    instance.
  - CloudHvX64 gains Hash2DxeCrypto, as OvmfPkgX64 has it. TcpDxe
    depends on the Hash2 service binding, so upstream CloudHvX64 never
    loads TCP and its IScsiDxe never binds to a NIC (PXE, over UDP,
    still runs, which hides it).
- CloudHvX64 RELEASE with GCC (`NETWORK_ISCSI_ENABLE` is already on in
  CloudHv) and `NETWORK_ISCSI_DEFAULT_ENABLE=TRUE`, so IScsiDxe starts
  without an `opt/org.tianocore/ISCSISupport` item. CloudHvX64 leaves
  that define unset, which reads as FALSE: IScsiDxe would then stay off,
  and its per-module PCD override made BaseTools size the PCD either
  way at random. The build is reproducible, and `build.sh` fails unless the
  firmware matches `FW_SHA256` in `harbor/lib.sh`: a patch change moves
  it, and the script prints the new value.

CHAP uses MD5 (EDK2 offers SHA-256 first and falls back; SPDK's target
supports MD5 only). EDK2's network drivers need an RNG, and CloudHvX64's
only one is VirtioRngDxe, so hull gives every firmware tenant a virtio-rng
device on /dev/urandom beside the fw_cfg file (`ch_config.cpp`).

## The settings file

`src/proto/iscsi_boot.hpp` defines it: magic `AKIB`, version 1, a flags
byte (bit 0 mutual CHAP), the target's port and IPv4 address, the LUN
structure, then six length-prefixed strings of 0x21-0x7E: target name,
initiator name, CHAP name, CHAP secret, reverse CHAP name and secret.

Cloud Hypervisor takes a fw_cfg item as a path at `vm.create` and opens
it at boot, so hull gives every firmware VM the item from the start:

1. `CREATE_VM`: hull writes an empty `iscsi-boot` in the VM's run
   directory (mode 0400, owned by the VM's UID) and names it in the
   payload's `fw_cfg_config` (nothing else through fw_cfg). This needs
   Cloud Hypervisor's `fw_cfg` feature, which hull's build
   (`hull/cloud-hypervisor/build.sh`) turns on; release hull images carry
   that build on every profile.
2. `ATTACH_VOLUME` with interface `iscsi` at a target function, as the
   created VM's first volume: hull records it as the boot volume and does
   not boot the VM (a kernel payload, or a VM that already has a volume,
   has none).
3. helm, having committed that attachment, sends the unsigned helm
   command `ISCSI_BOOT` (0x0065): VM ID, volume ID and the attachment's
   two CHAP secrets. hull writes the settings (the storage target
   169.254.169.252:3260, LUN 0, the volume's IQN, the VM's initiator name
   as its CHAP name, mutual CHAP as `ak-storage-target`), replacing the
   empty file, and boots the VM. For any other volume it answers
   `conflict` (a data volume: the guest reads its logins from instance
   metadata). A failed boot empties the file again; helm's retry boots it.
4. The firmware reads the file, logs in, and boots the disk; Linux
   reads the firmware's iBFT to log in again itself.

The VM's NIC must be attached before its iSCSI boot volume, since the
firmware uses it at boot. The file holds the guest's own secrets, which
it can read from instance metadata too.

## Checking it

`hull/guest-firmware/check.sh` boots a disk (an EFI system partition with
the UEFI shell and a startup script that prints `AK-ISCSI-BOOT-OK`) from
the storage VM's own iSCSI target: `ak-iscsi-boot-target` (a test tool
in a build with SPDK) serves the disk as LUN 0 with the names and mutual
CHAP of a VM's attachment, and writes the settings file with the encoder
hull uses. Two modes:

- QEMU (TCG, no root): OvmfPkgX64's build of the same IScsiDxe and
  settings reader (`build.sh --ovmf`), on QEMU's user network.
- `--ch DIR`: the patched Cloud Hypervisor and CloudHvX64 under
  `/dev/kvm`, through a tap with dnsmasq for DHCP, as hull boots
  tenants. Needs sudo.

```bash
hull/guest-firmware/build.sh --out /tmp/fw --ovmf
cmake --build build --target ak-iscsi-boot-target   # AK_VFIO_USER=ON with SPDK
hull/guest-firmware/check.sh --fw /tmp/fw --target build/tests/ak-iscsi-boot-target \
    --work /tmp/fw-check [--ch "$CH_AK_DIR"]
```

CI runs both in `.github/workflows/guest-firmware.yml` on a hosted VM.
