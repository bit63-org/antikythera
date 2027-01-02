# hull's host image

hull boots from one signed Unified Kernel Image (UKI): the strict
kernel, an initramfs that is the host's whole read-only root, and the
kernel command line, checked by UEFI Secure Boot and measured into the
TPM ([hull Requirement 1](../.kiro/specs/hull-host-agent/requirements.md),
task 10). This page covers how to build it, what gets measured, and how
the boot is tested.

## Building

```bash
# The strict kernel (harbor/kernel/README.md).
harbor/kernel/build.sh --src ~/src/linux --variant hull --build
# hull-init and hull-agent.
cmake -S . -B build -G Ninja -DCMAKE_CXX_COMPILER=g++-14 -DCMAKE_BUILD_TYPE=Release
cmake --build build --target hull-init hull-agent
# Cloud Hypervisor v54.0 with hull's patches and fw_cfg, and the tenants'
# firmware (EDK2 with the iSCSI boot patch), each checked against its
# pinned digest.
hull/cloud-hypervisor/build.sh
hull/guest-firmware/build.sh

hull/build-image.sh --bin-dir build/src \
    --kernel harbor/.run/kernel/hull/arch/x86/boot/bzImage \
    --hull-conf hull.conf --guest-firmware "$FW_DIR/guest-firmware" \
    --cloud-hypervisor "$CH_AK_DIR/cloud-hypervisor" \
    --key db.key --cert db.crt \
    --cmdline-extra "hugepages=64 isolcpus=4-63 nohz_full=4-63" \
    --out out/
```

`out/` then holds:

| File | What it is |
|---|---|
| `hull.efi` | the signed UKI, the only file the server's ESP needs |
| `initramfs.cpio.zst` | the root inside it: `/init` (hull-init), hull-agent, Cloud Hypervisor, the guest firmware, `/etc/hull/hull.conf` and their shared libraries |
| `cmdline` | the command line inside it |
| `pcr11` | the PCR 11 value the boot will leave in the TPM |
| `SHA256SUMS` | digests of the four |

The command line always carries `intel_iommu=on iommu.strict=1
pci=noats hugepagesz=1G` (Requirement 2.4) and ends with the agent's
arguments (`-- --firmware /usr/lib/hull/guest-firmware`: the kernel
gives what follows its `--` to hull-init, which passes `--firmware` on
to the agent; the kernel stops at a second `--`, so nothing after one
would reach hull-init). `--vmm-stderr`, for test images, adds the agent
option of that name the same way, so the VMMs' errors reach the
console, and on a kvm host each helm guest's serial console too. `--cmdline-extra` adds what depends on the machine:
the 1 GiB page count, the isolated guest cores and, for a host whose
`hull.conf` says `server-id cmdline`, `hull.server_id=`. Under Secure
Boot the stub ignores any command line from the boot loader, so this is
all of it. A release image (`--release`, one image for every model)
takes none of these: its model profile's `hugepages` and `guest-cpus`
lines have hull-init reserve the pages and keep its own work off the
guest cores at runtime (`.kiro/specs/host-model-profiles/` Requirement
7), and the frame gives the server ID.

Kernel lockdown in confidentiality mode and the TPM drivers are built
into the kernel (`harbor/kernel/hull.config`), so no command line can
turn either off. The build fails if a shell, sshd or package manager
ends up in the root (Requirement 1.4).

The same inputs give the same initramfs and the same unsigned UKI, so
the same PCR 11; only the signature differs between two builds, because
sbsign's PKCS#7 carries a signing time.

## The hull-storage variant

A BlueField-2 server whose oar-blk runs in storage VMs on the host
(`card_placement` kind `host_storage`, [storage-vm-nvme Requirement
19](../.kiro/specs/storage-vm-nvme/requirements.md)) boots hull over
UEFI HTTP Boot from the card. HTTP Boot fetches one file, and hull has
no network stack to fetch a second, so the storage VM image goes inside
hull's UKI:

```bash
hull/build-storage-vm.sh ... --out sv/   # then sign the descriptor (ak-image-sign)
hull/build-image.sh --bin-dir build/src \
    --kernel harbor/.run/kernel/hull-packet/arch/x86/boot/bzImage \
    --guest-firmware "$FW_DIR/guest-firmware" --cloud-hypervisor "$CH_AK_DIR/cloud-hypervisor" \
    --storage-vm sv/storage-vm.raw --storage-vm-descriptor sv/storage-vm.raw.akhi.raw \
    --key db.key --cert db.crt --out out-storage/
```

The image and its signed descriptor land in the initramfs at
`/.extra/sysext/storage-vm.raw` and `storage-vm.raw.akhi.raw`, the path
`storage-vm` lines use by default (on a `kvm` host systemd-stub puts
them there from the ESP instead). They are measured into PCR 11 with the
rest of the UKI, hull-init matches the image against its descriptor at
boot, and hull-agent checks the descriptor's signature before a storage
VM boots. The output is `hull-storage.efi`, and its os-release carries
`VARIANT_ID=storage`. The build needs the patched Cloud Hypervisor and
`ak-storage-relay`, as any image with storage VMs does. The tree needs
`AK_HOST_STORAGE_VM`, or hull-init refuses the `storage-vm` lines.

It is released and updated as a hull image (kind `hull`), on a second
release line beside plain `hull.efi`, so a storage VM update is a hull
update and a host reboot. There is no installer: the card serves the
image over HTTP Boot, as it serves plain hull on a BlueField-2.

## Releases

A fleet's released hull images are not built by hand with this script.
kythira's image release pipeline (`doc/releasing-images.md` and
`.kiro/specs/image-release-pipeline/` there) builds them unsigned from
the commit kythira's `releases/antikythera.ref` pins, twice on two
machines, signs them through AWS KMS once Clark approves the run, packs
them with `ak-image-pack` and signs their descriptors with
`ak-image-sign`, and publishes them to the fleet's store. The keys this
section describes are that pipeline's db key.

## Secure Boot keys

The image is signed with a db key: `--key`/`--cert`, any RSA-2048
certificate the server's firmware has in its db. A fleet uses its own
PK, KEK and db rather than the Microsoft keys, so that nothing signed by
someone else (a distribution's shim, another vendor's boot loader) boots
on a hull server. The keys are enrolled once per server, through the
BMC or the firmware's setup mode; that step belongs to
kythira's metal-host-lifecycle module and is not done by this script.

## What is measured

| PCR | Extended by | With |
|---|---|---|
| 4 | firmware | the UKI's PE image hash |
| 7 | firmware | Secure Boot state and the db entry that verified the UKI |
| 11 | systemd's EFI stub | each UKI section: `.linux`, `.osrel`, `.cmdline`, `.initrd`, `.uname`, `.sbat` (name, then contents) |
| 15 | hull-init | the provisioning frame, before it is read (`src/hull/measured_boot.hpp`) |

hull runs no systemd, so nothing extends PCR 11 after the stub, and its
value names the image exactly. `hull/pcr11.py` predicts it from the
`.efi` file; hull-init prints what the TPM holds on the console
(`hull-init: PCR 11 sha256 ...`) before it does anything else, so a
boot log can be checked against the build. The same script works for any
UKI the stub boots, such as the kythira metal module's discovery and wipe
images.

## Boot test

`hull/boot-smoke.sh --image-dir out/ --cert db.crt` boots the image in
QEMU (q35 with SMM, OVMF's Secure Boot build, swtpm as the TPM, TCG so
no KVM is needed) after enrolling a fresh PK and KEK and `db.crt` as the
only db entry, and checks:

1. the signed image boots with Secure Boot on, the kernel reports
   lockdown from its configuration, and the PCR 11 hull-init reads from
   the TPM equals `pcr11`. With no mailbox in the VM, hull-init then stops
   the boot at discovery, as it must on a host whose devices do not match
   its allow-list;
2. the image with one byte of its command line changed is refused by the
   firmware;
3. the image signed with a key the firmware does not know is refused.

It takes about half a minute. CI runs it in the `hull-image` job.

## Not yet done

- **The provisioning frame over UEFI HTTP Boot.** hull-init reads it from
  helm's boot function as a block device, but the strict kernel has no
  block layer (Requirement 2.3), and a server that boots over HTTP has no
  such disk. How the frame reaches hull-init in that case is open, so the
  PCR 15 part of the boot is not tested here yet.
- **A run on real hardware or in harbor on reliant.** The QEMU test
  covers the firmware, stub, kernel and hull-init chain; booting the image
  as harbor's L1 is left for a harbor run.
- **A signed PCR policy** (`ukify --pcr-private-key`, a `.pcrsig`
  section) for sealing secrets to the image. Nothing on the host seals
  anything yet; attestation reads the PCRs through a quote instead.
