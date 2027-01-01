# Release images

`release/build-images.sh` builds every antikythera image of a release,
unsigned, for one fleet: kythira's release workflow
(`.github/workflows/image-release.yml`, spec
`.kiro/specs/image-release-pipeline/` in kythira) runs it on two runner
pools beside kythira's own `releases/build-images.sh`, compares the
bytes, then signs and publishes. This is that spec's task 1.

```
release/build-images.sh --profile RESOLVED_JSON --epoch SOURCE_DATE_EPOCH \
    --linux LINUX_TREE --out OUT [--deps DIR] [-j N]
```

`--profile` is kythira's `releases/fleet_profile.py resolve` output. The
script reads the fleet's image keys (`AK_HELM_IMAGE_KEYS`), controller
keys (`AK_HULL_CONTROLLER_KEYS`), storage CA (`AK_STORAGE_CA_FILE`),
signing key ID and the two host options (`cardless-hosts`,
`host-storage-vm`) from it (`release/profile_values.py`), and configures
both build trees from `configs/release_defconfig` with
`AK_BAKED_HOST_CONFIG=OFF`.

## What it builds

| Image | File in OUT | Kind | Needs | Predicted PCR |
|---|---|---|---|---|
| hull | `hull/hull.efi` | `hull` | always | 11 |
| helm guest | `helm-guest/helm-guest.raw` | `helm-guest` | cardless-hosts | 13 (its SHA-256) |
| storage VM | `storage-vm/storage-vm.raw` | `storage-vm` | host-storage-vm | 13 (its SHA-256) |
| card UKIs, root | `card/uki-{a,b}.efi`, `card/root.img` | parts of `card` | always | 11 |
| card | `assembled/card/card.img` | `card` | always | |
| hull-storage | `assembled/hull-storage/hull-storage.efi` | `hull` | host-storage-vm | 11 |
| kvm installer, one per kvm model | `assembled/installer-<model>/installer.efi` | `installer` (boot layer) | cardless-hosts | 11 |

A kvm host's installer puts ak-host-install's arguments on its UKI's
command line, and they name the model's helm disk, so the release has
one installer per kvm model: every `models/<name>/` whose `hull.conf`
says `profile kvm`, with the arguments in `models/<name>/installer.args`
(`--disk DEV`, required, and `--check-device BDF`, repeatable; nothing
else, since the command line is measured into PCR 11). The script checks
them before it builds anything (`release/installer_models.py`), refuses
a kvm model without them, and keeps the checked arguments in
`parts/installer-args/<model>.args`, so the sign stage assembles from
the arguments the build used. The manifest names each
`installer-<model>`.

A kind whose option the profile turns off is left out, and
`build-manifest.json`'s `left-out` says why. The manifest has, per
image, its kind, file, size, SHA-256 and predicted PCR, in kythira's
manifest format (format 1), plus the commit, options and toolchain.

The hull image is the release form of `hull/build-image.sh`: no
`hull.conf`, nothing per model or per host, a tree with
`AK_BAKED_HOST_CONFIG=OFF`. It is built `--unsigned` because the sign
stage signs it, so the script passes the release form's arguments
itself rather than `--release`, which refuses `--unsigned`. Tenants boot
EDK2's CloudHvX64 with the iSCSI boot patch (`hull/guest-firmware/`,
`docs/guest-firmware.md`), and hull carries the patched Cloud Hypervisor
on every profile: its `fw_cfg` feature hands that firmware an iSCSI boot
volume's settings, and storage VMs need its memory windows. Downloads
are pinned by SHA-256 in `release/pins` (none at present); SPDK,
libvfio-user, the firmware and the patched Cloud Hypervisor come from
their pinned commits and patches, and the firmware and Cloud Hypervisor
are held to pinned output digests in `harbor/lib.sh`.

## Nested images

The installer, the hull-storage UKI and the card container hold images
the sign stage signs (hull.efi, the helm guest's and storage VM's
descriptors, the card's UKIs). The build makes them from the unsigned
parts with `release/assemble.sh`, so both pools build and compare them,
and lists them under `assemble`. The sign stage must sign the inner
images first, then run, in the same release builder,

```
release/assemble.sh --build OUT --signed SIGNED_DIR --out ASSEMBLED \
    [--service-vm khold|s3_storage IMAGE DESCRIPTOR]...
```

and sign and pack what it makes. `OUT/parts/` holds what that needs
besides the signed files (hull's binaries, the kernels, the firmware,
Cloud Hypervisor, ak-card-pack), so the sign stage needs no build tree.
CI runs `assemble.sh` a second time over the same parts and checks the
bytes match (`release/check_assembly.py`).

`hull/build-installer.sh` keeps each staged file's copy time in its
archive, so `assemble.sh` clamps the staged root to `SOURCE_DATE_EPOCH`
and makes the archive and UKI again itself. Moving that clamp into
`build-installer.sh` is a change under `hull/`, which starts harbor
runs, so it waits for one that does.

## The test fleet only

The script refuses every fleet but `test`. Neither `helm.conf` names a
server: helm learns its ID from kythira metal when it enrolls and
starts again under it (server-provisioning Requirement 2.5). The card's
own values (its host's BMC address and pin, the host port's MAC) are
host lines that a card reads from `/var/lib/ak/host.conf` on ak-state
(Requirement 2.6), so they are not in the image either. What still
names the test fleet is the controller, its CA and the enroll endpoint,
from the stand-in in `release/test-fleet/` (harbor's addresses).
`ak-helm --check` parses both files before they go in, the card's with
`release/test-fleet/card-host.conf` as its host section, and the build
fails if either names a server or a host line.

The card carries its data role: the arm64 tree is built with
`AK_VFIO_USER=ON` against libvfio-user cross-built from the overlay
port's commit and patches (`.github/scripts/build-libvfio-user.sh
--cross aarch64`), so the image holds ak-oar-net and ak-oar-blk beside
helm. `release/test-fleet/card-roles.conf` adds ak-oar-net's services
to the card's `init.conf`, as `harbor/bf2/build.sh` does: `oar-net` on
a combined card, `oar-net-data` on the data card of a split placement,
with helm's slot 1 in `card-helm.conf`. The combined card's oar-net
reads its server ID and VTEP from `/run/ak/identity`, which helm writes
(`identity-file`) once it knows who it runs as, with the VTEP from the
card's host section (`vtep`, in the stand-in `card-host.conf`). oar-blk
has no service: on a card its storage runs in the host's storage VMs.

## Open before a real fleet

Recorded as host-model-profiles tasks 11-15
(`.kiro/specs/host-model-profiles/tasks.md`):

- the fleet's helm values (controller, controller CA, enroll
  endpoint) in the fleet profile: the test fleet stands its boot CA in
  for the controller CA. helm's server ID and the card's own values
  come from outside the image now (task 11);
- huge pages and isolated cores on a release hull (task 12): its
  command line has no `hugepages=N`, and hull-init reserves none;
- the sign stage assembling the nested images from signed parts (task
  13, kythira image-release-pipeline task 7);
- the split data card's host values (task 15b, server-provisioning
  task 8a): the combined card's oar-net takes its server ID and VTEP
  from helm's `/run/ak/identity`, but `oar-net-data` on a split
  placement's data card has no local helm, so
  `release/test-fleet/card-roles.conf` still names harbor's server 7
  there.

## CI

`.github/workflows/release-images.yml` runs the script on the test
fleet, with keys made for that run (kythira's `fleet_profile.py
make-run-keys`), on pull requests that change `release/`, weekly and by
hand, and puts the manifest in the job summary. Packages are in
`release/packages.txt`; the card also needs the arm64 multiarch
libraries of `.github/scripts/arm64-multiarch.sh`.
