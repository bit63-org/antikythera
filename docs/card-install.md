# Installing a BlueField-2 control card

This is the operator runbook for putting Antikythera's card image on a
new BlueField-2, or reinstalling one whose slots both fail
(`.kiro/specs/bluefield2-control-card/`, Requirement 5, task 7). The
card never gets its image from the host: everything below goes over the
card's out-of-band (OOB) port and its UART.

## What you need

- The card in its server, the OOB port cabled to the control VLAN, and
  the card's UART (the USB console, or `/dev/rshim0/console` only on a
  bench host that is not a fleet server).
- A server record in kythira metal, marked for reinstall. The boot
  layer serves the installer only to a card the controller marked
  (Requirement 5.4); an unmarked card falls through to the UEFI shell.
- The installer UKI, built with
  `card/build-installer.sh --arch arm64 --image-dir DIR --key K --cert C`
  from a full card image directory (`card/build-image.sh`). It carries
  both slots, so the image it installs is fixed at build time.
- Our Secure Boot certificates: the `db` certificate the UKIs are signed
  with, and the `KEK` and `PK` the fleet uses, as DER files on a FAT USB
  stick or reachable from the card UEFI's HTTP client.

## 1. First boot: HTTP Boot the installer

1. Power the server on. The host stays parked in its own UEFI (see the
   design's "Parked host"); only the card matters here.
2. On the card's UART, enter the card UEFI's menu (Esc during the
   BlueField banner) and pick the OOB port's HTTP Boot entry
   (`UEFI HTTPv4 (MAC:...)`). proxyDHCP from the boot layer names the
   installer, exactly as it does for hosts.
3. The installer logs each step on the UART:

   ```
   ak-card-install: installing to /dev/mmcblk0
   ak-card-install: partition table written
   ak-card-install: slots A and B written
   ak-card-install: DPU mode and host restriction set
   ak-card-install: boot entries Boot0003 and Boot0004
   ak-card-install: done; powering down
   ```

   Any `FAILED:` line stops it before the card powers down; nothing it
   wrote boots until the boot entries exist, which is the last step.

The eMMC layout it writes (GPT, 1 MiB aligned):

| Partition   | Size              | Contents                               |
|-------------|-------------------|----------------------------------------|
| `ak-esp`    | 512 MiB, FAT32    | `EFI/ak/card-a.efi`, `EFI/ak/card-b.efi` |
| `ak-root-a` | 4 GiB             | slot A root (erofs + dm-verity)        |
| `ak-root-b` | 4 GiB             | slot B root                            |
| `ak-store`  | 4 GiB             | helm's sealed store (wiped)            |
| `ak-state`  | 64 MiB, ext4      | helm's master key, store anchor and audit log, at `/var/lib/ak` (wiped) |
| `ak-provisioning` | 1 MiB       | the card model's signed model profile, from the installer's `--profile` (always rewritten) |
| `ak-cache`  | the rest, ≥ 1 GiB | boot and image cache (wiped)           |

A reinstall with `--keep-store` keeps both `ak-store` and `ak-state`:
the store is sealed under the keys `ak-state` holds, so one is no use
without the other.

`ak-card-init` applies the profile's card section (the `link`,
`address` and `roles` lines naming this model's ports) to the image's
`init.conf` after checking it with the image keys, and refuses to start
anything if it does not check (`.kiro/specs/host-model-profiles/`
task 8). An installer built without `--profile` leaves the partition
empty and the card runs the image's `init.conf` alone.

DPU mode and the host restriction are set only when the installer UKI
was built with the NVIDIA MFT tools (`mlxconfig`, `mlxprivhost`) and
`--mst-device` on its command line; the tools come with the vendored
files (`card/vendor.manifest`, task 13). Without them, helm's card
checks set and verify both on every boot and refuse to enroll until
they hold, so the card is still safe, only one boot slower.

## 2. Enroll our Secure Boot keys

The card ships in Setup Mode or with NVIDIA's keys. helm reports Secure
Boot as on only when `SecureBoot` is 1 and `SetupMode` is 0, and the
controller refuses to enroll a card without it (Requirement 5.3).

1. Power the server on again and enter the card UEFI's menu on the
   UART.
2. Device Manager → Secure Boot Configuration → Secure Boot Mode:
   Custom.
3. Custom Secure Boot Options: delete the existing `PK`, `KEK`, `db`
   and `dbx` entries, then enroll, in this order, `db` (our image
   signing certificate), `KEK`, and last `PK`. Enrolling `PK` leaves
   Setup Mode.
4. Set Attempt Secure Boot, save, and reset.

Never enroll from inside our image: the card's rootfs is read-only and
helm has no path that writes `PK`, `KEK` or `db`.

## 3. Set the boot order

The installer already put `ak-card-a` and `ak-card-b` first in
`BootOrder`. Check in Boot Maintenance Manager → Change Boot Order that
the order is:

1. `ak-card-a`
2. `ak-card-b`
3. the OOB HTTP Boot entry
4. anything else

helm swaps the first two when the controller keeps an update; leave the
HTTP Boot entry third so a card with both slots bad falls back to the
installer (served only if the controller marked it).

## 4. Hand over to the controller

Power the server off and on. The card boots slot A, helm runs its card
checks and asks to enroll; open the enrollment window from the
controller as for any helm (`dpu-profiles` Requirement 5.2). The card's
identity report must show `secure_boot` and must not show
`debug_image`; the controller refuses either way otherwise.

## Reinstalling

A reinstall is the same first boot with the server marked for
reinstall again. The installer wipes the sealed store unless the
controller's mark asks to keep it, which adds `--keep-store` to the
installer's command line: the new table then keeps the old store
partition where it was, byte for byte, and the installer refuses to run
(`FAILED: keep-store: ...`) if the old table has no store or it
would move. Without `--keep-store` the server must already be
decommissioned (Requirement 5.5), because helm's sealed identity goes
with the store.

## Checking an installer without a card

`card/install-smoke.sh` boots the x86_64 installer under QEMU against a
blank 16 GiB disk, checks the table and both roots, boots slot B to
helm, and checks that only `--keep-store` keeps the store. It needs the
`card-installer` and `card` kernels from `harbor/kernel/build.sh`:

```
harbor/kernel/build.sh --src LINUX --variant card --arch x86_64 --out K --build -j 4
harbor/kernel/build.sh --src LINUX --variant card-installer --arch x86_64 --out KI --build -j 4
card/build-image.sh --arch x86_64 --bin-dir BUILD/src --kernel K/arch/x86/boot/bzImage ... --out IMG
card/build-installer.sh --arch x86_64 --bin-dir BUILD/src --image-dir IMG --out INST --initramfs-only
card/install-smoke.sh --image-dir IMG --installer-dir INST \
    --installer-kernel KI/arch/x86/boot/bzImage --kernel K/arch/x86/boot/bzImage
```

QEMU here has no UEFI, so the boot entries are covered by
`card_installer_test` instead.
