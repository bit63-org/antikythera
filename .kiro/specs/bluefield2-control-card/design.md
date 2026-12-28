# Design Document — BlueField-2 as the control-plane card

## Overview

```
 Dell R640 (bench)                                     control VLAN
 ┌────────────────────────────────────────────────┐        │
 │ host (x86-64): parked firmware, or hull         │        │
 │    │ host port (PF0)   mailbox fn   guest fns   │        │
 │    ▼                                            │        │
 │ BlueField-2, Arm side (card image, slot A|B)    │        │
 │   cgroup helm  [cores 0-1, >=2 GiB]  ───────────┼─ OOB ──┤ controller link
 │   cgroup oar-net [cores 2-5]   eswitch, reps ───┼─ 25G ──┤ VPC, storage
 │   cgroup oar-blk [cores 6-7]                    │        │
 │   host restriction: no rshim, no NV writes      │        │
 │ iDRAC9 ◄── Redfish from helm and kythira metal ─┼────────┘
 │   (power, boot override, BIOS policy, AC recovery)
 └────────────────────────────────────────────────┘
```

`dpu-profiles` fixes the interfaces; this design fixes the computer they
run on. Everything above the profile interfaces is unchanged. What is
new: the card image and its install path, host restriction, the parked
host and host firmware policy that replace "held in reset", the BMC
standing in for helm's own power-on wait, the card's CPU and memory
budget, and the split placement over a direct cable.

## Power: what changes when helm dies with the host

The card is powered from the slot's main rails (NVIDIA documents no
auxiliary-power operation for this card; task 13 confirms it on the
R640). So the card's power states follow the host's:

| Host event | Card | helm's behaviour |
|---|---|---|
| AC returns | off until the BMC powers the host | none: the BMC's AC recovery policy (On, with delay) is the stagger |
| BMC powers host on | boots with the host | parks the host until it has checked restriction, host firmware policy and enrollment, then serves boot |
| host warm reboot | expected to keep running (task 13) | mailbox epoch bumps, as after any host reboot; HTTP boot answered again |
| host powered off | off | `off` was accepted: outcome reported and store flushed first |
| card watchdog or reset | reboots; host functions vanish | hull sees surprise removal; guests lose NICs and volumes until the card is back; reported as a host fault |

### Parked host

On the backplane an unenrolled or held host has PERST# asserted and runs
nothing. On `bluefield2` the host runs its own firmware. That firmware is
the R640's UEFI, which would happily boot a local disk, so parking is only
as safe as the firmware's settings. helm therefore treats the host
firmware policy as a precondition of everything, checked through
Redfish's `Bios` resource at enrollment and on every card boot:

| Policy | Expected R640 attribute (task 13 confirms names) |
|---|---|
| UEFI boot only | `BootMode = Uefi` |
| HTTP boot on the host port only | `HttpDev1EnDis = Enabled`, `HttpDev1Interface` = the card's PF0; `PxeDev1..4EnDis = Disabled`; no other entry in `UefiBootSeq` |
| no local or removable boot | local disks and USB removed from the boot sequence; front USB ports off |
| Secure Boot with our keys | `SecureBoot = Enabled`, `SecureBootPolicy = Custom`, db holding only our image signing certificate |
| setup locked | `SetupPassword` set (stored in helm's sealed store and kythira metal) |
| AC recovery | `AcPwrRcvry = On`, `AcPwrRcvryDelay = User`, `AcPwrRcvryUserDelay` from the power policy |
| BMC port | iDRAC on its dedicated port, NIC sharing off |

Differences make helm keep the host parked and report a host fault with
the attribute names; helm does not silently rewrite them, because a
change needs a host reboot and may be an attack. At enrollment the
controller can send a signed apply, and helm stages the attributes as a
pending BIOS job for the next boot.

Task 3 built this as follows. The fault is `host_firmware_policy` (11),
whose detail is the number of differing attributes (0 when the `Bios`
resource could not be read). The names travel in report kind 42
`host_firmware_policy`: the model, a state (`matches`, `differs`,
`unreadable`, `staged`) and up to 32 names. Values are never reported,
so a password attribute cannot leak. A difference still lets helm
enroll, since the apply arrives over the controller link, but the host
stays parked. The apply is link record 28 `host_firmware_apply`, a
lifecycle frame like `host_power` (magic `AKHF`, sequence number,
signature). It names a policy model and carries no attributes, so the
controller key can stage only the policy helm already checks against.
helm accepts it only while the daemon's `firmware_apply_open` is set:
helm enrolled on this card boot. The setup password, Secure Boot's db
contents and the iDRAC's dedicated port are not BIOS attributes, so they
wait for task 13 (see `helm/host_firmware_policy.hpp`).
`AcPwrRcvryUserDelay` is task 4's. ak-helm on `bluefield2` hands the
daemon the BMC's `HostBios` and checks the policy named by
`host-firmware-http` and `host-firmware-boot` into the card gate before
anything is served.

Parking itself is `BmcBackplane` with `HostHold::park`. Holding the host
changes nothing at the BMC. Releasing it powers on only a host that is
off, and otherwise leaves the boot to the firmware's boot retry, which
the R640 policy requires (`BootSeqRetry = Enabled`). So a helm restart
never resets a host that is running hull. host_power `hold` restarts the
host into its firmware itself (task 4).

While parked, helm answers nothing on the host port. The host's UEFI
retries HTTP boot and then sits in its boot menu, behind the setup
password, until helm serves boot.

### Power-on from off and `host_power`

When the host is off, helm is off. Kythira metal already has a `redfish`
power driver (metal-host-lifecycle Requirement 5.2), so BlueField-2
servers are registered with it for power-on, and with the `helm` driver
for everything done while the host runs. helm's `host_power` record on
`bluefield2`:

| Action | What helm does |
|---|---|
| `on` | refused, reason `use_redfish_driver` |
| `hold` | parks: sets the boot override to HTTP and stops answering the host port, then `ForceRestart` |
| `cycle` | `ForceRestart` through the BMC; helm keeps running if the card survives warm resets |
| `off` | reports the outcome, flushes the sealed store, then `GracefulShutdown` (`ForceOff` with `force`); helm stops with the card |

### Cold start

`cold-start` Requirement 3 has helm wait `tier_delay + slot ×
slot_interval + jitter` after its own power returns. On a BlueField-2,
helm's power returns only after the host's does, so the wait has to
happen in the BMC. helm writes the BMC's AC recovery delay from each new
`power_policy` record, with the jitter drawn once per record so the BMC
holds a fixed number. If the BMC's range cannot express the delay (the
R640's user delay has a minimum and maximum, task 13), helm sets the
nearest value and waits the remainder with the host parked. The
`cold_start` report's boot source gains `bmc_delay`. Requirement 3.6 of
`cold-start` (the policy applies only after helm lost power) becomes:
the policy applies on a card boot that followed an AC loss, which helm
reads from the BMC's power-on reason.

Task 4 built this in `helm/bmc_power_on`. The jitter comes from a hash
of the record's signature, so it is the same on every card boot of one
record and different across servers. The R640's user delay is taken as
60-600 s, the 14th-generation range; task 13 confirms it. The recovery
attributes are BIOS attributes, so they are staged for the next host
boot and only stagger the cold start after that one. The power-on
reason is Redfish `LastResetCause` (ComputerSystem v1.23):
`PowerRestorePolicy` means AC loss, and a BMC that does not say counts
as AC loss, because waiting too long is the safe mistake. The "boot
source" became a `cold_start` flag, `cold_start_bmc_delay` (0x08),
rather than a `BootSource` value, because `boot_source` names where
hull's image came from. With the flag set, `waited_ms` is only the
remainder helm waited. host_power on a card is `HelmDaemon`'s
`card_power`: `on` gets `use_redfish_driver`, `hold` restarts a released
host into its firmware, `cycle` restarts it through the BMC, and `off`
answers, runs `before_host_off` (flush the link and the store), then
shuts down (`ForceOff` with `force`). ak-helm on `bluefield2` wires the
BMC (`bmc-redfish` or `bmc-ipmi`, credentials sealed from
`bmc-credentials`), the `HostBios` from task 3 and `plan_bmc_power_on`,
and keeps the AC recovery delay in step with each kept policy.

## Isolation from the host

What the host can reach on a default card, and how each is closed:

| Path | Closed by |
|---|---|
| rshim (console, BFB push, card reset) | host restriction `--disable_rshim` |
| firmware settings and flashing (mlxconfig, flint) | host restriction (restricted host) |
| tracer, counters, port ownership | host restriction `--disable_tracer --disable_counter_rd --disable_port_owner` |
| NIC sharing with the BMC (NC-SI) | host firmware policy: BMC on its dedicated port |
| Arm-side memory | no host-visible function maps it in DPU mode; checked by listing the host's BARs on the bench |
| card console | UART header only; production image runs no login |

Host restriction may or may not persist across card power cycles on a
given firmware (task 13). helm applies it on every card boot from an
early unit that runs before helm's own start and before it answers DHCP,
reads it back, and reports it in `hardware_identity`. The window between
card power-on and that unit is a race with the host's firmware; the
host's own firmware is the R640's UEFI under the setup password, so the
window needs a compromised host firmware, which is outside what this
design defends.

What remains, all denial of service: the host can reset its functions
or the slot (a secondary bus reset reaches the card), and it can stop
answering the mailbox. A compromised host cannot read helm's keys,
change the card image or change the card's firmware.

## The card image

```
eMMC (64 GB class)
├── ESP           card UEFI's boot entries; signed UKIs A and B
├── slot A        erofs root + dm-verity tree (roothash in UKI A's cmdline)
├── slot B        same, for the other image
├── store         helm sealed store (>= 2 GiB, cold-start Req 1)
├── state         ext4, 64 MiB: helm's master key, store anchor, audit log
└── cache         image cache (hull UKIs, card images, AKIMAGE chunks)
```

- Built in this repository like hull's UKI, for aarch64: our kernel
  config (mlx5_core with switchdev and representors, devlink, vfio for
  the virtio-net controller, AF_XDP, dm-verity, erofs, cgroup v2, the
  SBSA watchdog), a minimal init that sets up cgroups and host
  restriction and starts helm, oar-net, oar-blk and the virtio-net
  controller.
- NVIDIA's virtio-net controller and its libraries come from the BFB
  release task 13 identifies as the newest with BlueField-2 emulation.
  They are vendored as files with SHA-256 digests (not built), listed in
  `DEPENDENCIES.md` with their licence, and copied into the image.
- The debug variant adds a console shell and is marked in the image
  header; kythira metal enrolls it only in a cell flagged `bench`.
- The bench may first run on NVIDIA's stock BlueField OS to answer task
  13's questions; that card is never enrolled outside the bench.

Task 5 built this as follows.

- Kernel: `harbor/kernel/card.config` plus `card-arm64.config` (the
  card) or `card-x86_64.config` (harbor's native card VM), resolved and
  checked by `harbor/kernel/build.sh --variant card`; `check-config.py`
  has the card's own required and forbidden lists (no modules, no
  initramfs, no `MLXBF_TMFIFO`, the card end of rshim). There is no
  `BPF_JIT`: in 6.8 it depends on `MODULES`. oar-net's XDP program is
  one redirect, so the interpreter costs little; task 13's figures say
  whether that holds.
- Image: `card/build-image.sh` stages the root (ak-card-init as PID 1,
  ak-helm, the roles when built, their libraries, `card/init.conf`, the
  vendored files), builds a reproducible lz4hc erofs and appends its
  dm-verity tree without a superblock, then builds two signed UKIs and
  packs them with `ak-card-pack` into the `AKCI` container
  (`src/proto/card_image.hpp`). There are two UKIs because Secure Boot
  covers the command line, which names the slot's partition
  (`PARTLABEL=ak-root-a` or `-b`); dm-init (`dm-mod.create`,
  `dm-mod.waitfor`) opens the root, so there is no initramfs. `panic=10`
  turns an init failure into a reboot the boot counter sees.
- Init: `ak-card-init` (`src/card/`) mounts, creates the cgroups with
  `cpuset.cpus`, `cpuset.mems`, `memory.min`, `memory.max` and
  `pids.max`, runs oneshots in order, then starts and restarts services
  with a back-off (1 s doubling to 30 s, reset after a minute up). A bad
  configuration or budget is fatal; a failed oneshot is not, since helm
  reports what it finds. The host restriction is not a separate unit:
  helm's card checks (task 2) apply it and read it back before helm
  enrolls, opens the mailbox or serves a boot, so one program owns both
  the write and the check that gates the rest. oar-net and oar-blk join
  `init.conf` with their card configuration in task 8.
- Debug: `--debug` adds a static busybox shell as init's `console`
  program and sets flag bit 0 in the image header.
- Vendored files: `card/vendor.manifest` (digest, source, destination,
  mode, optional service line), empty until task 13 names the BFB
  release; `build-image.sh --vendor-dir` checks every digest.
- CI: the kernel-config job resolves the card kernel for both arches;
  the arm64 job builds and verifies the root from its aarch64 binaries.
  `card/boot-smoke.sh` boots an x86_64 image under QEMU (TCG) and checks
  that the verity root mounts, init starts helm, and a flipped byte is
  refused; it is run by hand until harbor's card VM (task 10) takes it.

### Updates

The controller assigns a card image with `boot_image` (link 25) and
`HostImageKind::card = 5`. helm fetches it from the boot layer (or a
fleet-cells boot cache), verifies it against the compiled-in image keys,
writes the UKI and root to the inactive slot, and sets that slot as the
card UEFI's next boot, once (UEFI BootNext; see task 6 below). Nothing happens
until the next host power cycle, which the controller schedules after
draining or with `force`. After the card boots the new slot, helm marks
it good only on the next `keep_image` naming its digest; a slot that
never reaches the controller falls back by the boot counter.

Task 6 built this in `helm/card_slots` and `helm/efi_vars`.

- Layout: GPT names `ak-esp`, `ak-root-a`, `ak-root-b`, `ak-store`
  (at least 2 GiB), `ak-state` and `ak-cache`, found from sysfs `PARTNAME=` because
  the card has no udev. Only the store and cache are written in normal
  running; the ESP is mounted (vfat) only while a UKI is written.
- The boot counter is UEFI `BootNext`, not a three-try counter: helm
  writes the inactive slot (root raw with a read-back, UKI to
  `EFI/ak/card-<slot>.efi`), then points `BootNext` at its entry
  (`ak-card-a` or `ak-card-b`, made by the installer). The firmware
  consumes `BootNext`, so the new slot gets exactly one boot. A retry is
  the controller assigning the same image again, which re-arms
  `BootNext` without rewriting. This needs no code before helm to count
  tries, and a panic (`panic=10`) or watchdog reset during the trial
  boots the proven slot.
- The trial: a running slot that is not the first of the two in
  `BootOrder` is on trial for 300 s from helm's start. `keep_image` with
  its digest within that time swaps the two entries in `BootOrder`;
  after it, `keep_image` is refused and the next boot falls back. While
  a slot is on trial helm refuses to write the other one, which is the
  only proven slot.
- Each slot's image descriptor is kept in the sealed store
  (`helm.card-slot-a` and `-b`); it is removed before a write and
  recorded after it, so a half-written slot is never taken for an
  image.
- `boot_image` now carries kind `card`. The daemon keeps card
  assignments in a second `BootImageKeeper` of kind card
  (`helm.card-image`), apart from the host's, and each keeper refuses
  the other kind (`PolicyVerdict::wrong_kind`). `keep_image` is offered
  to the card slots first, then to the hull image cache.
- The card kernel gains vfat, its code pages and efivarfs;
  ak-card-init mounts efivarfs when booted under UEFI.
- ak-helm builds the updater with `card-slots ESP_DIR` (and
  `card-efivars`): the layout is found by label at start, and a card
  whose eMMC lacks a partition runs on with card images refused.

### helm's files: `ak-state`

The sealed store is a raw partition, and the root is read-only, so the
software secure element's files (dpu-profiles Requirement 5.1) need a
place of their own. `ak-state` is a 64 MiB ext4 partition after the
store, chosen over raw fixed records so helm's existing file code runs
unchanged (coordinator's choice 2026-12-25, open to Clark while no card
is deployed):

- The installer formats it (`mke2fs -t ext4`, lazy init off, so nothing
  is still writing when the slot loses power) unless `--keep-store`,
  which keeps it with the store's extent and GUID: the store is sealed
  under the keys it holds, so neither is any use alone.
- ak-card-init links every partition under `/dev/disk/by-partlabel`
  (the card has no udev) and mounts `ak-state` at `/var/lib/ak`,
  `nosuid,nodev,noexec`, `errors=remount-ro`, its root 0700 root:root.
  helm.conf names `store /dev/disk/by-partlabel/ak-store` and its files
  under `/var/lib/ak`, the same on the eMMC and in harbor's card VM.
- A label found on two devices is neither linked nor mounted.

**The master key at rest.** It is a plain 32-byte file (0600, in the
0700 mount) on the eMMC: not encrypted, because a card with no TPM has
nothing to seal it to. What protects it:

- only our signed image boots (UEFI Secure Boot with our keys enrolled,
  Requirement 5.3), its root is dm-verity, and the production image has
  no shell or login;
- the host cannot reach the card's console, flash or eMMC (rshim and
  the other host paths are locked out and read back every boot,
  Requirement 2), so a compromised host OS cannot read it;
- nothing but helm, which runs as root on the card, reads `/var/lib/ak`.

It is not protected from someone with the card in hand who can read
the eMMC (the chip is soldered, but its contents are readable with the
right equipment), nor from a
debug image, which is why debug images enroll only in a `bench` cell.
That is the "no hardware root of trust" placement flag kythira metal
already records for a host with no TPM (dpu-profiles Requirement 5.2-5.3).

### Factory install and recovery

1. Operator racks the card and connects the out-of-band port to the
   control VLAN.
2. The card's UEFI HTTP-boots the installer from kythira metal's boot
   layer (proxyDHCP names it, as for hosts).
3. The installer writes the eMMC layout and both slots, sets DPU mode
   (`INTERNAL_CPU_MODEL=EMBEDDED_CPU`) and host restriction, and powers
   down.
4. The operator enrolls our Secure Boot keys on the card's UEFI (UART
   or the card UEFI's menu) and sets its boot order to the ESP, then the
   out-of-band HTTP boot.
5. On the next host power-on the card boots slot A; helm enrolls inside
   an operator-opened window (`dpu-profiles` Requirement 5.2).

With both slots bad, the card falls through to step 2; the boot layer
answers only if the controller marked the server for reinstall.

Task 7 built the installer and the runbook (`docs/card-install.md`).

- `ak-card-install` (`src/card/install_main.cpp`) is the installer's
  `/init`: it plans the layout (`card/gpt`: 512 MiB ESP, two 4 GiB
  roots, 4 GiB store, the rest cache, 1 MiB aligned), writes both GPT
  copies itself (no `sgdisk` on the card), wipes store and cache
  (discard plus zeroing their first 16 MiB), formats the ESP with
  `mkfs.fat`, writes both slots through helm's `EmmcSlotStorage` (the
  same code that applies updates), sets DPU mode and the host
  restriction when built with the MFT tools (`--mst-device`), writes the
  `ak-card-a`/`ak-card-b` boot entries first in `BootOrder` last, and
  powers off. The entries are last so a half-written card never boots
  our image.
- `--keep-store` (the controller's reinstall mark asks for it) reads the
  old table and keeps the store partition's extent and GUID, refusing
  if it has none or would move; without it the store is wiped.
- The installer is a UKI with an initramfs (`card/build-installer.sh`)
  on its own kernel variant, `card-installer` (the card config plus
  `BLK_DEV_INITRD`), because the card kernel has no initramfs support
  by design. The payload is the image's two UKIs and root, so the
  installer installs exactly one image.
- Secure Boot is reported, not enforced, on the card: helm sets
  `card_secure_boot` when `SecureBoot` is 1 and `SetupMode` is 0, and
  `card_debug_image` when the command line carries `ak.debug` (added by
  `build-image.sh --debug`). Refusing enrollment without the first or
  with the second, and serving the installer only to a server marked
  for reinstall, are kythira-side (the controller and metal's boot
  layer); the harbor case that boots the card VM from the installer is
  task 10.
- `card/install-smoke.sh` runs the installer under QEMU (TCG, no UEFI)
  against a blank disk and boots the result; run by hand, like
  `boot-smoke.sh`, until task 10.

## Sharing eight cores and 16 GB

Starting budget for the combined placement, to be replaced by bench
measurements (task 14):

| cgroup | CPU set | Memory | Notes |
|---|---|---|---|
| system + helm | 0-1 | >= 2 GiB reserved | controller link, mailbox, boot server, image fetch, card watchdog |
| virtio-net controller | 1 (shared, low weight) | 512 MiB | NVIDIA daemon |
| oar-net | 2-5 | 4 GiB | AF_XDP on representors, busy poll |
| oar-blk | 6-7 | 6 GiB | XTS with Arm crypto extensions, NVMe/TCP and iSCSI targets |
| headroom | | ~3 GiB | page cache, kernel |

helm runs with a higher CPU weight than everything sharing its cores.
The data roles cannot schedule on cores 0-1. A role that dies is
restarted by init and re-enrolls over its sideband, which already
re-sends its keys and frames. The card's SBSA watchdog is petted from
helm's main loop with a 30 s timeout.

Software forwarding on four A72 cores will not reach 25 Gb/s with small
packets. The card's capacity report carries the measured budgets, the
controller places against them, and eswitch offload of established flows
(`dpu-profiles` design) raises them later without a format change.

Task 8 built this in `card/init.conf`, `ak-card-init` and
`helm/card_status`.

- Budgets: `init.conf` gives helm its own cgroup (cores 0-1, 1.5 GiB
  guaranteed, `cpu.weight` 1000) beside `system` (0.5 GiB, so the two
  hold the 2 GiB), the virtio-net controller core 1 at weight 10 and
  512 MiB, oar-net 4 GiB and oar-blk 6 GiB. `weight=` is new in the
  init syntax; a cgroup with `memory-max` also gets `memory.oom.group`,
  so a role over its limit is killed whole and init restarts only it.
  The data-role services join `init.conf` with their card modes
  (dpu-profiles guest NIC and volume tasks) and the vendored controller
  (task 13); their cgroups and limits are already there. helm does not
  launch them: a helm.conf `slot` with a socket and no ARGV (bluefield2
  only) is a board init runs, link-ready while a socket listens on that
  path (`/proc/net/unix`; a dead role's socket file stays behind), and a
  new listening socket reads as one drop, so a role init restarted
  between two checks is recovered and its new sideband opened.
- Restarts: init rewrites `/run/ak-card/roles` (`role NAME CGROUP
  RESTARTS`, renamed into place) whenever it starts a service; helm
  maps the service names helm, oar-net, oar-blk, virtio-net and system
  to `CardRole`.
- `card_status`: read every 5 s; reported when the slots, a role's
  restarts or the eMMC's wear change, otherwise once a minute, with
  per-core load over the time since the last report. Temperatures come
  from the thermal zones helm's configuration names (which zone is the
  SoC and which the NIC is a bench fact, task 13).
- Capacity: `card_status` carries what the card can carry (guest NICs,
  volumes, packets per second, IOPS; 0 while not measured). Its fixed
  part grew from 16 to 32 bytes for it; vector 25 changed with it. The
  `capacity` report (kind 18) is a storage role's drives, so the card's
  numbers ride with the card's own report instead.
- Watchdog: `CardWatchdog` sets a 30 s timeout and is petted from every
  daemon poll, at most every 5 s. The card kernel sets
  `WATCHDOG_NOWAYOUT`, and helm never writes the magic close, so a helm
  that hangs or stays down past the timeout resets the card.
- ak-helm builds them with `card-status EMMC_DIR` (the SoC sensor from
  thermal_zone0 when present) and `card-watchdog DEV`. The harbor load
  test (Requirement 6.7) needs task 10's card VM and goes with task 11.

## Combined and split placement

```
 combined                         split
 ┌───────────── card ──────────┐  ┌─ control card ─┐  DAC  ┌─ data card ──────┐
 │ helm ─ AF_UNIX ─ oar-net    │  │ helm           │◄─────►│ oar-net, oar-blk │
 │      └ AF_UNIX ─ oar-blk    │  │ host port, OOB │ p1─p1 │ guest fns, 25G   │
 └─────────────────────────────┘  └────────────────┘       └──────────────────┘
```

- Combined: `SocketBinding` between processes, as harbor runs today.
- Split: `EthernetSidebandBinding`, a new binding. Each frame is
  `ethertype 0x88B5 | magic 'AKSB' | version u8 | slot u8 | seq u32 |
  packet (the SMBus packet with PEC that SocketBinding carries) | tag
  [16]`, the tag an AES-GCM tag under a key both ends derive from the
  data role's enrollment with helm. A dedicated cable keeps the
  backplane's property that the sideband is a link nobody else is on;
  the tag guards against the cable being moved or tapped. Sequence
  numbers reject replays; a gap closes and reopens the sideband.
- The data card runs the same card image with no helm: its init starts
  only the data roles named in its configuration, which it receives
  from helm over the sideband at role enrollment.
- On the R640 both cards fit (three x16/x8 slots). The second card is a
  purchase decision, so the split placement is tested in harbor first.
- The data card can later be a BlueField-3 under its own profile; the
  control card does not care what the data card is, only that its roles
  enroll.

Task 9 built this in `helm/sideband_frame`, `helm/sideband_ethernet`,
`helm/card_placement` and `ak-card-init`.

- Frame: as above, with `seq` 0 marking a hello whose body is the
  sender's role, static X25519 key and a fresh 16-byte nonce (its tag
  zero). A data frame's packet length comes from its SMBus byte count,
  so frames padded to Ethernet's minimum decode; any other trailing byte
  is refused.
- Keys: the design said "derive from the data role's enrollment", but the
  role enrolls over this sideband, so the key cannot come from the
  enrollment itself. Each end has a static X25519 key; a session's two
  direction keys are HKDF-SHA256 over X25519(static, peer static), salted
  with both nonces, with slot, direction and both keys in the info. The
  tag is AES-256-GCM with no plaintext. Enrollment authenticates the
  peer instead: `accept_peer` pins the data card's key, and helm's answer
  is the key it kept when the role first enrolled, so a moved or tapped
  cable opens no session. ak-helm keeps placements (`CardPlacementKeeper`,
  writing `AkPlacement` through `card-efivars`); task 12 stores the pin
  and binds a slot to the sideband (below).
- Ordering: numbers from 1 per session; older is a replay and dropped;
  newer is a gap: the receiver draws a new nonce and both ends re-key.
  A hello with a new nonce re-keys too (a restarted peer), and an open end
  answers a peer that keeps saying hello (its answer was lost).
- Placement: init reads the card's part from the UEFI variable
  `AkPlacement` (our vendor GUID; `combined`, `control` or `data`) and
  `init.conf`'s `roles` lines say what each part starts; no variable runs
  combined. `CardPlacementKeeper` verifies a `card_placement`, keeps the
  newest in the sealed store as `helm.card-placement` and writes this
  card's part for its next boot. It applies to whichever card the record
  names, so a second card that runs helm until then (combined) turns
  itself into the data card. A record that names neither card is refused.
- Task 12 wired it: helm.conf `split-sideband IFACE` and `sideband-key
  PATH` make the control card (AkPlacement control at helm's start) open
  every init-run slot's sideband on that port (`helm/sideband_port`,
  which owns the AF_PACKET socket), and ak-oar-net's `--sideband
  ether:IFNAME` is the data card's end. Pins: helm keeps the data role's
  key as `helm.sideband-pin.N` in the sealed store, taken at its first
  session; keeping a new card_placement forgets them in the same commit.
  The data role pins helm's key in a file the same way. Each attach
  waits up to a second for the session, inside helm's loop, so a data
  card that is not up costs a second per check until it is.
- Restart in place (Requirement 8.5, task 12): helm asks each role for
  the functions it still serves (OarLink `held_functions`, 0x2A) before
  it adds the slot, adopts those as assigned to their VMs instead of
  cleaning them, and asks hull which VMs still run (mailbox `vm_census`,
  0x0064, unsigned: helm asks, hull answers from its own state). Listed
  VMs are confirmed with their size; others are forgotten as on a host
  reset. A census that fails keeps the adopted VMs and is asked again
  when hull's agent restarts, so a slow hull never cleans a live guest.
  The host's boot is kept too: helm writes the boot it prepared to
  `/run/ak-helm/host-boot`, beside its power marker, and a helm that
  finds the marker takes that boot back (HostBooter::resume) while its
  epoch is still the anchor's, instead of spending a new epoch that the
  running hull's frames would not carry. It then picks up hull's mailbox
  numbering (EthernetMailbox::resume_epoch; the first response and event
  set the counts, and the command doorbell continues from a random value
  so hull never takes the first new command for a resend) and does not
  watch for a host start, since hull's agent is up already.
- Not built: the data card has no helm, so its host restriction must run
  without one (a oneshot from helm's card checks) before the data roles
  serve the host; that is a follow-up for the data roles' card modes.

### Migration between placements

Guest functions are PCIe functions of a particular card, so a guest
cannot keep its NIC while it moves between cards. Migration is therefore
a drain, not a live move, and needs no new state transfer: everything a
role holds is re-sent by helm and the controller when its sideband
opens.

1. The controller drains the server (khold/ec2 `evacuate`, live moves
   for volumes, or stops guests).
2. It powers the host off through the `redfish` driver.
3. The operator adds or removes the data card and cable, or, with both
   already installed, the controller sends a signed `card_placement`
   record (link type 26: `combined` or `split`, with the data card's
   serial), which helm keeps in its sealed store and applies at the
   next card boot (task 9).
4. Power on, roles enroll, the controller records the new placement and
   re-opens the server for placement.

harbor runs both directions with guests whose disks and addresses are
checked before and after (task 12).

## harbor `bluefield2` mode

```
L0
├── QEMU card VM (aarch64 TCG, or native KVM)   8 vCPU, 16 GiB, AAVMF Secure Boot
│     disk: emmc.img (real layout)   nic0 ── br-dc (OOB)
│     nic1..n ═══ socket pairs ═══╗
├── QEMU host L1 (x86-64, q35, intel-iommu)
│     nic: host port (OVMF HTTP boot)   nic: mailbox fn (vfio-pci, hull's userspace driver)
│     nics: guest fns (passed to L2 by hull)
└── ak-bmc-sim: Redfish subset, couples power of both VMs, BIOS attributes, AC recovery
```

- Each host-side function is a QEMU virtio-net device in L1 whose
  backend is a socket connected to a NIC in the card VM; inside the card
  VM that NIC stands in for the function's representor. Guest NIC
  hot-plug is a QMP `device_add` on both VMs.
- The mailbox function is bound to `vfio-pci` in L1, so hull's userspace
  virtio-net driver runs against a real virtio device under an IOMMU.
- `ak-bmc-sim` implements `ComputerSystem` power and reset, boot
  override, `Bios` attributes with pending jobs, and AC recovery. It
  starts and stops the card VM with the host VM, and offers
  `--warm-reset=keep|reset` for the card.
- `HostRestriction` has a harbor implementation that reads a file the
  test controls, so the refusal path runs.
- The per-change job runs the card VM natively under KVM with an
  x86-64 build of the card image, which tests everything but the
  architecture. A scheduled job runs the real aarch64 image under TCG;
  it is slow and checks function, never performance.

Task 10 built this as `harbor/bluefield2.sh`, `harbor/bf2/` and
`harbor/bmc_sim.py`. It differs from the plan above in these ways:

- Guest NIC hot-plug is a `device_add` on the host only. The card VM
  boots with one spare NIC per spare root port, listening on its socket,
  and a hot-plugged host function connects to the next free one. A real
  card makes its representors in software, so the card needs no PCI
  hot-plug. The card kernel stays as it is on hardware, and the aarch64
  job hot-plugs the same way.
- The card is installed the factory way, from install media. The signed
  installer sits at the removable-media path of a small FAT disk, and
  the card UEFI boots it under Secure Boot. The installer writes the eMMC
  and the boot entries into the card's UEFI variables. The card's eMMC is
  its first virtio disk, so the installer is built with `--disk /dev/vda`.
- Secure Boot enrolls one throwaway certificate as PK, KEK and db
  (`virt-fw-vars`). `harbor/bf2/build.sh` makes it and signs the image
  and the installer with it.
- ak-bmc-sim fails a power change whose VM command fails (HTTP 500), and
  never reports a host on that did not start. A failed host start takes
  the card's slot power away again. Faults come in over a control
  socket: AC loss and return, BIOS drift, an unreachable BMC (503), and a
  card reboot.
- AC recovery follows iDRAC's attributes as helm sets them:
  `AcPwrRcvry`, `AcPwrRcvryDelay` and `AcPwrRcvryUserDelay`, clamped to
  60-240 s. The host comes back with `LastResetCause` set to
  `PowerRestorePolicy`, which is what helm's `power_on_reason` reads.
- Both jobs need a harbor host as a runner labelled `harbor`
  (harbor-virt-on-virt task 9). They are skipped until the repository
  variable `AK_HARBOR_RUNNER` is `true`.
- Not wired yet: the card's helm runs the harbor profile, because
  ak-helm refuses `bluefield2` until dpu-profiles tasks 3-5. For the
  same reason, `FileHostRestriction`'s file is not yet given to the card
  VM. Both come with the profile.

## Number reservations

Reserved on 2026-12-01 and re-checked against `main` in task 1
(2026-12-24):

| Space | Numbers |
|---|---|
| Link records | 26 `card_placement` (40 was reserved, but fleet-cells took 40-49 for its cell key records before task 1 ran); 28 `host_firmware_apply` (task 3; 27 is helm-kvm-guests') |
| Report kinds | 40 `card_status`; 42 `host_firmware_policy` (task 3; 41 is helm-kvm-guests') |
| Host fault codes | 8 `card_mode`, 9 `host_unrestricted`, 10 `card_no_crypto` (task 2); 11 `host_firmware_policy` (task 3) |
| Host image kinds | 5 `card` |
| Command statuses | 15 `use_redfish_driver` (helm's refusal of `host_power` `on`, beside 14 `busy`; hull never sends either) |
| Ethertypes | 0x88B5 with magic `AKSB` between cards: the IEEE local experimental type the mailbox also uses (magic `AKMB`), on a different link; 0x88B6 is taken by oar-net's OAM. helm's sealed store superblock also starts with `AKSB`, on the eMMC; the two never meet |
| Frame magics | `AKCP` `card_placement` |

`card_placement` is 0xA0 bytes: header, `placement_version`, the
placement, the control card's serial and, for `split`, the data card's,
then the controller's signature. helm applies it only when the serials
match the cards it holds, so a record written before a card swap does
nothing. The card fields of `hardware_identity` take the fixed part's
first reserved byte as `card_count`, followed by one 264-byte entry per
card after the drives; `card_status` and the entries are laid out in
`src/proto/report.hpp`. `boot_image` keeps refusing card images until
task 6 gives them their own assignment, because helm holds one
assignment and boots it on the host.

## Open questions

1. Does the MBF2H332A lose power in host S5 on the R640, and does its
   Arm side survive a host warm reboot? (Task 13.)
2. Does host restriction persist across card power cycles on the pinned
   firmware, or only until the next card boot? (Task 13; helm reapplies
   it either way.)
3. What is the iDRAC9's AC recovery user-delay range? (Task 13.)
4. Which BFB release is the newest with BlueField-2 virtio-net
   emulation, and is its controller's licence compatible with shipping
   it inside our image? (Task 13; if not, the VF fallback in
   `dpu-profiles` becomes the default.)
5. Is a second card bought for the split-placement bench run? (Clark.)
