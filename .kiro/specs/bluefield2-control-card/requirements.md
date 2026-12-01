# Requirements Document — BlueField-2 as the control-plane card

## Introduction

`dpu-profiles` says what each board-dependent interface does on a
BlueField-2: the mailbox as Ethernet frames, host power through the BMC,
HTTP boot, the software secure element, guest NICs and guest volumes.
It treats the card as a place where helm and the oar roles already run.
This spec covers the card itself as the server's control-plane computer:
what runs on its Arm cores and how it gets there, how it is kept apart
from the host operating system, how helm lives with a card that is
powered by the host's own PCIe slot, how eight Arm cores and 16 GB are
shared between helm and the data plane, and how harbor tests all of it
before a card is in hand.

The target card is the NVIDIA BlueField-2 MBF2H332A (two 25 GbE ports,
eight Cortex-A72 cores, 16 GB DDR4, on-card eMMC, a 1 GbE out-of-band
port), about $270 used. BlueField-3 is out of budget (Clark, 2026-11-30).
The test bench is one Dell R640 (iDRAC9) with one card.

Three facts shape the spec, besides the ones `dpu-profiles` lists:

- The card has no power of its own. It is expected to run only while
  the host is powered on (S0), so helm cannot keep a host powered off
  and wait, as `dpu-profiles` Requirement 3.2 and `cold-start`
  Requirement 3 assume. Task 13 confirms this on the bench.
- The host can, by default, reach the card's console and flash a new
  card image through the card's rshim PCIe function, and change the
  card's firmware settings. The card must lock those out.
- A card reboot removes every PCIe function the card presents, under
  a running host.

### What this spec does not cover

- NIC firmware, ATF and card UEFI updates. The bench pins one set of
  versions; updating them stays out of scope as in `dpu-profiles`.
- BlueField-3, apart from keeping the data card replaceable by one.
- The custom backplane (`backplane-hardware`), still the long-term
  target.
- Placement policy in kythira beyond the capacity the card reports.

## Glossary

- **Card**: the BlueField-2. **Arm side**: its Arm cores and their
  operating system. **Host side**: the PCIe functions the host sees.
- **DPU mode**: the card's embedded-CPU mode, where the Arm side owns
  the NIC and its eswitch (`INTERNAL_CPU_MODEL=EMBEDDED_CPU`).
- **Host restriction**: the card setting that stops the host from
  changing firmware settings, flashing firmware, or using rshim, the
  tracer and the counters (`mlxprivhost ... r` and its options).
- **Card image**: the signed, immutable operating system helm runs on
  the Arm side, built by this repository, kept in two slots (A and B)
  on the eMMC.
- **Control card** and **data card**: in the split placement, the card
  that runs helm and the card (or cards) that run oar-net and oar-blk.
  In the combined placement one card is both.
- **Parked host**: a powered-on host held in its own firmware with no
  boot source answering, which stands in on `bluefield2` for "held in
  reset".
- **Host firmware policy**: the host BIOS settings helm requires (boot
  sources, Secure Boot keys, setup password, power recovery), read and
  written through the BMC's Redfish BIOS resource.

## Requirements

### Requirement 1: The card's mode and identity

**User Story:** As an operator, I want helm to refuse to act as a
server's control plane on a card that is in the wrong mode or lacks
what the data plane needs, so that a mis-set card fails loudly at
enrollment instead of quietly later.

#### Acceptance Criteria

1. On every card boot helm SHALL check that the card is in DPU mode,
   and SHALL refuse to enroll, boot the host or open the mailbox if it
   is not.
2. helm SHALL check that the Arm cores have the cryptography extensions
   (`aes`, `pmull`, `sha2` in `/proc/cpuinfo`). WHERE they are missing
   (a crypto-disabled card), helm SHALL refuse to start oar-blk and
   report it, and the controller SHALL place no network volume on that
   server.
3. helm SHALL add to its `hardware_identity` report: card model and
   PSID, card serial, NIC firmware, ATF and UEFI versions, the running
   card image digest and slot, the virtio-net emulation version (or its
   absence), DPU mode and host restriction state.
4. Requirements 1.1 and 1.2 SHALL be checked again after every card
   boot, and a change since enrollment SHALL raise a host fault.

### Requirement 2: Isolation from the host

**User Story:** As the owner of the control plane, I want the host
operating system, even a compromised one, unable to read, change or
replace what runs on the card, so that a compromised host gains at most
denial of service against helm.

#### Acceptance Criteria

1. helm SHALL apply host restriction with rshim, the tracer, counter
   reads and port ownership disabled for the host, on every card boot,
   before it answers the host's first DHCP request.
2. helm SHALL read the restriction back and SHALL serve neither boot
   nor mailbox while it cannot confirm it: the host stays parked and
   helm raises a host fault.
3. The host SHALL see only the functions helm creates: the host port,
   the mailbox function, and guest NIC functions. No host-visible
   function SHALL map Arm-side memory, the eMMC or the card's console.
4. The card's console SHALL be reachable only on its own UART header,
   and the card image's production variant SHALL run no login on it.
5. The card's out-of-band port SHALL carry only helm's controller link
   and the card's own boot traffic, on the control VLAN.
6. The design SHALL record what the host can still do to the card (reset
   its functions or its slot, withhold power through the BMC policy it
   cannot change) and that each is denial of service only.

### Requirement 3: A card powered by the host

**User Story:** As an operator, I want new, held and cold-starting
servers to stay safe and staggered although helm stops whenever the
host is powered off.

#### Acceptance Criteria

1. On `bluefield2` a host that `server-provisioning` or `cold-start`
   would hold in reset or keep powered off SHALL instead be a parked
   host: powered on, in its own firmware, with helm answering no DHCP
   or HTTP on the host port. This supersedes `dpu-profiles`
   Requirement 3.2 and `server-provisioning` Requirement 1.1's "hold
   the host in reset" on `bluefield2`.
2. helm SHALL require a host firmware policy before it serves any boot:
   UEFI mode, HTTP boot on the host port as the only enabled boot
   source, local disks, USB and PXE boot disabled, Secure Boot on with
   only our keys, a setup password, and the BMC's own management port
   dedicated (no NIC sharing). helm SHALL read the policy through
   Redfish at enrollment and on every card boot, and SHALL keep the host
   parked and raise a host fault on any difference.
3. Powering a host on from off SHALL be done by the controller through
   kythira metal's `redfish` power driver, because helm is not running
   then. helm's `host_power` record (link type 21) SHALL accept `cycle`,
   `hold` (park) and `off`, and SHALL refuse `on` with a reason naming
   the `redfish` driver.
4. WHEN helm accepts `off` THEN it SHALL report the outcome, flush its
   sealed store, and only then ask the BMC to power the host off.
5. The `cold-start` stagger SHALL come from the BMC's power-recovery
   policy: helm SHALL set the host to power on after AC returns, with
   the delay `tier_delay + slot × slot_interval + jitter` from the
   stored `power_policy` record written into the BMC's recovery delay,
   and SHALL itself wait only for whatever part of the delay the BMC
   cannot express.
6. WHERE the card keeps running across a host warm reboot, helm SHALL
   carry on as after any host reboot; WHERE it does not, as after a helm
   restart. Task 13 records which holds on the bench.

### Requirement 4: The card image

**User Story:** As an operator, I want the card to run one signed image
we build, not a general-purpose distribution, so that what controls the
host is small, known and the same on every card.

#### Acceptance Criteria

1. The card image SHALL be a signed aarch64 UKI with a read-only root
   checked by dm-verity, booted by the card's UEFI under Secure Boot
   with only our keys enrolled.
2. Its production variant SHALL contain no shell, no sshd and no package
   manager (as hull, `hull-host-agent` Requirement 1.4). A debug variant
   with a console shell MAY exist and SHALL be refused by enrollment
   outside a bench cell.
3. NVIDIA's closed userspace pieces the card needs (the virtio-net
   emulation controller and its libraries) SHALL be vendored at pinned
   versions with SHA-256 digests and listed in `DEPENDENCIES.md`.
4. The eMMC SHALL hold slots A and B, the sealed store (at least 2 GiB,
   `cold-start` Requirement 1.1) and the image cache, and nothing
   writable outside the sealed store and the image cache.
5. The controller SHALL assign a card image with the existing
   `boot_image` record (link type 25) and a new image kind `card`;
   helm SHALL fetch and verify it like a hull UKI and write it to the
   inactive slot.
6. A new card image SHALL take effect only at the next host power
   cycle, because a card reboot removes the host's functions under a
   running host. helm SHALL never reboot the card on its own while the
   host runs, except through its watchdog (Requirement 6.4).
7. A newly written slot SHALL be booted with a boot counter; IF it does
   not reach the controller and pass its checks within a configured
   time (default 300 s) THEN the card SHALL fall back to the other slot
   on its next boot, and helm SHALL promote a slot only on the
   `keep_image` action (`cold-start` Requirement 2.3) naming its digest.

### Requirement 5: Factory install and recovery

**User Story:** As an operator, I want to put our image on a new card
without the host's help, and recover a card whose slots both fail.

#### Acceptance Criteria

1. A card SHALL get its first image by UEFI HTTP Boot over its
   out-of-band port, of an installer image served by kythira metal's
   boot layer, never by rshim from the host.
2. The installer SHALL write both slots, create the eMMC layout,
   set DPU mode and host restriction, and power the card down for the
   operator's next step.
3. Enrolling our Secure Boot keys in the card's UEFI SHALL be a
   documented operator step at install time, and helm SHALL report
   Secure Boot state so the controller refuses a card without it.
4. WHEN both slots fail to boot THEN the card's UEFI SHALL fall back to
   the out-of-band HTTP Boot, and the boot layer SHALL serve the
   installer only to a card the controller marked for reinstall.
5. A reinstall SHALL keep the sealed store only if the controller asks
   for it; otherwise the server is decommissioned first.

### Requirement 6: Sharing the card

**User Story:** As an operator, I want helm to stay responsive however
hard guests push the data plane, on a card with eight small cores.

#### Acceptance Criteria

1. In the combined placement helm, oar-net and oar-blk SHALL run as
   separate processes in their own cgroups (helm-control-plane
   Requirement 7.2), with exclusive CPU sets and memory limits from
   helm's configuration.
2. The default budget SHALL give helm and the system two cores and at
   least 2 GiB that no data role can use; the data roles SHALL share
   the rest by configuration.
3. A data role that exceeds its memory limit or crashes SHALL be
   restarted alone, reported, and SHALL not stop helm.
4. helm SHALL pet the card's hardware watchdog from its main loop, so a
   hung helm resets the card.
5. helm SHALL report a `card_status` report (new kind 40): temperatures,
   per-core load, memory per role, role restarts, eMMC wear and the
   running and fallback slots, at most once a minute and on change.
6. helm SHALL report the card's capacity (guest NICs, volumes, measured
   packet and IOPS budgets) in its capacity report, so the controller
   does not place more on a server than its card carries.
7. A test SHALL show the mailbox round trip and the controller link
   staying within their timeouts while the data roles run at full load.

### Requirement 7: Combined or split placement

**User Story:** As an operator, I want to run one card that does
everything, or a control card plus data cards, with the same software,
so that helm can have a card to itself when the data plane needs every
core, and the data card can later become a BlueField-3.

#### Acceptance Criteria

1. Both placements SHALL run the same binaries and card image; only
   helm's slot configuration and the sideband binding differ.
2. Neither placement SHALL be required: a server SHALL work with one
   card in the combined placement.
3. In the split placement the control card SHALL hold the host port
   (boot and mailbox) and the controller link; each data card SHALL hold
   guest NICs, the VPC and storage uplinks and oar-blk.
4. The sideband between control and data cards SHALL run over a
   dedicated direct cable between one port of each, as frames of one
   ethertype carrying the same packets as `SocketBinding`, each frame
   authenticated with a key from role enrollment, and SHALL carry
   nothing else.
5. A data card SHALL enroll as one or more roles with its own role
   identity, exactly as a backplane data board.
6. The controller SHALL record each server's placement and cards from
   `hardware_identity`, and SHALL choose the placement of a server that
   holds two cards with a signed `card_placement` record (new link type
   40) that helm applies at the next card boot.

### Requirement 8: Migration between placements

**User Story:** As an operator, I want to move a server from one card to
two and back without losing a guest's identity or data.

#### Acceptance Criteria

1. Moving between placements SHALL keep every guest's MAC, NIC ID,
   private addresses, volumes and keys; only where its functions live
   changes.
2. The migration SHALL be: drain the server (live moves or `evacuate`,
   or stop its guests), power the host off, change cards or
   configuration, power on, let the roles enroll, and let the controller
   send the server's frames again as on any sideband reopen.
3. WHERE a server already holds both cards, the move SHALL need no
   physical change, only helm's configuration and a host power cycle.
4. Both directions SHALL be tested in harbor with guests whose data is
   checked before and after, and the drain SHALL refuse to proceed while
   a guest still runs on the server.
5. A helm restart in place SHALL be tested with guests running, in both
   placements, and SHALL not interrupt guest traffic.

### Requirement 9: Testing before hardware

**User Story:** As a developer, I want to run the card's whole life in
harbor, so that the bench run only confirms what harbor already showed.

#### Acceptance Criteria

1. harbor SHALL offer a `bluefield2` mode where the card is a VM: eight
   vCPUs, 16 GiB, UEFI Secure Boot, an eMMC disk with the real layout,
   its out-of-band port on harbor's datacenter bridge, and the host port,
   mailbox function and guest NIC functions as NIC pairs between the
   card VM and the host's L1 VM.
2. The card VM SHALL run the real aarch64 card image under emulation in
   a scheduled job, and a native-architecture build of the same image
   under KVM in the per-change job.
3. A BMC simulator SHALL serve the Redfish subset helm and kythira metal
   use (power, reset, boot override, BIOS attributes, AC power recovery)
   and SHALL couple power as the bench does: host off stops the card
   VM, AC loss stops both and applies the recovery delay, and a host
   warm reset either keeps or resets the card VM by option.
4. A host restriction stand-in SHALL be able to report "not restricted"
   so the refusal path (Requirement 2.2) is tested.
5. Fault cases SHALL include: card reboot under a running host, helm
   crash, a data role killed for memory, BMC unreachable, host firmware
   policy drift, both card image slots bad, and a lost sideband cable in
   the split placement.

### Requirement 10: The bench

**User Story:** As Clark, I want each step on the real R640 to need my
go, and to answer the open hardware questions before code depends on the
answers.

#### Acceptance Criteria

1. A first bench run SHALL record: whether the card loses power in host
   S5, whether it survives a host warm reboot, whether host restriction
   persists across card power cycles, the virtio-net emulation version
   on the shipped card image, the cryptography extensions present, and
   the iDRAC9 AC power recovery delay range and BIOS attribute names.
2. A second bench run SHALL install the card image, then take the server
   through the `dpu-profiles` task 10 lifecycle and add: host-side
   isolation checks (no rshim device, firmware setting and flash writes
   refused), card reboot handling, a cold start by AC loss, and
   control-plane latency under full data-plane load.
3. A split-placement bench run SHALL need a second card, which is
   Clark's purchase decision.
4. Every bench run SHALL need Clark's typed go in the thread.
