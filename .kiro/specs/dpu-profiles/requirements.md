# Requirements Document — DPU hardware profiles (BlueField-2 now, BlueField-3 later)

## Introduction

The specs so far assume the custom backplane (`backplane-hardware`):
helm on an endpoint board that presents the mailbox as a register file
in BAR0, holds the host's PERST# and power, owns a TPM and talks to the
oar boards over isolated sideband segments. That board is deferred, and
the first real servers will be commodity rack servers with a BMC and an
NVIDIA BlueField DPU in a PCIe slot. BlueField-3 would keep most of the
current design (generic device emulation, free storage emulation, a
firmware TPM), but it is out of budget for now (Clark, 2026-11-30): a
used 25 GbE BlueField-2 costs about $270, a BlueField-3 about $3,000.

This spec adds **hardware profiles**: the parts of helm, hull and the oar
roles that depend on the board sit behind interfaces, and each profile
chooses an implementation. BlueField-2 is the first real profile.
BlueField-3 is specified now so that moving to it later is a profile
change, not a redesign. The harbor and backplane profiles are what the
code does today.

What a BlueField-2 cannot do, from NVIDIA's documentation:

- It cannot emulate an arbitrary PCIe function, so the BAR0 mailbox
  cannot be presented as designed.
- NVMe and virtio-blk emulation (DOCA SNAP-3) is licensed per card. On
  BlueField-3 (SNAP-4) it needs no license.
- fTPM over OP-TEE is BlueField-3 and later only, and the card has no
  discrete TPM.
- It has no per-slot PERST#, power or sideband lines for other cards in
  the server, and no control over the host's own reset. The server's BMC
  has that.

### What this spec does not cover

- The custom backplane, which stays the long-term target
  (`backplane-hardware`).
- GPUs and other host-attached cards on DPU servers. They are passed
  through by hull as today, with no helm-controlled slot power.
- Firmware updates of the DPU (BFB images) and of the BMC.

## Glossary

- **Profile**: one of `harbor`, `backplane`, `bluefield2`, `bluefield3`
  (and `kvm`, from `helm-kvm-guests`);
  fixed per server, reported to the controller, chosen in helm's
  configuration.
- **Host port**: the DPU's host-facing physical function (PF0 of the
  ConnectX), as seen by hull, and its representor on the DPU's Arm side,
  as seen by helm.
- **BMC**: the server's baseboard management controller, reached by
  helm over Redfish (IPMI as a fallback) on the management network.
- **Mailbox transport**: how mailbox slots move between helm and hull:
  BAR0 registers (`backplane`, `bluefield3`, harbor's vfio-user), or
  Ethernet frames on the host port (`bluefield2`).

## Requirements

### Requirement 1: Profiles

**User Story:** As an operator, I want the same helm, hull and oar code
to run on the backplane, on BlueField-2 and on BlueField-3, so that the
fleet can move to newer cards without a rewrite.

#### Acceptance Criteria

1. helm SHALL take its profile from its configuration (`profile NAME`)
   and SHALL refuse to start on an unknown profile or one this build
   does not support.
2. Every board-dependent part SHALL sit behind one interface with one
   implementation per profile: mailbox transport, host power, boot
   delivery, secure element, guest network function, guest block
   function.
3. helm SHALL report its profile in the `hardware_identity` report
   (server-provisioning Requirement 6), so the controller can place only
   what the profile supports.
4. The message formats above the transport (mailbox slots, envelopes,
   link records, MCTP requests) SHALL be the same in every profile.
5. A server's profile SHALL change only through a decommission and
   re-enrollment.

`helm-kvm-guests` adds a fifth profile, `kvm`, for servers with no
supported card: helm runs in KVM guests on the host and the oar roles as
software boards beside them, with its own implementation of every
interface above.

### Requirement 2: Mailbox over the host port (BlueField-2)

**User Story:** As the host's owner, I want helm's channel to hull on a
BlueField-2 to stay a narrow, signed command channel, even though the
card cannot present a register file.

#### Acceptance Criteria

1. On `bluefield2` the mailbox SHALL be carried as Ethernet frames of
   one ethertype between a host-facing function and its representor on
   the card, one slot per
   frame (or a fixed chunking of one slot), with the same slot layout,
   doorbell semantics and one-command-at-a-time rule as the BAR0
   mailbox (helm-control-plane Requirement 1.3-1.5).
2. The host-facing function SHALL preferably be a virtio-net function
   from the card's virtio-net emulation, driven by hull in userspace
   through VFIO, so hull's kernel needs no network stack. WHERE the
   emulation is not available on a card, the fallback SHALL be the
   ConnectX host port under the kernel's mlx5 driver and `AF_PACKET`.
3. hull SHALL configure no IP address on the host port, SHALL accept
   only the mailbox ethertype from it and SHALL drop every other frame.
4. The host SHALL run the IOMMU in strict mode for that function, so
   the card's DMA is limited to the buffers hull's driver maps. This
   replaces helm-control-plane Requirement 1.2 ("no DMA") on
   `bluefield2`, and the spec records it as a weaker property.
5. Commands SHALL still be verified by hull against the controller's
   signature (helm-control-plane Requirement 2), so a frame forged on
   the card is refused as a forged slot is today.
6. On `bluefield3` the mailbox SHALL be the BAR0 register file, presented
   through the card's generic device emulation, if a task confirms that
   emulation can present it without DMA. Otherwise `bluefield3` uses the
   host port transport too.

### Requirement 3: Host power through the BMC

**User Story:** As an operator, I want helm to keep a new host powered
off until it is enrolled, even though the DPU cannot hold the host in
reset.

#### Acceptance Criteria

1. On the DPU profiles helm SHALL drive host power through the BMC
   (Redfish `ComputerSystem.Reset` and power state; IPMI as a fallback)
   for every `host_power` action and for cold start's staggered power-on.
2. An unenrolled helm SHALL keep the host powered off, instead of "held
   in reset" (server-provisioning Requirement 1.1).
3. The BMC's credentials SHALL live in helm's sealed store, and the
   BMC's management port SHALL be on the control VLAN only.
4. The design SHALL record that the BMC joins the trust boundary: it can
   power the host and may reach host memory.
5. WHEN the host powers on while helm is down (the card resets on its
   own, or the BMC is used by hand) THEN hull SHALL find no mailbox
   peer, start nothing, and report through the mailbox once helm
   returns, as after any helm restart.

On `bluefield2` the card is powered by the host's slot, so helm cannot
run while the host is off. `bluefield2-control-card` Requirement 3
replaces 3.2 with a parked host, moves power-on from off to kythira
metal's `redfish` driver, and moves cold start's stagger into the BMC's
AC power recovery delay.

### Requirement 4: Boot delivery

**User Story:** As an operator, I want a BlueField-2 server to boot the
same signed hull UKI and provisioning file, without paying for storage
emulation.

#### Acceptance Criteria

1. On `bluefield2` helm SHALL serve the assigned UKI (server-provisioning
   Requirement 4) to the host's UEFI by HTTP Boot over the host port,
   from its image cache, with the provisioning file as a second, measured
   download, and SHALL serve nothing else on that port.
2. The host's firmware SHALL boot the UKI under Secure Boot, and hull-init
   SHALL extend PCR 15 with the provisioning file's digest exactly as on
   the boot function.
3. After hull starts, helm SHALL stop answering DHCP and HTTP on the host
   port until the next host power-on.
4. On `bluefield3` boot delivery SHALL be the read-only boot function
   (server-provisioning design "The boot function") over storage
   emulation.

### Requirement 5: Secure element

**User Story:** As an operator, I want a BlueField-2 helm to enroll and
hold keys without a TPM, and a BlueField-3 helm to use its firmware TPM.

#### Acceptance Criteria

1. On `bluefield2` helm SHALL use the software secure element and
   software attestation already used by harbor, with its files on the
   card's eMMC, under the card's UEFI Secure Boot.
2. A `bluefield2` helm SHALL enroll only as a host without a TPM: inside
   an operator-opened enrollment window (kythira metal-host-lifecycle
   Requirement 6.2).
3. The design SHALL record that on `bluefield2` the master key exists in
   the card's memory, which relaxes helm-control-plane Requirement 4.1.
4. On `bluefield3` helm SHALL use the card's fTPM through the TPM 2.0
   path already built (`src/helm/tpm2.hpp`, `src/helm/attestation.hpp`).

### Requirement 6: Guest network functions

#### Acceptance Criteria

1. On `bluefield2` a guest NIC SHALL preferably be a virtio-net
   function from the card's virtio-net emulation, passed through by
   hull, so guests see the same virtio-net device as on every other
   profile (Clark, 2026-11-30).
2. WHERE a card cannot run the emulation, a guest NIC SHALL be a
   ConnectX virtual function of the PF beside the host port, passed
   through by hull (hull SR-IOV allow-list).
3. Either way the guest's traffic SHALL reach oar-net through the
   function's representor on the card, and oar-net SHALL apply the same
   mappings, security groups and Geneve encapsulation as today, with the
   representor as its guest port; eswitch hardware offload of
   established flows MAY follow.
4. helm SHALL remain the only source of a guest NIC's MAC, VPC and NIC
   ID (helm-control-plane Requirement 8), set on the card's side.
5. A server SHALL report which guest NIC kind it offers, so the
   controller can place images that lack a ConnectX driver only on
   servers with emulation.
6. On `bluefield3` a guest NIC SHALL be the card's virtio-net emulation.

### Requirement 7: Guest block functions

Clark chose network block over the guest NIC (2026-11-30), over buying
SNAP-3 licenses or limiting BlueField-2 servers to instance storage.

#### Acceptance Criteria

1. On `bluefield2` network volumes SHALL be served to the guest by
   oar-blk on the card's Arm cores as a network block target (iSCSI for
   booting, through the guest firmware's iSCSI driver; NVMe/TCP for data
   volumes), reachable only from that guest's NIC through an eswitch rule.
2. oar-blk SHALL encrypt with the volume's key on the card as today, so
   khold and hold still see only ciphertext and keys never reach the
   host or the guest.
3. On `bluefield3` network volumes SHALL be NVMe or virtio-blk functions
   through SNAP-4, with oar-blk as the backend.

### Requirement 8: Testing

#### Acceptance Criteria

1. The host port mailbox, Redfish power and HTTP boot SHALL run in
   harbor, with a veth pair standing in for the host port and a Redfish
   mock standing in for the BMC.
2. Every profile interface SHALL have unit tests per implementation.
3. A bench run on one real server with a BlueField-2 and a BMC SHALL
   take a host from factory state through enrollment, HTTP boot, a guest
   with a VF and a network volume, and decommission. It needs Clark's
   typed go in the thread.
