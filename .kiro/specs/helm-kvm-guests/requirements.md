# Requirements Document — helm on KVM guests (cardless hosts)

## Introduction

Every profile so far puts helm on separate hardware: the backplane's
control board, or a BlueField DPU (`dpu-profiles`,
`bluefield2-control-card`). A bare-metal server with no supported card
cannot run antikythera at all. Many servers worth using have no card:
the reliant-class workstation, used rack servers bought for the home lab,
and any host where a card is broken, back-ordered or out of budget.

This spec adds a fifth profile, **`kvm`**: helm runs in one or more KVM
guests on the host it controls, and the data-plane roles (oar-net,
oar-blk) run on the host as jailed software boards. It is harbor's layout
moved down one level (Clark, 2026-12-01: "very similar to what we do for
testing on QEMU"):

| | harbor today | `kvm` profile |
|---|---|---|
| hull runs on | L1, a QEMU VM | the bare-metal host |
| helm runs | as a process on L0 | in KVM guests on the host, started by hull |
| oar roles run | as vfio-user board processes on L0 | as vfio-user board processes on the host, jailed by hull |
| tenant guests | L2, Cloud Hypervisor in L1 | L1, Cloud Hypervisor on the host |
| helm-to-oar sideband | `SocketBinding` over Unix sockets | the same, through the helm guest's vsock |
| mailbox | vfio-user BAR0 | the `dpu-profiles` mailbox frames over a Unix socket |

The price is the trust boundary. A card keeps helm's memory and keys out
of the host's reach; a guest does not, because the host is its
hypervisor. The spec records exactly what is lost, what is kept, and how
the controller tells such servers apart.

### What this spec does not cover

- helm running on a different machine from the host it controls. hull
  has no network stack, so a remote helm would need one; that is a
  separate design.
- Live moves of running tenant guests between a `kvm` host and a card
  host. Profile changes drain the server (Requirement 11).
- Confidential-computing guests (AMD SEV-SNP, Intel TDX) beyond a paper
  check; they are an optional hardening, not a requirement.
- Performance parity with a card. Software boards use host cores that
  would otherwise go to tenants; the capacity report says how many.

## Glossary

- **`kvm` profile**: profile value 5 in `hardware_identity`, next to
  `harbor` (1), `backplane` (2), `bluefield2` (3) and `bluefield3` (4).
- **Helm guest**: a KVM guest on the host, run by hull under Cloud
  Hypervisor, whose only job is helm. **Helm group**: the one to three
  helm guests of one host.
- **Active helm guest**: the one helm guest that holds the mailbox, the
  sidebands, the controller link and the helm disk. The others are
  **standbys**.
- **Software board**: an oar role running as a jailed process on the
  host, serving vfio-user functions to tenant guests, as harbor's board
  processes do.
- **Helm disk**: a small block device given to the active helm guest:
  the host's ESP with hull and helm-guest boot slots, helm's sealed store
  and its image cache.
- **Uplink**: the physical NIC port(s) oar-net forwards on.
- **Control port**: the NIC function the active helm guest uses for the
  controller link and the metal boot layer, on the control VLAN.
- **Host TPM proxy**: a filter in hull that forwards a fixed subset of
  TPM 2.0 commands from the helm guest's virtual TPM to the host's TPM.

## Requirements

### Requirement 1: The `kvm` profile

**User Story:** As an operator, I want a server with no supported helm
card to join the fleet with the same helm, hull and oar code, so that I
can use the hardware I have.

#### Acceptance Criteria

1. The profile set (`dpu-profiles` Requirement 1) SHALL gain `kvm`,
   with an implementation of every profile interface: mailbox transport,
   host power, boot delivery, secure element, guest network function and
   guest block function.
2. helm SHALL run the same binary in a helm guest as on a card; only its
   `profile kvm` directive and the interfaces it selects SHALL differ.
3. hull SHALL learn the profile from its provisioning file, as on other
   profiles, and on `kvm` SHALL start the helm group and the software
   boards itself before anything else (Requirement 3).
4. helm SHALL report `kvm` and the trust facts of Requirement 2.6 in
   `hardware_identity`, and the controller SHALL place on a `kvm` server
   only what its placement policy allows for that trust level.
5. A server's profile SHALL still change only through a drain,
   decommission and re-enrollment (`dpu-profiles` Requirement 1.5), with
   the migration paths of Requirement 11.

### Requirement 2: Trust boundary

**User Story:** As the owner of the control plane, I want the weaker
isolation of a guest stated precisely and kept as narrow as the hardware
allows, so that I know what a compromised host can reach.

#### Acceptance Criteria

1. The design SHALL record that on `kvm` the host kernel and hull are
   inside helm's trusted computing base: they can read and change helm
   guest memory and software board memory, including unwrapped volume
   and VM keys in use on that server.
2. Every property that does not depend on separate hardware SHALL be
   kept: hull acts only on controller-signed commands and checks each one
   (`hull-host-agent` Requirement 4); helm stays the only source of a
   guest NIC's identity (helm-control-plane Requirement 8); no tenant
   guest shares a channel, device or socket with helm; key material never
   appears in a mailbox message.
3. A compromised host SHALL reach no other server's keys, certificates
   or commands: the helm guest's certificate, master key and VM keys are
   per server, and controller signatures are verified per server.
4. A compromised helm guest SHALL reach the host only through the
   mailbox socket and hull's command checks, and through the Cloud
   Hypervisor device model of its own guest.
5. WHERE the host has a TPM 2.0, helm SHALL keep its master key, its
   attestation key and its TLS key in that TPM through the host TPM proxy
   (Requirement 7), so a later host compromise cannot copy them off the
   server.
6. helm SHALL report in `hardware_identity`: profile `kvm`, whether keys
   are TPM-held or software-held, and whether the helm guest runs as a
   confidential guest; the controller SHALL record a trust level from them
   (`hosted-tpm`, `hosted-software`).

### Requirement 3: hull starts the helm group and the software boards

**User Story:** As the host's owner, I want hull to start only the helm
and data-plane images it was built to trust, without any command, since
no helm exists yet to send one.

#### Acceptance Criteria

1. On `kvm`, hull SHALL start the helm group and the software boards from
   its signed configuration (`hull.conf` in the UKI) and the provisioning
   file, before it opens the mailbox, and SHALL start no tenant guest
   until the active helm guest has sent a signed command.
2. hull SHALL start a helm guest only from a helm guest image whose
   signature verifies against helm image keys compiled into the hull UKI,
   delivered by the boot loader as a measured file (Requirement 8.3), or
   streamed by the active helm guest for an update in place (Requirement
   10.6) and reported until the next boot measures it.
3. hull SHALL start software boards only from binaries inside its own
   UKI, each in a jail as strict as Cloud Hypervisor's
   (`hull-host-agent` Requirement 9), with only the sockets, memory and
   VFIO devices that role needs.
4. The number of helm guests SHALL default to one and SHALL be changed
   only by a controller-signed `helm_group` command, within a maximum
   compiled into `hull.conf` (default three).
5. hull SHALL never pass a helm guest's devices, sockets or memory to a
   tenant guest, and SHALL refuse a command that names one.

### Requirement 4: CPU and memory for helm and the software boards

**User Story:** As an operator, I want helm to stay responsive however
hard tenants push the host, and I want the cores it uses kept off the
tenants' capacity.

#### Acceptance Criteria

1. Each helm guest SHALL have its vCPUs pinned to dedicated host cores
   from `hull.conf`, which hull SHALL keep out of the tenant core pool and
   out of every software board's CPU set.
2. Each helm guest's memory SHALL be preallocated from huge pages,
   locked, with no balloon and no overcommit, on the NUMA node of the
   control port.
3. Each software board SHALL run in its own cgroup with an exclusive CPU
   set and a memory limit; oar-net's cores MAY busy-poll.
4. The default budget SHALL give the active helm guest two vCPUs on one
   physical core's two threads and 2 GiB, and each standby one vCPU and
   1 GiB.
5. helm SHALL report the cores and memory the profile takes, and hull
   SHALL subtract them from the capacity it reports, so the controller
   never places a tenant on them.
6. A test SHALL show the mailbox round trip and the controller link
   staying within their timeouts while tenant guests and the software
   boards run at full load.

### Requirement 5: The mailbox and sidebands

**User Story:** As a developer, I want the mailbox and sidebands on
`kvm` to be the ones harbor and the BlueField-2 already use, carried over
the simplest channel a guest has.

#### Acceptance Criteria

1. The mailbox SHALL be the `dpu-profiles` mailbox frames (the
   `mailbox_frame` codec), each preceded by its length, over a Unix
   socket on the host, which reaches the active helm guest through Cloud
   Hypervisor's hybrid vsock (guest `AF_VSOCK`, host `AF_UNIX`).
2. hull's kernel SHALL need no vsock or network support for it: the
   vsock device is emulated by Cloud Hypervisor, and hull reads only the
   Unix socket.
3. hull SHALL copy each frame out once and check it exactly as it checks
   an Ethernet mailbox frame before the slot is decoded.
4. Each software board's sideband SHALL be a `SocketBinding` over its own
   Unix socket, reaching the helm guest through its own vsock port; no
   software board SHALL be able to reach another's sideband.
5. The DMA property SHALL be recorded as: helm's mailbox needs no DMA
   into hull at all, but the host can read every helm guest page, so the
   property that matters, keeping helm out of host memory, holds only as
   far as Cloud Hypervisor's device model is correct.

### Requirement 6: Networking

**User Story:** As a tenant, I want my NIC on a `kvm` host to be the same
virtio-net device, with the same VPC, security groups and Geneve
encapsulation, as on any other profile.

#### Acceptance Criteria

1. A tenant guest NIC SHALL be a virtio-net function served by the oar-net
   software board over vfio-user, the device harbor already uses, passed
   to the tenant's Cloud Hypervisor by hull.
2. oar-net SHALL own the uplink through VFIO and drive it from userspace,
   so hull's kernel still needs no NIC driver and no IP stack
   (`hull-host-agent` Requirement 2.3).
3. WHERE no userspace driver exists for a host's NIC, a hull kernel
   fragment for that profile MAY add the NIC's kernel driver with no
   address, IPv6 autoconfiguration off and every IP frame dropped, and
   oar-net SHALL use `AF_XDP`. The design SHALL record this as weaker.
4. The control port SHALL be, by preference, a NIC function of its own
   (a spare port or a function alone in its IOMMU group) passed to the
   active helm guest by VFIO. WHERE a host has no spare function, it SHALL
   be a virtio-net function of oar-net bridged to the control VLAN on the
   uplink, configured from the provisioning file so it works before helm
   has programmed oar-net.
5. The control port SHALL carry only the controller link and the metal
   boot layer's traffic, and SHALL never be passed to a tenant.
6. helm SHALL program oar-net's mappings, security groups and NIC
   identities exactly as on other profiles.

### Requirement 7: Secure element and enrollment

**User Story:** As an operator, I want a `kvm` host with a TPM to enroll
with a hardware root of trust, and one without a TPM to enroll the way
other TPM-less hosts do.

#### Acceptance Criteria

1. WHERE the host has a TPM 2.0, the helm guest SHALL get a virtual TPM
   whose backend is hull's host TPM proxy, and helm SHALL use its TPM 2.0
   secure element and attestation (`src/helm/tpm2.hpp`,
   `src/helm/attestation.hpp`) against it.
2. The proxy SHALL forward only an allow-list of commands (key creation
   and use under helm's own primary keys, quotes, credential activation,
   PCR reads, policy sessions, reading the EK certificate) and SHALL
   refuse everything that could change the host's measurements or
   hierarchies (PCR extend and reset, clear, hierarchy control, NV
   definition outside helm's index range, startup and shutdown).
3. Enrollment SHALL quote the host's PCRs covering firmware, the hull
   UKI, the helm guest image and the provisioning file, so the controller
   attests the whole trusted computing base of Requirement 2.1.
4. WHERE the host has no TPM, helm SHALL use the software secure element
   with its files in the sealed store on the helm disk, and SHALL enroll
   only inside an operator-opened enrollment window (kythira
   metal-host-lifecycle Requirement 6.2), as `bluefield2` does.
5. The sealed store SHALL be the `cold-start` store on the helm disk,
   sealed to the TPM where there is one.
6. The host TPM proxy SHALL be a hull component on every profile, not
   only `kvm`, so that S3 service VMs (`hull-host-agent` Requirement 11)
   get a virtual TPM through it with the same allow-list and an NV range
   of their own, disjoint from helm's.

### Requirement 8: Host boot

**User Story:** As an operator, I want a `kvm` host to boot the hull UKI
and helm guest image the controller chose, from local storage helm
keeps up to date, without depending on the network for an ordinary boot.

#### Acceptance Criteria

1. The host SHALL boot from the helm disk's ESP under UEFI Secure Boot
   with our keys, from boot slots A and B that each hold a hull UKI and
   a helm guest image (the boot disk written by helm, fleet-cells task 9
   option A).
2. helm SHALL write a newly assigned hull UKI (`boot_image` link 25, kind
   `hull`) or helm guest image (new kind `helm_guest`) to the inactive
   slot, with a boot counter, after verifying it as for any host image;
   it SHALL take effect only at the next host power cycle.
3. The boot loader SHALL hand the helm guest image to hull-init as a
   measured extra file, so its digest lands in a PCR the enrollment quote
   covers, and hull-init SHALL verify its signature before starting a
   helm guest.
4. A slot whose helm group does not reach the controller within a
   configured time (default 300 s) SHALL fall back by the boot counter,
   and helm SHALL promote a slot only on `keep_image` naming its digests
   (`cold-start` Requirement 2.3).
5. hull SHALL never mount, read or write the helm disk after the boot
   loader has run; it passes it whole to the active helm guest.
6. A host whose slots both fail, or a new host with an empty helm disk,
   SHALL HTTP-boot an installer from kythira metal's boot layer over the
   control port's NIC, and the boot layer SHALL serve it only to a host
   the controller marked for install.
7. The installer SHALL lay out the helm disk, write both slots and set
   the host's UEFI boot order through the BMC's Redfish BIOS resource
   where there is one, and by `efivars` otherwise.

### Requirement 9: Host power

**User Story:** As the controller, I want to power and reset a `kvm`
host though helm stops whenever the host does.

#### Acceptance Criteria

1. Powering a host on from off SHALL be done by kythira metal's
   `redfish`, `ipmi` or `manual` power driver; helm's `host_power` record
   SHALL refuse `on` with reason `use_redfish_driver`, as on
   `bluefield2`.
2. helm SHALL carry out `cycle` and `off` by relaying a new controller-
   signed `host_power` mailbox command to hull, after reporting the
   outcome and flushing the sealed store; hull SHALL stop the tenant
   guests (or refuse without `force`, server-provisioning Requirement
   3.2), stop the software boards and the helm group, and reboot or power
   off the host.
3. WHERE a BMC is configured, helm SHALL use it for `cycle` and `off`
   when hull does not answer within the command timeout.
4. `hold` SHALL keep the host running hull and the helm group with no
   tenant guest, which is the `kvm` meaning of "held".
5. `cold-start`'s staggered power-on SHALL come from the BMC's AC
   recovery delay, as on `bluefield2` (`bluefield2-control-card`
   Requirement 3.5), or from the host firmware's own AC recovery delay
   where there is no BMC.

### Requirement 10: Helm group, failure and restart

**User Story:** As an operator, I want a crashed or hung helm guest to be
replaced in seconds, and helm's image to be updated, without stopping
tenant guests.

#### Acceptance Criteria

1. Exactly one helm guest SHALL be active at a time. hull SHALL decide
   which one, and SHALL grant the mailbox, the sideband sockets, the
   control port and the helm disk to that guest only.
2. hull SHALL fence a failed active guest by killing its Cloud Hypervisor
   process before granting anything to another guest, so two guests are
   never active together.
3. hull SHALL treat the active guest as failed when its Cloud Hypervisor
   process exits, or when it misses three heartbeats (a new frame kind,
   default every 5 s).
4. On failure hull SHALL hot-plug the control port and the helm disk into
   a standby, if one runs, and hand it the mailbox and sidebands with a new
   epoch; with no standby it SHALL restart the guest in place. It SHALL
   then start a replacement standby up to the configured count.
5. Tenant guests and software boards SHALL keep running through a helm
   failover with their last programmed state, as through a helm restart
   on a card, and the new active guest SHALL take over by the existing
   sideband reopen and mailbox epoch rules.
6. A helm image update SHALL be able to run without a host power cycle:
   the controller asks for a standby on the new image, and hull hands over
   to it as on a failover but with the old guest shut down cleanly first.
   The host still boots the newest promoted image at its next power cycle.
7. A software board that exits SHALL be restarted alone by hull and its
   functions re-attached to their tenants as a hot-unplug and re-plug;
   it SHALL be reported as a host fault and SHALL not stop helm.
8. hull SHALL report every change of active guest, standby count and
   software board restart in a `helm_group_status` report (new kind 41)
   relayed by the active helm guest.
9. The design SHALL record that the helm group guards against helm guest
   faults and allows updates in place; it does not guard against the host
   failing, which takes the tenants with it, as it does with a card.

### Requirement 11: Migration

**User Story:** As an operator, I want to move a server between one helm
guest and several, and between a helm guest and a real card in either
direction, without losing a tenant's identity or data.

#### Acceptance Criteria

1. Moving between one and up to three helm guests SHALL be live, by
   `helm_group` commands, with tenant guests running.
2. Moving a server from `kvm` to a card profile (`bluefield2`,
   `bluefield3`, `backplane`), or from a card profile to `kvm`, SHALL be:
   drain the server (live moves or `evacuate`, or stop its guests),
   decommission it, install or remove the card, and enroll it again under
   the new profile.
3. Every tenant guest's MAC, NIC ID, private addresses, volumes and keys
   SHALL survive either direction, because they live with the controller
   and move with the guest during the drain.
4. A server moved to a card SHALL keep its helm disk only as an empty
   drive returned to the pool after decommission's wipe; a server moved
   to `kvm` SHALL get a helm disk from the installer.
5. Each direction SHALL be tested in harbor: `kvm` to `harbor` and back,
   and `kvm` to harbor's `bluefield2` mode and back once that mode exists,
   with guests whose disks and addresses are checked before and after,
   and the drain refusing while a guest still runs on the server.
6. Growing and shrinking the helm group SHALL be tested with guests
   running and traffic checked for interruptions.

### Requirement 12: Testing

**User Story:** As a developer, I want the `kvm` profile tested end to end
in harbor and on reliant, so that a cardless host works before it is
trusted with tenants.

#### Acceptance Criteria

1. Every new interface implementation (`VsockLink`, `HullPower`,
   `BootDiskWriter`, the host TPM proxy filter, `UplinkPort`
   implementations) SHALL have unit tests, and every new parser of
   untrusted input a fuzz target.
2. harbor SHALL offer a `kvm` mode where L1 runs hull on the `kvm`
   profile: hull starts the helm group as L2 guests and the software
   boards as L1 processes, and tenants run as L2 guests beside them, with
   swtpm as L1's TPM.
3. harbor `kvm` mode SHALL run the full lifecycle: install, enrollment
   (TPM and window), boot from the helm disk, tenants with NICs and
   volumes across two `kvm` servers, image updates, decommission.
4. Fault cases SHALL include: active helm guest killed, hung (no
   heartbeat), and killed during failover; a software board killed;
   proxy refusing a forbidden TPM command; both boot slots bad; BMC
   unreachable during `off`.
5. harbor `kvm` mode SHALL run on reliant, the harbor host, which needs
   Clark's typed go in the thread as any reliant run does. reliant stays
   L0 (it also runs CI runners), so this run is nested.
6. A bare-metal run SHALL take a spare physical host (an R640 without a
   card, or the bench R640 with its card removed) through the lifecycle on
   real KVM, real VFIO and a real TPM. It needs the host and Clark's typed
   go.
