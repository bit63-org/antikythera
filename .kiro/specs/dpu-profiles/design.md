# Design Document — DPU hardware profiles

## Overview

```
 commodity server                                   management network
 ┌──────────────────────────────────────────┐        (control VLAN)
 │ host (x86-64) ── hull                     │            │
 │   │ PF0 (host port: mailbox, HTTP boot)   │            │
 │   │ PF1 VFs ──► guests (vfio)             │            │
 │   ▼                                       │            │
 │ BlueField-2 ── Arm: helm, oar-net, oar-blk│── OOB 1GbE ┤ controller link
 │   eswitch, representors                   │── 25GbE ───┤ VPC + storage
 │ BMC ◄── Redfish from helm ────────────────┼────────────┘
 └──────────────────────────────────────────┘
```

On a DPU profile the card plays all three roles of the backplane in one
place: helm (control plane, mgmt port, keys), oar-net (the card's ports
and eswitch) and oar-blk (a network block target on the Arm cores). This
is the backplane's "combined placement" (helm-control-plane Requirement 7)
with in-process bindings, so no sideband segments are needed. The BMC
stands in for the backplane's host power lines.

## Profile interfaces

| Interface | harbor | backplane | bluefield2 | bluefield3 |
|---|---|---|---|---|
| `MailboxTransport` | vfio-user BAR0 | pci-epf / FPGA BAR0 | `EthernetMailbox` on an emulated virtio-net function (fallback: the host port) | DevEmu BAR0 (if confirmed), else `EthernetMailbox` |
| `HostPower` | L1 QEMU process | PERST# / PWR_EN | `RedfishPower` (IPMI fallback) | `RedfishPower` |
| `BootDelivery` | boot disk (virtio-blk) | boot function | `HttpBootServer` on the host port | boot function over SNAP-4 |
| `SecureElement` + attestation | software | discrete TPM | software, eMMC, card Secure Boot | fTPM over OP-TEE |
| Guest NIC | virtio-net (oar-net) | virtio-net (oar-net) | virtio-net emulation (fallback: ConnectX VF), via representor | virtio-net emulation |
| Guest block | virtio-blk (oar-blk) | virtio-blk (oar-blk) | NVMe/TCP and iSCSI target on the card | SNAP-4 NVMe / virtio-blk |

`MailboxDevice` today is both the register file and its BAR0 server.
It splits into the slot state machine (unchanged, already tested) and a
`MailboxTransport` that moves bytes and doorbells. hull's
`MailboxClient` splits the same way. The profile is chosen once, from
helm's `profile` directive and, on the host, from the provisioning file
(a new field, so hull knows which transport to open before it can talk
to helm).

## Ethernet mailbox

- One ethertype (0x88B5, IEEE local experimental) on one host-facing
  function only.
  A frame is `magic 'AKMB' | version u8 | kind u8 (cmd, rsp, event,
  ack) | epoch u32 | doorbell u32 | chunk u16 | chunks u16 | body`.
  A slot (up to the BAR0 slot size) travels in at most a few 1500-byte
  frames. The doorbell counters keep their BAR0 meaning, so a lost
  frame is retried by doorbell value and a duplicate is ignored.
- Ordering and the one-command rule come from the slot state machine
  above it, not from the link.
- Preferred (Clark, 2026-11-30): the card's virtio-net emulation
  presents one extra virtio-net function for the mailbox. hull binds it
  to vfio-pci and drives one receive and one transmit queue from
  userspace, a small virtio 1.x driver that mirrors the device side of
  `oar/virtio`. hull's kernel then needs no network stack at all. NVIDIA
  documents the emulation for BlueField-2 with no license (unlike
  SNAP); the controller ships in the card's BlueField OS image and is
  enabled by `VIRTIO_NET_EMULATION_ENABLE` in the card's firmware
  settings. Newer DOCA releases document it for BlueField-3 only, so a
  BlueField-2 may stay on an older BlueField OS for it.
- Fallback, for a card or BlueField OS without the emulation: hull opens
  the ConnectX host port through the kernel's mlx5 driver and an
  `AF_PACKET` socket bound to the ethertype. mlx5's Ethernet driver
  depends on `CONFIG_INET`, so that hull kernel carries IP code, but
  hull gives the port no address, disables IPv6 autoconfiguration, and
  its nftables ruleset drops every IP frame. That is weaker than "no IP
  stack" and is recorded as such. The frame format is the same, so helm
  does not care which one hull uses.
- Built (task 3): hull.conf's `mailbox <vendor>:<device> packet` names
  the host port; hull-init leaves it to its kernel driver, finds its
  interface and prepares it (`hull/packet_port`: up, no IPv4 address or
  refused, `disable_ipv6`, `arp_ignore 8`), and the agent runs
  `EthernetTransport` over a `PacketLink` on it
  (`--mailbox-transport packet`). The kernel is the `hull-packet`
  variant (`harbor/kernel/hull-packet.config`): IPv4 code, AF_PACKET and
  mlx5, with IPv6, netfilter, bridges and tunnels left out. Instead of an
  nftables ruleset, which needs netfilter and an `nft` in the image, the
  IP code is left with nothing to deliver to: no address, no IPv6, no
  ARP answers, no forwarding.
- Boot (below) always uses the ConnectX host port, because a server's
  own UEFI has a driver for it (the card's option ROM) and none for
  virtio-net.
- DMA: either function DMAs into buffers hull's driver maps, under the IOMMU in
  strict mode. A compromised card can corrupt only those buffers, and
  every command is still signature-checked by hull.

## Host power and boot on a BlueField-2

- `RedfishPower` speaks DMTF Redfish to the BMC over HTTPS: `PowerState`,
  `ComputerSystem.Reset` (On, ForceOff, ForceRestart, GracefulShutdown),
  and `Boot.BootSourceOverrideTarget = UefiHttp` before every power-on
  so the host boots only from helm. IPMI (`chassis power`, `chassis
  bootdev`) is the fallback for BMCs without Redfish.
- `HttpBootServer` runs on the representor of the host port: a DHCPv4
  responder for one client (the host port's MAC) with an RFC 1918 /30
  link, and an HTTP server that serves exactly two objects from the image
  cache: the assigned UKI and the provisioning file. Both are read from
  the chunks checked before boot (server-provisioning design "Host
  images"). It stops when hull's first mailbox frame arrives.
- The provisioning file reaches hull-init over the mailbox link (Clark,
  2026-12-25, option 1 of the note on #217; UEFI HTTP Boot fetches only
  one URI, and an initrd or UKI section would need a loader or a
  per-host UKI). With `server-id mailbox` in hull.conf, hull-init sends
  `provision_request` frames (kind 7, epoch 0, numbered) on the link the
  agent will use, AF_PACKET or its virtio-net driver, and helm's
  EthernetMailbox answers each with a `provision` frame (kind 8) holding
  this boot's frame, set when the boot's image is chosen and cleared
  before the next. Empty answers are waited out, up to
  `--provision-timeout-ms` (30 s). hull-init extends PCR 15 with the
  frame's SHA-256 before decoding it, exactly as for the boot function's
  partition, so the quote binds the same server ID, epoch and floor, and
  every host keeps the one signed UKI. The HTTP server's `/provisioning`
  object is then unused.

## Secure element on a BlueField-2

The software secure element and software attestation (`src/helm/
secure_element.hpp`, `src/helm/attestation.hpp`) run with their files on
the card's eMMC, in a directory only helm can read. The card boots its
own OS under UEFI Secure Boot with our keys enrolled, so a changed helm
image does not start. This is the home-lab concession kythira metal
already allows for hosts with no TPM: enrollment needs an operator-opened
window, and the controller records that the server has no hardware root
of trust, so placement can keep sensitive workloads off it.

## Guest networking on a BlueField-2

In DPU mode the card's Arm side manages the eswitch. Each guest NIC is,
by preference, a virtio-net function from the card's emulation, so a
guest sees the same device on every profile and needs no ConnectX
driver. The card's virtio-net controller creates and hot-plugs it on
helm's request, with the MAC helm sets. Where the emulation is not
available, a guest NIC is a VF of PF1 instead (the host port is PF0 and
carries boot and, in the fallback, the mailbox). Both kinds have a
representor on the Arm side, and that representor is oar-net's guest
port: oar-net reads
it with AF_XDP, applies the mapping table, security groups and Geneve
encapsulation it applies today, and sends on the uplink. The VF's MAC,
spoof check and VLAN are set from the card (`devlink port function`),
(or the virtio-net controller), so the guest cannot change them. Software forwarding on eight A72 cores
is the first step; offloading established flows to the eswitch (TC
flower with Geneve encap, which ConnectX-6 Dx supports) is a later task
that changes no wire format.

Built (task 7, `src/oar/net/guest_port.hpp`):

- A guest NIC on the card is a `GuestPort`: the representor read as a
  `FramePort` (AF_XDP, or AF_PACKET where AF_XDP will not attach; mlx5
  representors have no native XDP, so AF_XDP runs in generic mode) and
  the NIC's `RxPort` in the VSwitch. NetRole numbers guest ports after
  its virtio-net functions, so helm sees `nic_vf` functions either way
  and prepares and cleans them as before. `ak-oar-net --guest-port
  REP,vf | REP,virtio-net,PF[.VF]` names each one.
- The MAC is set from the card on prepare and set back to the function's
  placeholder on clean and at role start: `devlink port function set PORT
  hw_addr MAC` for a VF (PORT looked up once with `devlink -j port show
  REP`), `virtnet modify -p PF [-v VF] device -m MAC` for an emulated
  function. A function that refuses its MAC is not attached. devlink and
  virtnet come from the BFB through `card/vendor.manifest`, like
  mlxconfig and flint.
- Spoof check and VLAN need no setting of their own: with nothing
  offloaded, every frame a function sends reaches oar-net through its
  representor, and the VSwitch already drops a source MAC or IP address
  that is not the NIC's, and tags nothing. The flow offload, when it
  comes, matches the NIC's MAC and addresses.
- The NIC kind (Requirement 6.5) is the card's: helm reads `virtnet
  version` with the other card checks and reports a version as
  `card_virtio_net` and the card's emulation text in
  `hardware_identity`; no version means the card's guest NICs are VFs.
- Emulated functions are static PFs (and their VFs), set in the card's
  firmware (`VIRTIO_NET_EMULATION_NUM_PF`), so the host sees them at boot
  and hull passes them through like VFs; hot-plug would need PCIe
  hot-plug on the host. Their representors are fixed, so oar-net opens
  them once at start.
- harbor's stand-in is a veth pair, the guest's end in the guest's
  namespace, its MAC set with `ip -n NS link set` (`REP,veth,NS:IF`);
  `tests/guest_port_netns.sh` runs DHCP, routed and cross-role traffic
  and a changed guest MAC over it.

hull's open question on VF tokens (hull SR-IOV, PR #135) applies here:
VFs of a vfio-pci PF need a token. On a BlueField-2 the PF stays on
mlx5_core and only its VFs go to vfio-pci, so no token is needed.

## Guest volumes on a BlueField-2

Clark chose this option on 2026-11-30. The alternatives were a SNAP-3
license per card (guests see NVMe, as on BlueField-3) and instance
storage only on BlueField-2 servers.

oar-blk on the Arm cores serves each guest's volumes as a network block
target bound to that guest's NIC: an eswitch rule lets the NIC reach only
the target's address on the card. The block layer under it (XTS with the
volume key, image volumes, the khold and hold initiators) is the one
oar-blk already has; only the guest-facing front end changes from
virtio-blk to iSCSI and NVMe/TCP. Boot volumes use iSCSI because
EDK2's network stack has an iSCSI driver (`IScsiDxe`) and no NVMe/TCP
boot. The guest firmware hull starts is built with it (EDK2 CloudHvX64,
`hull/guest-firmware/`), and the target's IQN, address and the logins
reach it as one fw_cfg file hull writes when helm sends ISCSI_BOOT
(storage-vm-nvme task 17d, `docs/guest-firmware.md`).

Built (task 8, `oar/blk/spdk/attach_keys`, `oar/blk/spdk/iscsi_target`,
the storage target in `oar/net/vswitch.hpp`):

- An NVMe/TCP controller admits one host, the attachment's NQN, with its
  DH-HMAC-CHAP secret (and optionally the controller's, for
  bidirectional authentication). The secrets live in an in-memory SPDK
  keyring module that never writes them to a config or RPC dump and
  wipes them when the attachment goes.
- An iSCSI target per attachment (IQN `iqn.2026-12.org.bit63.kythira:`
  plus the volume ID) admits one initiator name with CHAP, and mutual
  CHAP when asked. SPDK can only configure iSCSI over JSON-RPC, so
  overlay patch 0006 adds a small C API for embedding the target.
- The eswitch rule is oar-net's: the card's VSwitch already sees every
  guest frame, so a NIC reaches the storage target address
  (169.254.169.252, fd00:ec2::252) only on the ports its attachments
  open (3260, 4420), and nothing else on the card. Allowed connections
  are translated to a per-NIC alias address, as for the metadata
  service, and written to a TUN that oar-net creates inside oar-blk's
  network namespace (`--storage-target NETNS`); oar-blk listens there
  and sees which NIC connected from the alias. helm sets a NIC's ports
  with the OarLink request `storage_access` (vendor type 0x28: fn u16,
  ports u8 with bit 0 iSCSI and bit 1 NVMe/TCP, reserved u8): it keeps
  each VM's ports and sends them to every NIC of the VM after the NIC's
  prepare (which leaves the target closed) and again after its net role
  reconnects. Cleaning a NIC closes its access on the role.

The cost is EC2 parity: a guest sees an iSCSI or NVMe/TCP disk instead of
an NVMe device, and an operating system image needs those initiators.
BlueField-3 removes the difference.

## Moving to BlueField-3

Nothing above the profile interfaces changes. A `bluefield3` server:

- presents the mailbox as BAR0 if DOCA's generic PCI device emulation
  can serve a register file with MSI-X and no DMA (checked in a task);
- boots from the boot function and serves volumes over SNAP-4, which
  needs no license on BlueField-3;
- uses the fTPM through the TPM 2.0 code already written for the
  backplane, so it enrolls with attestation and leaves the enrollment
  window behind.

A fleet can hold both profiles. The controller places by the profile
in `hardware_identity`, and moving a server between them is a
decommission and re-enrollment.

## Open questions

1. Which BlueField OS release is the newest that runs virtio-net
   emulation on a BlueField-2? NVIDIA documents no license for it, the
   controller ships in the BFB image, and its source is not public.
   Checked on the first card with `virtnet version`.
2. Does DOCA DevEmu on BlueField-3 serve a BAR-only device without DMA?
3. Which BMCs are in the first rack (iDRAC9 on an R640 has Redfish)?
