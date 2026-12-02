# Implementation Plan — DPU hardware profiles

Each task is one PR unless noted. Tasks 1-7 run in the cloud and in
harbor; task 10 needs a BlueField-2 server and Clark's typed go.

- [x] 1. Profiles
  - `profile` directive in helm's configuration; profile byte in the
    `hardware_identity` report (a reserved byte, vector update); the
    provisioning file carries the mailbox transport for hull
  - _Requirements: 1.1, 1.3, 1.5_

- [x] 2. Split the mailbox from its transport
  - `MailboxTransport` under helm's `MailboxDevice` and hull's
    `MailboxClient`; the vfio-user BAR0 server becomes one transport;
    existing mailbox tests run unchanged against it
  - _Requirements: 1.2, 1.4_

- [ ] 3. Ethernet mailbox
  - `EthernetMailbox` frame codec (vectors, fuzz target), helm side on a
    representor, hull side as a userspace virtio-net driver over VFIO
    (preferred) and on `AF_PACKET` (fallback); harbor case on a veth pair;
    hull drops non-mailbox frames and configures no address
  - _Requirements: 2.1-2.5, 8.1_
  - Done: codec, vectors and fuzz target, helm on a representor, hull
    over VFIO, and a netns test on a veth pair (#210, #213, #214).
    Open: hull on `AF_PACKET` and the harbor case.

- [ ] 4. Host power through the BMC
  - `HostPower` interface; `RedfishPower` and `IpmiPower`; BMC
    credentials sealed; harbor case against a Redfish mock; unenrolled
    helm keeps the host off
  - _Requirements: 3.1-3.5, 8.1_

- [ ] 5. HTTP boot from helm
  - `HttpBootServer` (one-client DHCPv4, two-object HTTP) from the image
    cache; stops on hull's first frame; harbor boots OVMF HTTP Boot over
    the veth host port; PCR 15 test
  - _Requirements: 4.1-4.3_

- [ ] 6. Software secure element on the card
  - eMMC paths, permissions and Secure Boot notes for `bluefield2`;
    enrollment as a host with no TPM; controller placement flag
  - _Requirements: 5.1-5.3_

- [ ] 7. Guest NICs on VFs
  - oar-net guest port on a representor (AF_XDP); guest NICs from the
    card's virtio-net controller (preferred) or VFs of PF1 (fallback),
    MAC and spoof check from the card; NIC kind in inventory; harbor
    stand-in with veth
  - _Requirements: 6.1-6.5_

- [ ] 8. Guest volumes on a BlueField-2
  - iSCSI and NVMe/TCP front ends for oar-blk, eswitch
    rule per VF, guest firmware with `IScsiDxe`
  - _Requirements: 7.1-7.2_

- [ ] 9. BlueField-3 checks (paper, before any BlueField-3 is bought)
  - DevEmu for a BAR-only mailbox; fTPM on the chosen card; SNAP-4
    backend interface for oar-blk
  - _Requirements: 2.6, 4.4, 5.4, 6.6, 7.3_

- [ ] 10. Bench run on a BlueField-2 server (needs Clark's typed go)
  - factory state, enrollment, HTTP boot, a guest with a VF and a
    network volume, decommission
  - _Requirements: 8.3_
