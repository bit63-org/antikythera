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

- [x] 3. Ethernet mailbox
  - `EthernetMailbox` frame codec (vectors, fuzz target), helm side on a
    representor, hull side as a userspace virtio-net driver over VFIO
    (preferred) and on `AF_PACKET` (fallback); harbor case on a veth pair;
    hull drops non-mailbox frames and configures no address
  - _Requirements: 2.1-2.5, 8.1_
  - Done: codec, vectors and fuzz target, helm on a representor, hull
    over VFIO, and a netns test on a veth pair (#210, #213, #214).
    ak-helm runs the `bluefield2` profile with it (`mailbox-link`, now
    required there), and hull runs on `AF_PACKET` (`mailbox ... packet`
    in hull.conf, the `hull-packet` kernel; the veth test prepares hull's
    end the same way). Open: the harbor case.
  - The harbor case is harbor's bluefield2 mode (`harbor/bluefield2.sh`,
    harbor-virt-on-virt): hull's mailbox function (`--host-mailbox
    virtio|e1000e`) talks to helm on the card VM over that link.

- [x] 4. Host power through the BMC
  - `HostPower` interface; `RedfishPower` and `IpmiPower`; BMC
    credentials sealed; harbor case against a Redfish mock; unenrolled
    helm keeps the host off
  - _Requirements: 3.1-3.5, 8.1_
  - Done: the interface, both BMCs, sealed credentials, the Redfish mock
    case (#215), and ak-helm on `bluefield2` (`bmc-redfish`/`bmc-ipmi`;
    `bmc-credentials` seals an operator's file into the store and
    removes it; the host is parked, never powered off, per
    bluefield2-control-card Requirement 3.1) with a netns case against
    the mock (`tests/helm_bluefield2_netns.sh`). Open: harbor's
    bluefield2 VM mode running this helm.
  - harbor's bluefield2 mode now runs this helm against ak-bmc-sim
    (`harbor/bmc_sim.py`), the server's Redfish BMC, which powers the card
    with the host.

- [ ] 5. HTTP boot from helm
  - `HttpBootServer` (one-client DHCPv4, two-object HTTP) from the image
    cache; stops on hull's first frame; harbor boots OVMF HTTP Boot over
    the veth host port; PCR 15 test
  - _Requirements: 4.1-4.3_
  - Done: the server, DHCP and the writer (#217); ak-helm serves it on
    `http-boot`, giving the representor 10.255.255.1/30 itself. The
    provisioning carrier is built: frames 7 and 8 over the mailbox link,
    PCR 15 before decoding (design "HTTP boot"). OVMF HTTP Boot of the
    signed hull UKI is harbor's `bluefield2.sh hull-boot`: a test
    controller assigns it, helm fetches it from a boot layer, and the
    host boots it under Secure Boot with PCR 11 and PCR 15 checked.
    Open: a check that helm stops serving on hull's first frame.

- [ ] 6. Software secure element on the card
  - eMMC paths, permissions and Secure Boot notes for `bluefield2`;
    enrollment as a host with no TPM; controller placement flag
  - _Requirements: 5.1-5.3_
  - Done: the files live on `ak-state` (ext4, `/var/lib/ak`, 0700),
    made by the installer and mounted by ak-card-init; how the master
    key is protected at rest is in bluefield2-control-card's design
    "helm's files: `ak-state`". Open: the enrollment window and
    placement flag are kythira metal's side.

- [x] 7. Guest NICs on VFs
  - oar-net guest port on a representor (AF_XDP); guest NICs from the
    card's virtio-net controller (preferred) or VFs of PF1 (fallback),
    MAC and spoof check from the card; NIC kind in inventory; harbor
    stand-in with veth
  - _Requirements: 6.1-6.5_
  - Done: `oar/net/guest_port` (GuestPort on a FramePort, AF_XDP or
    AF_PACKET; DevlinkVfControl, VirtnetControl, LinkAddressControl),
    NetRole guest-port functions after its virtio-net ones,
    `ak-oar-net --guest-port`, the card's `virtnet version` as
    hardware_identity's `card_virtio_net` flag and emulation text, and
    `tests/guest_port_netns.sh` on veth pairs (design "Guest networking
    on a BlueField-2", "Built"). The commands' output formats are
    checked on the bench card (task 10).

- [ ] 8. Guest volumes on a BlueField-2
  - iSCSI and NVMe/TCP front ends for oar-blk, eswitch
    rule per VF, guest firmware with `IScsiDxe`
  - _Requirements: 7.1-7.2_
  - Built: NVMe/TCP controllers take one host per attachment, its NQN
    and DH-HMAC-CHAP secret (bidirectional optional) held in an
    in-memory SPDK keyring (`oar/blk/spdk/attach_keys`); iSCSI targets
    per attachment with CHAP and mutual CHAP through SPDK patch 0006
    (`oar/blk/spdk/iscsi_target`); the "eswitch rule" is oar-net's
    storage target intercept, 169.254.169.252 / fd00:ec2::252 on ports
    3260 and 4420, opened per NIC (`StorageAccess`) and NATed into a
    TUN in oar-blk's namespace (`ak-oar-net --storage-target NETNS`),
    checked by `tests/guest_port_netns.sh`. helm sets a NIC's ports
    with OarLink `storage_access` (vendor type 0x28): a VM's ports
    (`HelmDaemon::set_storage_ports`) go to each of its NICs on their
    net roles after every prepare and role reconnect. The
    storage-vm-nvme network target (its task 17) reuses all of it.
  - Since built (storage-vm-nvme 17b, 17c): helm's attachment flow for
    target functions calls `set_storage_ports`, hands the target its
    logins (`target_access`) and the guest its half through instance
    metadata (`storage_login`), for any blk role with target functions.
    The card's target can be `ak-storage-vm --targets --target-address
    --target-address6` run in oar-blk's namespace beside `akst0`.
  - Since built (storage-vm-nvme 17d): guest firmware with `IScsiDxe`
    and its iSCSI boot settings (EDK2 CloudHvX64 with a patch, the
    settings through fw_cfg after helm's ISCSI_BOOT).
  - Since built: SPDK cross-built for arm64
    (`.github/scripts/build-spdk.sh --cross aarch64`) and `ak-storage-vm`
    linked against it, checked by the arm64 workflow's storage target
    job.
  - Left: packaging that on the card. `ak-storage-vm` has no card mode
    yet: it wants at least one vfio-user function, hull's notify and
    heartbeat ports, and network-volume trust on its command line, where
    the card has no guest functions, no hull, and its identity in
    `/run/ak/identity`. The card also needs a network namespace for it
    (ak-card-init has no directive for one), a helm slot for its
    sideband, and the card image build carrying the arm64 SPDK tree.

- [ ] 9. BlueField-3 checks (paper, before any BlueField-3 is bought)
  - DevEmu for a BAR-only mailbox; fTPM on the chosen card; SNAP-4
    backend interface for oar-blk
  - _Requirements: 2.6, 4.4, 5.4, 6.6, 7.3_

- [ ] 10. Bench run on a BlueField-2 server (needs Clark's typed go)
  - factory state, enrollment, HTTP boot, a guest with a VF and a
    network volume, decommission
  - _Requirements: 8.3_
