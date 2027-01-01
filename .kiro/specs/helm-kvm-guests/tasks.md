# Implementation Plan — helm on KVM guests (cardless hosts)

Each task is one PR unless noted. Tasks 1-12 run in the cloud and in
harbor. Task 14 runs harbor on reliant and task 15 needs a spare
cardless host; both need Clark's typed go. This spec builds on
`dpu-profiles` tasks 1-3 (profiles, the mailbox transport split, the
Ethernet mailbox frame codec and `FrameLink`) and on harbor's board
processes.

- [x] 1. Numbers and formats
  - re-check the reservations in the design against `main`;
    `Profile::kvm = 5`; `HostImageKind::helm_guest = 6`; `helm_group`
    record (link 27) and `helm_group_status` report (kind 41) codecs with
    vectors and fuzz targets; mailbox commands `host_power` (0x0060) and
    `helm_group` (0x0061); frame kind `heartbeat = 6`; trust fields in
    `hardware_identity`
  - _Requirements: 1.1, 1.4, 2.6, 10.8_

- [x] 2. `VsockLink`
  - length-prefixed `FrameLink` over a Unix stream socket (host) and
    `AF_VSOCK` (guest); hull-side length check before the body; the
    existing Ethernet mailbox tests run over it; fuzz target for the
    length framing; heartbeat frames sent from helm's main loop
  - _Requirements: 5.1-5.3, 10.3_

- [x] 3. hull's helm supervisor
  - `hull.conf` directives (`profile kvm`, `helm-guest`, `helm-control-port`,
    `helm-disk`, `board`, `tpm-proxy`) with parser tests; starts helm
    guests under the existing Cloud Hypervisor jail (direct kernel boot,
    pinned vCPUs, locked huge pages, hybrid vsock); verifies the helm
    guest image signature; `starting/standby/active/fenced` state
    machine; grants move only to an active guest after the old one is
    fenced; tenant cores exclude helm and board cores; capacity report
    subtracts them; no tenant start before the first signed command
  - _Requirements: 1.3, 3.1, 3.2, 3.4, 3.5, 4.1, 4.2, 4.4, 4.5, 10.1, 10.2_
  - As built: `hull/kvm_config.hpp` (the lines, `kvm_tenant_cpus`,
    `kvm_helm_hugepages`), `hull/helm_supervisor.hpp` (image check,
    `JailedHelmGuestLauncher`, `HelmSupervisor`), `VmSupervisor`'s start
    gate. hull-init refuses `profile kvm` until task 5 wires the
    supervisor, the compiled-in helm image keys and the vsock mailbox
    into hull-init and hull-agent.

- [x] 4. Software boards under hull
  - hull starts oar-net and oar-blk as jailed vfio-user servers with
    cgroup CPU sets and memory limits; inventory function kind
    `vfio-user <board> <function>`; `attach_device` passes them with
    `--user-device`; sideband sockets wired to the helm guest's vsock
    ports; board restart with tenant re-attach; host fault on restart
  - _Requirements: 3.3, 4.3, 5.4, 6.1, 10.7_
  - As built: `hull/software_board.hpp` (jailed board launch, cgroup with
    no huge pages, `BoardSupervisor` restarts and `HOST_FAULT`
    device_lost), `hull/sideband_relay.hpp` (vsock stream to the board's
    seqpacket socket), inventory kind `vfio-user`, `vm.add-user-device`,
    per-VM function socket grants, `VmSupervisor::replug_board`. The
    roles' own settings (underlay address, uplink) come with task 8;
    helm's side of the vsock sidebands and the agent wiring with task 5.

- [ ] 5. Failover and the helm group
  - heartbeat loss and CH exit detection; fence by kill; hot-plug of the
    control port and helm disk into a standby; hello with a new epoch;
    restart in place without a standby; replacement standbys;
    `helm_group` command (count, images) within the compiled maximum;
    planned handover with the image streamed from the active guest;
    `helm_group_status` reports
  - _Requirements: 10.1-10.9, 11.1_
  - Built so far (5a): heartbeat loss (`HelmSupervisor::note_heartbeat`,
    `check_heartbeats`, 3 x 5 s after a 60 s grace from promotion), CH
    exit, fence, promotion of a standby or restart in place, replacement
    standbys, and HELM_GROUP verified by `MailboxClient` (server, then
    controller signature) and applied as a resize within the seats.
    Left (5b): standby images and the planned handover with the image
    streamed from the active guest, the `helm_group_status` event to
    helm, and the hull-init / hull-agent wiring (vsock mailbox with a
    hello per promotion, sideband relays, board supervisor, tenant start
    gate), which waits for the BlueField-2 hull PRs that change those
    files.
  - Built (5b-1, hull side): `hull/kvm_host` (KvmHost: the mailbox and
    one sideband per board follow promotion, a hello with each
    promotion's epoch then agent_restarted, heartbeats to the
    supervisor, everything dropped when the active guest is fenced,
    the tenant start gate, board replugs, HullPower), hull-agent's
    `--hull-conf` kvm mode (helm guest image checked against the
    compiled-in helm image keys, AK_HELM_IMAGE_KEYS; tenant CPUs and
    pages net of the seats; CAP_SYS_BOOT kept), and hull-init binding
    the helm group's functions and a VFIO uplink and exec'ing it. Left:
    ak-helm on `kvm` (5b-2), `server-id mailbox` on kvm (the frame over
    the vsock), standby images and the planned handover, and
    `helm_group_status` to helm.
  - Built (5b-2, ak-helm on `kvm`): `profile kvm` is accepted;
    `mailbox-vsock PORT` carries the Ethernet mailbox's frames to hull
    over a `RedialLink` (dials CID 2 again, once a second at most,
    whenever hull hangs up), takes the epoch from hull's hello
    (`EthernetMailbox::follow_hello_epoch`) and sends the heartbeat;
    `slot N vsock:PORT ...` with no ARGV is a board hull runs, reached
    through `VsockBinding`; helm's backplane on kvm powers nothing
    (`HullBackplane`) and `relay_host_power` is on. kvm refuses a host
    process, a boot function, HTTP Boot, the vfio-user and Ethernet
    mailboxes and a BMC. Left: a BMC fallback for the power relay,
    `server-id mailbox` on kvm, standby images and the handover,
    `helm_group_status`.
  - Built (5b-4, `helm_group_status`): hull's `KvmHost` sends
    `HelmSupervisor::status()` with the boards' restarts to the active
    guest as `HELM_GROUP_STATUS` pieces (mailbox event 0x0209) after each
    connection and on every change, and helm's `CommandRouter` reports
    it as kind 41. hull's `MailboxClient` now takes every event type by
    its range: its list had fallen behind `DRIVE_SANITIZED`,
    `SERVICE_VM_STATE` and `DIRECT_DRIVE`, which `send_event` dropped.
  - Built (5b-5, standby images and the planned handover): hull asks
    the active guest for a `helm_group`'s standby image
    (`HANDOVER_ASKED` 0x020A), helm streams its signed `helm_guest`
    image over vsock port 1023 (`helm/image_stream`), hull checks it
    (`hull/helm_image_receiver`) and keeps it by digest, standbys
    restart on it, and with `handover` set hull asks helm to hand over,
    helm flushes and answers `HELM_HANDOVER` (0x0065), and hull moves
    the group to the new image (10 s timeout).
  - Built (5b-6, helm relays `helm_group`): helm's daemon had no
    `on_helm_group`, so a controller's record was decoded and dropped
    and hull's HELM_GROUP path was unreachable. On `kvm` helm now
    verifies it (controller key, this server, a newer `group_version`),
    keeps it in the sealed store (`helm.helm-group`) and relays it to
    hull as HELM_GROUP, again after each agent restart (hull keeps the
    applied group in memory only) and at start from the store.
  - Built (5b-3, the helm disk in helm's daemon): HELM_DISK_BOOT (mailbox
    0x0063) has hull set BootNext and the two slots' order in BootOrder
    for helm (`hull/helm_disk_boot`, efivarfs mounted by hull-init,
    `CONFIG_EFIVAR_FS` in hull's kernel); helm's `RelayedBootControl`
    drives `HelmDiskUpdater` through it, and the daemon feeds the pair
    from the hull and helm guest keepers, keep_image included. ak-helm
    finds the disk by its partition names and refuses helm guest images
    without it or a store.

- [ ] 6. Host TPM proxy
  - TPM 2.0 command filter (allow-list from the design; NV index range;
    PCR extend, clear, hierarchy control, startup and shutdown refused)
    behind Cloud Hypervisor's vTPM socket; unit tests per command class
    against swtpm; fuzz target for command parsing; helm's TPM secure
    element and attestation run unchanged against it; enrollment quote
    covers PCRs 0-7, 11, 13, 15
  - _Requirements: 2.5, 7.1-7.3, 7.5_
  - Built so far (6a): `hull/tpm_filter` (allow-list by command code,
    owner / endorsement / null only, NV writes in the proxy's range and
    reads also in the TCG EK certificate range, Startup and Shutdown
    answered by hull) and `hull/tpm_proxy` (swtpm's control channel as
    Cloud Hypervisor speaks it, one `/dev/tpmrm0` context per VMM
    connection, non-blocking in hull's loop), a vTPM on every helm guest
    from hull.conf's `tpm-proxy` line, unit tests per command class
    against swtpm, and `fuzz_tpm_proxy`.
    Left (6b): helm has no TPM-backed `SecureElement` yet
    (`helm/tpm2.hpp` is the enrollment wire format, and the only secure
    element is the software one), so "helm's TPM secure element and
    attestation run unchanged against it" needs that element built
    first; the enrollment quote's PCR selection (0-7, 11, 13, 15) is the
    controller's, set in kythira metal.

- [ ] 7. Software secure element on `kvm`
  - software secure element files in the sealed store on the helm disk;
    enrollment window only; trust level `hosted-software` reported and
    recorded; kythira metal placement can require card-backed servers
    (a kythira-side note or PR as needed)
  - _Requirements: 2.6, 7.4_
  - Built so far (7a): helm's hardware identity reports `key_custody`
    (software unless helm's secure element is the TPM) and `guest_flags`
    on profile `kvm`, and only there. The kythira side is kythira PR
    #1338: metal-host-lifecycle Requirement 6.7-6.9 add trust levels
    `hosted_tpm` and `hosted_software`, the window endpoints
    `POST /v1/enroll/window` and `/v1/enroll/renew/window`, and a
    placement requirement `trust: tpm` (kythira metal task 21).
    Left (7b): helm's window enrollment client for those endpoints,
    once kythira builds them, and helm.conf on `kvm` requiring `store`
    (the secure element's files on the helm disk) when helm's `kvm`
    profile is turned on.

- [ ] 8. Uplinks
  - `UplinkPort` interface in oar-net; `VfioVirtioUplink` (userspace
    virtio 1.x driver over VFIO, sharing code with hull's virtio-net
    mailbox driver); `XdpUplink` and its hull kernel fragment; the
    `VfioPmdUplink` scaffold behind QUIET `AK_HAS_DPDK` with its
    `DEPENDENCIES.md` entry; the first real NIC's implementation follows
    open question 1
  - 8a built: `UplinkEndpoint` (IPv6 VTEP with its own neighbor
    discovery on a `FramePort`), `ak-oar-net --uplink`, veth test in
    kernel-interop
  - 8b built: `VfioVirtioUplink` on hull's virtio-net driver in raw mode
    (rings up to 256, any ethertype, batched sends), the driver and VFIO
    access moved into the shared `ak_host_pci` library,
    `ak-oar-net --uplink vfio:BDF`
  - 8c built: `VfioPmdUplink` behind QUIET `AK_HAS_DPDK` (pkg-config
    `libdpdk`, vcpkg `dpdk` feature, `DEPENDENCIES.md`), one queue each
    way, tested on DPDK's `net_ring`; `ak-oar-net --uplink dpdk:BDF`,
    the role polling an underlay that has no fd. Left: the `XdpUplink`
    hull kernel fragment (after the BlueField-2 kernel changes land),
    and the first real NIC (open question 1)
  - 8d built: the `XdpUplink` hull kernel, variant `hull-xdp`
    (`harbor/kernel/hull-xdp.config` on top of `hull-packet`: the mlx5
    Ethernet driver with IPv4 code and no IPv6, plus `BPF_SYSCALL` and
    `XDP_SOCKETS`, no BPF JIT since hull has no modules), checked by
    `check-config.py` and resolved in CI's kernel job. Left: the first
    real NIC (open question 1)
  - _Requirements: 6.2, 6.3_

- [ ] 9. Control port
  - VFIO control port on the active guest, moved on failover; IOMMU-group
    check; oar-net's fixed control-VLAN function from the provisioning
    file for single-port hosts, which helm cannot remove or give away
  - 9a built (hull): `helm_functions()` gives the active guest the helm
    disk and the control port, each PCI one required alone in its IOMMU
    group, or oar-net's control function by its socket; they move with
    promotion. `resolve_board_uplinks()` turns oar-net's uplink into
    `--uplink vfio:BDF` (virtio), `dpdk:BDF` or the xdp netdev, and the
    board's jail owns a VFIO uplink's group while it runs; a VLAN control
    port adds `--control-vlan N --control-function <socket>`. hull.conf
    is the provisioning file that carries it
  - 9b built (oar-net): `ControlPort` bridges a virtio-net function of
    the role's own to the control VLAN on its `UplinkEndpoint` (guest
    frames tagged on the way out, that VLAN's frames untagged on the
    way in, guest-tagged 802.1Q/802.1ad frames dropped);
    `ak-oar-net --control-vlan N --control-function SOCKET
    [--control-mac MAC]`, only with `--uplink`. The function is outside
    the VSwitch, so no helm mapping names it. Left: the hull-init and
    agent wiring that calls 9a (with 5b)
  - _Requirements: 6.4, 6.5_

- [ ] 10. Helm disk, boot slots and installer
  - `BootDiskWriter`: ESP layout, slots A and B with hull UKI plus
    `helm-guest.img` extra file, loader one-shot entry with boot counter,
    fallback, promotion on `keep_image` naming both digests; hull-init
    verifies the extra file and hands the disk whole to the active guest;
    partition fallback through virtio-blk; installer image served by the
    metal boot layer to marked hosts only, setting boot order by Redfish
    `Bios` or `efivars`
  - 10a built: `HelmDiskUpdater` (helm disk layout by partition name,
    the hull UKI and helm guest image written as a pair to the inactive
    slot's ESP files, UEFI `BootNext` one-shot with fallback, promotion
    once keep_image named both digests within 300 s), `boot_image`
    accepts kind `helm_guest`, hull's default image path is the stub's
    `/.extra/sysext/helm-guest.raw`. Left: helm daemon wiring with the
    `kvm` profile (7b), hull-init end to end on the hull UKI (#265)
  - 10b built: `ak-host-install` (IOMMU group check of `--check-device`
    functions first, helm disk GPT planned by `plan_helm_disk_layout`,
    store and state kept on request, ESP and state formatted, both
    slots written, `ak-helm-a`/`-b` first in BootOrder by `efivars`),
    sharing the card installer's GPT, boot entry and store rules through
    `InstallProfile` and its /init helpers (`card/install_support`).
    Left: Redfish boot order where the firmware resets `efivars`, and
    the metal boot layer's marked-host rule (kythira)
  - 10d built (Redfish boot order): on a kvm host whose helm.conf names
    a Redfish BMC, helm puts the primary slot's entry, then the other's,
    first in the BMC's `Boot.BootOrder` (matched by the BootOptions'
    DisplayName `ak-helm-a`/`-b`, PATCHed with the system's ETag) after
    each of hull's HELM_DISK_BOOT answers that names a new primary;
    a failure is tried again on hull's next answer. hull's efivars
    writes stay, so hosts without a BMC are unchanged. The installer
    itself still sets only efivars (it has no BMC credentials; helm does
    it on its first boot). Left: `BootNext` through the BMC for firmware
    that also drops that variable
  - 10c built: `hull/build-installer.sh` (installer UKI on the new
    x86_64 `host-installer` kernel variant: the card installer kernel
    plus NVMe and AHCI), `hull/install-smoke.sh` in CI's hull-image job
    (OVMF: the installer writes a blank disk and its boot entries, the
    disk then boots slot A through them), and hull-init on `kvm`
    matching the delivered helm guest image to its descriptor and
    printing PCR 13 before it stops for task 5b
  - _Requirements: 8.1-8.7_

- [ ] 11. `HullPower`
  - `host_power` relayed as a signed mailbox command; hull stops tenants
    (or refuses without `force`), boards and the helm group, then reboots
    or powers off; `on` refused with `use_redfish_driver`; BMC fallback
    for `off` and `cycle`; `hold` on `kvm`; AC recovery delay from
    `power_policy`
  - _Requirements: 9.1-9.5_
  - Built (11a): `hull/hull_power` (HullPower behind MailboxClient's
    verified HOST_POWER: server, signature, then the shared sequence
    floor; `ok` first, tenants and boards stopped at once, the helm
    group after a 5 s grace, then sync and reboot or power off) with
    stop methods on VmSupervisor, BoardSupervisor and HelmSupervisor;
    helm's `relay_host_power` (on, hold, the HOST_POWER relay ahead of
    queued commands, hull's answer as the outcome, BMC fallback on
    silence). Left: hull-agent and ak-helm wiring with the rest of the
    `kvm` wiring (task 5b; ak-helm still refuses `profile kvm`), and the
    AC recovery delay, which already comes from `power_policy` through
    the BMC wherever helm has one (bluefield2-control-card task 4)
  - Built (11b, the BMC fallback on `kvm`): helm.conf may name a kvm
    host's BMC (`bmc-redfish` or `bmc-ipmi`, with the store for its
    credentials); ak-helm opens it only as `relay_fallback`, with no
    boot override and not as the backplane, and runs without the
    fallback if the BMC cannot be opened at start. Left: the AC
    recovery delay on `kvm` (helm's guest restarts under a running
    host, so the BMC's LastResetCause does not say what a cold start
    is there).

- [ ] 12. harbor `kvm` mode, scenarios, faults and migration paths
  - topology `profile: kvm`; L1 with control and uplink NICs, a helm disk
    and swtpm; two `kvm` servers; full lifecycle (install, enrollment by
    TPM and by window, boot from the helm disk, tenants with NICs and
    volumes across servers, image updates at power cycle and in place,
    decommission); faults (active guest killed, hung, killed during
    failover; board killed; forbidden TPM command; both slots bad; BMC
    unreachable); helm group grown and shrunk with traffic checked;
    migration `kvm` to `harbor` and back, and to `bluefield2` mode and
    back once `bluefield2-control-card` task 10 exists, with guest
    checks before and after and the drain refusing while a guest runs;
    load test of Requirement 4.6. May split into several PRs.
  - _Requirements: 4.6, 11.2-11.6, 12.1-12.4_
  - 12a built: the real helm guest image. `hull/build-helm-guest.sh`
    (ak-card-init as /init, `hull/helm-guest-init.conf`, ak-helm and an
    `--etc` with its kvm helm.conf, built into the new x86_64
    `helm-guest` kernel variant's vmlinux with a PVH entry; unsigned
    descriptor from ak-image-pack), `harbor/kernel/build.sh
    --initramfs`, and `hull/helm-guest-smoke.sh` in CI's hull-image job
    (QEMU boots the image as its kernel to helm serving its vsock
    mailbox). The installer smoke now installs this image instead of
    random bytes. Left: the harbor `kvm` mode itself (L1 on nested KVM,
    hull starting the guests under Cloud Hypervisor) and its scenarios
  - 12b built: `harbor/kvm.sh` (keys, build, install, up, smoke, down)
    and the `harbor kvm` workflow, gated on a harbor runner. One
    cardless server L1 installs its helm disk with the host installer,
    boots slot A's hull image under Secure Boot with swtpm, and hull
    starts helm guest 1 under Cloud Hypervisor with the helm disk passed
    through. hull-agent logs the group's launches, failures, promotions
    and fences and the mailbox connecting. Running it here found and
    fixed six hull bugs no test reached: the agent never got
    `--firmware` (the kernel stops passing init arguments at a second
    `--`); a failed launch left its run directory, so every retry
    failed; `/dev/kvm` was root's only; the agent, without
    CAP_DAC_OVERRIDE, could not reach a VMM's API socket (now the
    agent's, passed as fd 3) or its run directory (now root's with the
    VM's group); and L1's emulated IOMMU needs `aw-bits=48`. Under TCG
    the guest is promoted but too slow to dial the mailbox before the
    fence, so `smoke` needs nested KVM: task 14. Left: two servers, the
    lifecycle, faults, resize and migration scenarios.
  - 12c built: two `kvm` servers and the helm group resize.
    `harbor/kvm.sh build --pair` builds servers 7 and 8 (the second in
    `server-8/`, sharing keys and kernel build trees, each hull.conf with
    a standby seat), and `pair`, the `harbor kvm` workflow's new job,
    boots both with a test controller each: hull's one-guest group
    reaches the controller as `helm_group_status`, then a signed
    `helm_group` grows it to an active guest and a standby and another
    shrinks it back, on both servers at once. ak-test-controller gained
    `helm-group VERSION GUESTS` and `wait-helm-group GUESTS`. Writing it
    found that helm dropped every `helm_group` record (5b-6). Left: the
    lifecycle, tenants across servers, faults, the planned handover
    (it needs a second helm guest image in the boot stores) and
    migration scenarios.

- [x] 13. Confidential helm guest check (paper)
  - whether Cloud Hypervisor's KVM backend runs SEV-SNP (EPYC 7003, as
    in reliant) or TDX guests with direct kernel boot and vsock; what the
    attestation report would add to enrollment; results written into
    this design
  - _Requirements: 2.6_
  - As checked: written up under the design's Trust boundary. SEV-SNP
    runs on KVM since Cloud Hypervisor v52, but through IGVM firmware
    that loads the kernel over `fw_cfg`, not PVH direct boot, and only
    in a build with the `igvm` and `sev_snp` features; TDX was removed
    in v55. vsock and VFIO under SNP are unknown until a bench run. The
    report would let the controller check the helm image and memory
    encryption without trusting the host. Out of scope for now.

- [x] 14. harbor `kvm` mode on reliant (needs Clark's typed go)
  - task 12's scenarios on reliant's nested KVM, reliant staying L0
  - _Requirements: 12.5_
  - As built: Clark's go 2026-12-26. Four runs of `harbor kvm` on
    reliant's runner; the fourth (PR #330) passed the smoke, with
    helm guest 1 promoted and its helm dialling the mailbox. The
    earlier runs found: the helm-guest kernel lacked `X86_X2APIC`
    (Cloud Hypervisor's MADT lists vCPUs only as x2APIC entries), so
    it never brought up its CPUs (#328, which also puts a debug
    guest's serial on the console and prints the console tail when
    the smoke fails); L1's virtio functions bypassed the vIOMMU, so the
    helm disk stalled (`disable-legacy=on,iommu_platform=on`, #330); a
    boardless `kvm` helm.conf was refused as "missing slot", and
    ak-card-init looked only for `ak-state` where a helm disk has
    `ak-helm-state` (both #330). Left: task 12's two-server, lifecycle,
    fault, resize and migration scenarios.

- [ ] 15. Bare-metal run (needs a spare cardless host and Clark's typed go)
  - install, enrollment with the host TPM, tenants with NICs and volumes,
    failover, image update in place, power cycle, decommission; measured
    core and memory cost of the profile written into the design
  - _Requirements: 12.6_
