# Design Document — helm on KVM guests (cardless hosts)

## Overview

```
 bare-metal host (x86-64, no supported helm card)                control VLAN
 ┌──────────────────────────────────────────────────────────────┐     │
 │ UEFI ── helm disk ESP: slot A|B = hull UKI + helm guest image │     │
 │                                                              │     │
 │ hull (no IP stack, no NIC driver)                            │     │
 │  ├─ helm supervisor                                          │     │
 │  │   ├─ CH: helm guest 1 (active)  vCPU pinned, 2 GiB locked  │     │
 │  │   │     vsock ─ mailbox.sock, sideband-net.sock, -blk.sock │     │
 │  │   │     vTPM ── host TPM proxy ── /dev/tpmrm0              │     │
 │  │   │     VFIO: control port ───────────────────────────────┼─────┤ controller link
 │  │   │     VFIO: helm disk                                   │     │
 │  │   └─ CH: helm guest 2 (standby, optional), guest 3         │     │
 │  ├─ software board: oar-net  (jail, cores 2-5)               │     │
 │  │     VFIO: uplink NIC (userspace driver) ──────────────────┼─────┤ VPC, storage
 │  │     vfio-user: tenant virtio-net functions                │     │
 │  ├─ software board: oar-blk  (jail, cores 6-7)               │     │
 │  │     vfio-user: tenant virtio-blk functions                │     │
 │  └─ CH: tenant guests (vfio-user NICs and disks, VFIO GPUs)   │     │
 │ BMC (optional) ◄── Redfish from kythira metal and helm ──────┼─────┘
 └──────────────────────────────────────────────────────────────┘
```

This is harbor with the levels shifted down by one. In harbor, L0 runs
helm and the board processes and L1 is the host. On `kvm`, the host runs
hull directly, hull runs helm in guests and the board processes beside
them, and the tenants are hull's ordinary guests. The role code is the
code harbor already runs; what is new is the supervisor in hull that
starts and fences helm guests, the boot path through a disk helm writes,
the TPM proxy, the uplink driver, and the profile's interface
implementations.

## Profile interfaces

The `dpu-profiles` table gains a column:

| Interface | `kvm` |
|---|---|
| `MailboxTransport` | `EthernetMailbox` frames over `VsockLink` (Cloud Hypervisor hybrid vsock: `AF_VSOCK` in the guest, `AF_UNIX` on the host) |
| `HostPower` | `HullPower`: controller-signed `host_power` relayed to hull for `cycle` and `off`; `RedfishPower` as fallback; `on` refused (`use_redfish_driver`) |
| `BootDelivery` | `BootDiskWriter`: helm writes slot A or B of the helm disk's ESP; installer by HTTP boot from the metal boot layer |
| `SecureElement` + attestation | TPM 2.0 through the host TPM proxy; software secure element with an enrollment window where there is no TPM |
| Guest NIC | virtio-net over vfio-user from the oar-net software board |
| Guest block | virtio-blk over vfio-user from the oar-blk software board |

Profile value `kvm = 5` (`ak::proto::Profile`, after `bluefield3 = 4`).

## Trust boundary

| Property | backplane / BlueField | `kvm` |
|---|---|---|
| helm memory hidden from the host | yes | no: the host is the hypervisor |
| keys in use (VM keys, volume keys) hidden from the host | yes | no: they are in helm guest and oar-blk memory |
| master, attestation and TLS keys non-exportable | TPM (backplane) or no (`bluefield2`) | yes with a host TPM, no without |
| hull acts only on controller signatures | yes | yes |
| a compromised helm reaches host memory | no (no DMA / IOMMU strict) | only through a Cloud Hypervisor or KVM bug |
| a compromised host reaches other servers | no | no |
| tenants share a channel with helm | no | no |
| what a compromised host gains on its own server | denial of service | the server's control plane: its guests' data and keys in use |

The design does not pretend otherwise. What it keeps is blast radius: a
compromised `kvm` host owns that server and the tenants on it (which it
already could, being their hypervisor) and nothing else, because every
credential helm holds is per server, and every command still carries the
controller's per-server signature. With a TPM, even the server's own
long-lived keys cannot be copied off and replayed after the compromise is
cleaned up by a decommission.

The controller records `trust = hosted-tpm` or `hosted-software` and
placement treats them as it treats `trust = window` from kythira metal:
a tenant or volume can require card-backed servers.

A confidential helm guest (SEV-SNP on the EPYC 7003 series in reliant,
TDX on newer Xeons) would hide helm's memory from the host again, though
not oar-blk's, since software boards must share memory with tenants. It
depends on Cloud Hypervisor's KVM support for it, so it is a paper check
(task 13), not a requirement.

- As checked (task 13, 2026-12-28, from Cloud Hypervisor's release notes
  and pull requests; nothing here was run):
  - SEV-SNP on KVM landed in Cloud Hypervisor v52 (PR #7942): private
    memory in `guest_memfd` (host kernel 6.8 or later for the API, 6.11
    or later for KVM's SNP host support), launched with
    `--platform sev_snp=on --igvm <firmware> --kernel <image>`, the
    firmware being an IGVM-wrapped Oak stage0 that loads the kernel,
    initramfs and command line over `fw_cfg`. Measured boot (PR #8123)
    puts their hashes in the launch measurement and accepts a signed ID
    block. v55 added CPU hotplug and requires ACPI tables over `fw_cfg`.
    Launch measurement still depends on the vCPU count (issue #9091,
    open when checked).
  - So it is not direct kernel boot as helm guests use it today: the
    PVH `vmlinux` with its initramfs built in would become a bzImage plus
    initramfs behind stage0, and the guest kernel gains
    `AMD_MEM_ENCRYPT` and `SEV_GUEST`. The `cloud-hypervisor-static`
    release binary harbor pins (v54) is built without the `igvm` and
    `sev_snp` features (`--platform` lists no `sev_snp`), so hull would
    carry its own build.
  - TDX is not available: v55 removed Intel TDX support pending a new
    implementation. It is also moot for the planned bench, whose
    R640s (Xeon Scalable first generation) have neither TDX nor SNP;
    only an EPYC 7003 or later host such as reliant can run SNP.
  - Not shown by any source and left for a bench check: vsock, the
    helm disk and control port passed through by VFIO, and the vTPM
    under SNP. Each needs DMA to shared (bounce-buffered) guest memory
    and was not called out as working or broken. Software boards stay
    outside the confidential boundary either way, as above.
  - What the attestation report would add to enrollment: helm asks the
    AMD secure processor (`/dev/sev-guest`) for a report whose 64-byte
    `REPORT_DATA` holds a hash of its enrollment key and the
    controller's nonce. The report carries the launch measurement (hull's
    helm-guest image: kernel, initramfs, command line), the guest policy
    (debug off, no migration agent), the platform TCB versions and the
    chip ID, signed by the chip's VCEK, which chains to AMD's ARK and
    ASK. The controller could then check, without trusting the host,
    that this exact helm image runs with memory the host cannot read on
    a genuine AMD part at a known firmware level; today PCR 13 is
    extended by hull, so a compromised host can fake it. It would be a
    third trust value beside `hosted-tpm` and `hosted-software`
    (`hardware_identity` `guest_flags` bit 0 set), and kythira metal's
    enrollment would verify the VCEK chain and the measurement against
    the signed image. It does not make the host TPM's sealed keys
    private to the guest (the TPM proxy is the host's), so key custody
    would want a guest-owned vTPM (an SVSM) as well, and the host keeps
    denial of service and every tenant's memory.
  - Verdict: possible on reliant-class AMD hosts with a self-built Cloud
    Hypervisor and an IGVM boot path, not with what hull ships now. It
    stays out of scope; picking it up means a spec amendment (IGVM image
    format, attested enrollment in kythira metal, a bench run of vsock
    and VFIO under SNP).

- As built (task 6a, `hull/tpm_filter.hpp`, `hull/tpm_proxy.hpp`):
  - The proxy is swtpm's control channel, not a new protocol: Cloud
    Hypervisor's `tpm.socket` connects to it and hands over the data
    channel with `CMD_SET_DATAFD`, and hull answers every control request
    itself. The capabilities it reports leave out state blobs, so Cloud
    Hypervisor never snapshots or migrates a host TPM; hashing (TPM 1.2
    DRTM, which would extend PCR 17) and anything else end the session.
  - TPM2_Startup is answered TPM_RC_INITIALIZE (Cloud Hypervisor sends
    Startup(CLEAR) at boot and accepts that answer) and TPM2_Shutdown
    success; neither reaches the host's TPM.
  - Each VMM connection opens its own `/dev/tpmrm0`, so the resource
    manager keeps guests' objects and sessions apart and flushes them
    when the VMM goes. `/dev/tpmrm0` opened `O_NONBLOCK` signals the
    response by POLLIN, so the proxy runs in hull's poll loop like the
    sideband relay, with no thread and one command in flight per guest.
  - NV reads may also name the TCG EK certificate indices
    (0x01C00000-0x01C07FFF). NV_ReadLock counts as a write, since locking
    the EK certificate would lock it for the whole host. EvictControl is
    refused: helm's primaries are re-created from their templates, so
    nothing in a guest needs a persistent handle.
  - Every helm guest gets a vTPM, not only the active one: a vTPM cannot
    be hot-plugged, and a promoted standby has to unseal at once.

## hull's helm supervisor

hull-init already reads `hull.conf` and the provisioning file. On `kvm`
it starts a supervisor, before the agent opens the mailbox:

```
# hull.conf additions (inside the signed UKI)
profile kvm
helm-guest cpus 0,48 standby-cpus 1,49 memory 2048 standby-memory 1024 max 3
helm-control-port pci 0000:19:00.1          # or: helm-control-port oar-net vlan 10
helm-disk pci 0000:3b:00.0                  # whole device, alone in its IOMMU group
board oar-net cpus 2-5 memory 4096 uplink pci 0000:19:00.0 driver vfio
board oar-blk cpus 6-7 memory 6144
tpm-proxy /dev/tpmrm0 nv-range 0x01c10000-0x01c100ff
```

- A helm guest is a Cloud Hypervisor VM with: the helm guest UKI as its
  kernel (direct kernel boot, so no guest firmware), huge-page memory
  with `prefault=on`, pinned vCPUs, a vsock with a hybrid Unix socket, a
  virtual TPM whose socket is the proxy, and, on the active guest only,
  the control port and helm disk by VFIO. The guest's own root is the
  read-only image in the UKI; it has no disk until it is active.
- hull's jail for Cloud Hypervisor (seccomp, namespaces, no filesystem
  but its sockets) is reused unchanged.
- The supervisor owns a small state machine per guest:
  `starting → standby → active → fenced`, and grants (mailbox socket,
  sideband sockets, control port, helm disk) move only to an `active`
  guest after the previous active is `fenced`.

- As built (task 3, `hull/kvm_config.hpp`, `hull/helm_supervisor.hpp`):
  - `helm-guest` takes `cpus`, `memory`, and with `max 2` or `3` one
    `standby-cpus` list per standby separated by `/` (`1,49/2,50`) and
    one `standby-memory`; `image` names the delivered file (default
    `/.extra/sysext/helm-guest.raw`, descriptor beside it with
    `.akhi.raw`; task 10 moved it there from `/.extra/helm-guest.img`). A guest
    keeps its seat for life: a promoted standby stays on its own CPUs and
    the replacement takes the freed seat. Guest IDs are seat numbers
    1-3, and their VMMs use VM IDs `0xFFFFFFFFFFFFFF00 | id`, which
    `CREATE_VM` refuses (`conflict`).
  - `profile kvm` replaces the `mailbox` line. Every seat and board CPU
    leaves the tenant set (`kvm_tenant_cpus`), so the allocator also
    refuses any core with a held-back thread, and helm seats' 1 GiB pages
    come off the tenant pool (`kvm_helm_hugepages`). hull has no capacity
    message on the mailbox; its allocator is what tenants are placed
    against, and hull-agent's start line prints it.
  - A helm guest is the existing `JailedVmmLauncher` with the verified
    image as its kernel; `vm_config_json` gains `VmExtras` (vsock CID 3
    with its socket in the VM's run directory, `prefault`). Mailbox port
    1024, sideband ports from 1025.
  - The supervisor promotes the lowest-seat standby when nothing is
    active, and only once every earlier grant was given back by a reap:
    kill, wait, then each VFIO group back to root. A guest that cannot
    take its devices is fenced like a failed one. `VmSupervisor`'s start
    gate stays closed until a guest is active and the agent has seen a
    signed command or a verified standing set
    (`MailboxClientStats::signed_accepted`).

- As built (task 5b, `hull/kvm_host.hpp`): hull-init on `kvm` refuses
  to go on without helm image keys compiled in (AK_HELM_IMAGE_KEYS,
  the keys ak-helm checks boot images with) and with `server-id
  mailbox`, which would need the vsock before the agent exists (to be
  lifted by hull-host-agent Requirement 12, where the agent asks the
  active guest for the frame instead); it
  binds the helm disk, a PCI control port and a VFIO uplink to
  vfio-pci and execs hull-agent with `--hull-conf`. The agent verifies
  the image, starts the group and the boards, and its loop is KvmHost:
  hull listens on the active guest's ports only, and a fence of the
  active guest closes the mailbox and every sideband before anything
  else is joined. The sequence floor belongs to the agent, not to a
  guest's mailbox, so a command relayed to a fenced guest's helm cannot
  be replayed through the next. Events with no helm connected are
  dropped; the next helm hears agent_restarted and lists the VMs.

### Active, standby and fencing

```
   active fails (CH exits, or 3 heartbeats missed)
        │
        ▼
   kill CH of failed guest  ──►  fenced (process gone, devices free)
        │
        ├─ standby running? ──yes──► add-device control port, helm disk;
        │                            connect its vsock ports to mailbox and
        │                            sideband sockets; send hello (new epoch)
        └─ no ─────────────────────► start a guest, then as above
        │
        ▼
   start a replacement standby (up to the configured count)
```

hull is the hypervisor, so fencing is certain: a killed Cloud Hypervisor
process can no longer touch a device or socket. That is the property a
group of cards would need a lease or STONITH for; here it comes free.

The heartbeat is a new frame kind (`heartbeat = 6`) that the active helm
guest sends every 5 s on the mailbox socket. It carries no slot, so the
slot state machine is untouched; a hung guest whose kernel still answers
vsock is still caught because helm sends it from its main loop.

Standbys are booted, hold no key and no disk, and reach nothing: their
vsock ports are not connected to any socket until promotion. On
promotion helm in the new guest opens the helm disk, unseals the store
(through the TPM, or the software secure element's file), opens the
controller link and the sidebands, and resumes as a helm restart does.
Measured cost: the guest is already booted, so failover is the time to
attach two devices and unseal, a second or two. Restart in place adds a
guest boot (direct kernel boot of a small UKI, a few seconds).

### Planned handover (image update in place)

1. The controller assigns helm guest image `D` (`boot_image`, kind
   `helm_guest`); helm fetches and verifies it and writes it to the
   inactive slot. The controller then sends `helm_group` asking for a
   standby on `D`. hull cannot read the helm disk, so the active guest
   streams `D` over the mailbox socket as an opaque blob, and hull
   verifies its signature against the helm image keys as at boot.
2. hull starts the standby on `D`, tells the active guest to hand over;
   it flushes the store, closes its links and acknowledges.
3. hull stops the old guest cleanly (then kills it if it does not stop
   within 10 s), and promotes the standby.

Tenants and software boards see a sideband reopen, as on any helm
restart. An image started this way is not in the boot measurements until
the next host power cycle, so hull reports its digest in
`helm_group_status` and the controller treats the server's attestation
as covering the boot image only until then. A failed new image is rolled back the same way to the old one.

As built (task 5b-5):

- hull holds the images it may boot in `<run-dir>/helm-images`, named by
  digest (`<hex>.raw` with its `.akhi.raw` descriptor), readable inside
  the guest jail. The measured boot image is always held. When a
  `helm_group` names a `standby_image` hull does not hold, `KvmHost`
  listens on vsock port 1023 and sends the active guest mailbox event
  `HANDOVER_ASKED` (0x020A, op `send_image`, the digest). helm's daemon
  streams the image only if it is the `helm_guest` image it holds with
  that digest: it connects to hull's port and sends the 0x80-byte
  descriptor, then the image, then closes. The image is not sent through
  the mailbox as the steps above said: slots are 160 bytes, and tens of
  megabytes in STANDING_CHUNK pieces would hold up every other command.
- hull (`HelmImageReceiver`) checks the descriptor before it takes any
  image byte (kind `helm_guest`, the digest asked for, a sane size, a
  signature by a helm image key), so a wrong or unsigned stream costs
  nothing; then it checks length and digest at the end, and removes the
  files on any failure. One stream at a time; a failed one is asked for
  again.
- Once hull holds the group's image, every standby on another image is
  stopped (it holds no state) and its seat filled on the new image. A
  standby on the group's image is promoted before any other.
- With `handover` set, once a standby on the new image is up hull sends
  `HANDOVER_ASKED` (op `hand_over`). helm flushes as before a host power
  off, then answers with helm command `HELM_HANDOVER` (0x0066, the
  digest). hull then stops the active guest and promotes the standby,
  and the next `helm_group_status` follows `handover`. If helm does not
  answer within 10 s (`handover_timeout`), hull hands over anyway and
  counts a `handover_timeouts`: a wedged guest must not pin the old
  image.

### Software boards

oar-net and oar-blk run exactly as harbor's board processes do: vfio-user
servers (libvfio-user, already a dependency behind `AK_VFIO_USER`), one
socket per function, with tenant guest memory shared through memfd.
Cloud Hypervisor attaches them to a tenant with `--user-device`. hull's
inventory grows a function kind `vfio-user <board> <function>` beside
PCI BDFs, so `attach_device` can name either.

When a board exits, hull restarts it in its jail; its functions have
vanished under the tenants, so hull removes and re-adds each tenant's
`--user-device` once the board's sockets are back, and the board gets its
mappings and keys again from helm over its reopened sideband. The tenant
sees a NIC or disk hot-unplug and re-plug. That matches a card reset
(`bluefield2-control-card` design, power table).

- As built (task 4, `hull/software_board.hpp`, `hull/sideband_relay.hpp`):
  - A board line ends `slot <n> functions <n> [args ARG...]`: helm names
    the board's vfio-user functions by that slot (nic_vf for oar-net,
    blk_fn for oar-blk; `kvm_board_inventory`), and the inventory line is
    `<slot> <type> <function> vfio-user <board> <n>`.
  - hull starts `ak-oar-net` / `ak-oar-blk` from its UKI with
    `--sideband <dir>/<board>/sideband.sock`, one `--function
    <dir>/<board>/function-<n>.sock` each, then `args`; the role's
    underlay and uplink settings come with task 8. The jail allows only
    the binary, the board's run directory, /dev/urandom, and /dev/vfio
    plus /sys for a vfio uplink. Its cgroup has its CPUs, memory.max and
    hugetlb.1GB.max 0: tenants on `kvm` are prefaulted and shared, so a
    board only maps pages their VMMs already faulted.
  - The run directory is 0711; a function socket becomes a VM's (0600)
    only while that VM holds it (`VmmHandle::grant_socket`), so one
    tenant's VMM cannot open another's function.
  - A board exit is restarted alone after a 1 s pause, reported as
    `HOST_FAULT` device_lost on the board's slot (detail: the wait
    status), and every tenant function of that board is removed and,
    once the VMM stops listing it, granted and added again.
  - The sideband relay joins the active guest's vsock port (VsockLink
    framing) to the board's seqpacket socket, one packet per frame,
    bounded by mctp's packet size.

## Mailbox and sidebands

The `dpu-profiles` task 3 code already splits the Ethernet mailbox into
a frame codec (`helm/mailbox_frame.hpp`) and a `FrameLink`. `kvm` adds
one `FrameLink`:

- `VsockLink`: Cloud Hypervisor's hybrid vsock gives the guest an
  `AF_VSOCK` stream and hull an `AF_UNIX` stream on the host. The link
  puts a 16-bit length before each frame payload; hull's side checks the
  length against `max_frame_size` before reading the body, and closes the
  link on a bad length. One frame per length, no other reassembly.
- The frame bytes, doorbell semantics, epochs and the `hello` at attach
  are those of the Ethernet mailbox, so helm and hull mailbox code is
  shared and its tests run on this link too.
- As built (task 2, `helm/vsock_link.hpp`): the length is 1 to
  `max_payload` bytes, 1500 by default (an Ethernet payload), so every
  frame kind the Ethernet mailbox carries crosses unchanged, including
  the pre-epoch `provision_request` and `provision` frames (kinds 7 and
  8, `bluefield2-control-card`). A length of 0 or above the limit closes
  the link for good; the guest reconnects and hull says hello again. The
  guest connects to the host (CID 2) on the mailbox port, and hull
  listens on Cloud Hypervisor's `<vsock socket>_<port>` Unix socket
  (`VsockListener`). Sends never block: up to 64 KiB of unsent frames
  wait for the next call, beyond which a send fails and the mailbox's
  resend covers it. `EthernetMailbox::enable_heartbeat()` makes helm's
  loop-thread `tick()` send the heartbeat; hull's `EthernetTransport`
  records when the last one came (`last_heartbeat()`) for the
  supervisor to act on (task 5). helm turns heartbeats and the vsock
  link on in `ak-helm` once the `kvm` profile is accepted.
- Sidebands: one vsock port per software board, connected by hull to that
  board's Unix socket, carrying `SocketBinding` packets as harbor does.
  The guest cannot connect to any port hull has not wired.
- As built (task 5b-2, `helm/vsock_binding.hpp`): helm.conf names the
  ports, `mailbox-vsock 1024` and `slot N vsock:1025 ...` (no ARGV:
  hull runs the board). The mailbox link redials whenever hull hangs up,
  at most once a second, and helm takes the epoch from each hello,
  since hull numbers promotions and helm boots no hull of its own. A
  sideband that does not connect (hull has not promoted this guest yet)
  is a slot not yet up, retried on every check as for any board.

## Networking

### Uplink

`UplinkPort` is the interface oar-net forwards on (its uplink today is a
socket or `AF_XDP` in harbor and on cards):

| Implementation | Used when | hull kernel |
|---|---|---|
| `VfioVirtioUplink` | harbor `kvm` mode, and hosts whose NIC is virtio (cloud metal, nested runs) | unchanged |
| `VfioPmdUplink` | NICs with a DPDK poll-mode driver that runs on `vfio-pci` alone (Intel X710/E810, ixgbe) | unchanged |
| `XdpUplink` (fallback) | NICs that need a kernel driver (ConnectX under `mlx5_core`) | adds that driver: no address, IPv6 autoconf off, IP frames dropped |

`VfioPmdUplink` uses DPDK as a QUIET optional dependency (`AK_HAS_DPDK`,
vcpkg port, listed in `DEPENDENCIES.md`). The first host's NIC decides
which implementation is built first (open question 1).

- As built (task 8a, `oar/net/uplink_endpoint.hpp`): `UplinkPort` is
  `edge::FramePort`, the raw-frame port the edge role already has
  (`PacketSocketPort`, `XdpPort`), so every implementation above is a
  `FramePort` and oar-net forwards on them through one
  `DatagramEndpoint`, `UplinkEndpoint`. It owns the VTEP address on the
  uplink and answers neighbor discovery for it itself, through the edge
  role's `OutsideLink` in on-link mode with IPv4 turned off (ARP is
  dropped unanswered: the underlay is IPv6). Destinations inside the
  uplink prefix are resolved directly; the rest go to the configured
  gateway, which must be inside the prefix. Received frames are taken
  only if they are IPv6 UDP to the VTEP and port with a good checksum.
  `ak-oar-net --uplink IF [--uplink-prefix N] [--uplink-gateway A]`
  opens the interface with `open_frame_port` (AF_XDP, else AF_PACKET),
  which is the `XdpUplink` path on a host whose NIC keeps its kernel
  driver; it excludes `--xdp-underlay`, where the kernel owns the
  address.
- As built (task 8b, `oar/net/vfio_virtio_uplink.hpp`):
  `--uplink vfio:BDF` drives a virtio-net function through VFIO with the
  driver hull carries its BlueField-2 mailbox on. That driver, with
  `VfioDevice` and `VfioPciFunction`, is now the `ak_host_pci` library
  both link; in raw mode it takes whole frames of every ethertype, rings
  of up to 256 entries, and batches sends until `flush()`. The DMA
  window grows to fit the rings (about 1 MiB) and is still the only
  memory the NIC can reach.
- As built (task 8c, `oar/net/vfio_pmd_uplink.hpp`): `--uplink
  dpdk:BDF` starts DPDK's EAL for that device alone (`--in-memory`) and
  drives it through its poll-mode driver: one receive and one transmit
  queue, frames copied to and from mbufs, all-multicast on for neighbor
  discovery. A poll-mode port has no fd, so the role's loop polls the
  underlay every pass instead of sleeping (the role has its own CPUs on
  a kvm host). DPDK's compile flags stay on that one source. Left: the
  hull kernel fragment for `XdpUplink` NIC drivers waits for the
  BlueField-2 kernel changes to land, and the first real NIC follows
  open question 1.
- As built (task 8d, `harbor/kernel/hull-xdp.config`): the `XdpUplink`
  kernel is `hull-packet` (the ConnectX mlx5 Ethernet driver and the
  IPv4 code it depends on, no IPv6, so the port has no address and no
  autoconfiguration) plus `BPF_SYSCALL` and `XDP_SOCKETS`. There is no
  BPF JIT, which needs modules in Linux 6.8; the redirect program runs
  in the interpreter, as on the card. The hull image takes it like
  `hull-packet`'s kernel.

### Control port

By preference the active helm guest gets a NIC function of its own: a
spare onboard port (most rack servers have two to four), passed by VFIO
and moved on failover. The function must be alone in its IOMMU group;
the installer checks, and hull refuses the config otherwise.

On a host with one usable port, the control port is a virtio-net
function of oar-net that oar-net bridges onto the uplink's control VLAN.
oar-net reads that one rule from the provisioning file, so it works
before helm has programmed anything, and helm can neither remove it nor
give it to a tenant.

- As built (task 9b, `oar/net/control_port.hpp`): hull passes the rule
  as `--control-vlan N --control-function <board dir>/oar-net/control.sock`
  (task 9a), only with `--uplink`. `ControlPort` is the function's frame
  sink: each guest frame gets an 802.1Q tag for that VLAN (priority 0)
  and goes straight out of the uplink, and `UplinkEndpoint` hands frames
  tagged with that VLAN to the port before its own neighbor discovery
  sees them, untagged on the way to the guest. Frames the guest sends
  already tagged (802.1Q or 802.1ad) are dropped, so it cannot reach
  another VLAN; the virtio-net function already drops frames from any
  MAC but its own. The MAC is `--control-mac` or a locally administered
  one from the VTEP's last five bytes; the MTU is the underlay's. The
  function never joins the VSwitch: no NIC ID helm programs names it.

### Alternatives not taken

- **Tenant NICs as SR-IOV VFs.** The PF would need a driver on the host
  (hull has none), or would have to be passed to a guest with its VFs
  left on the host under a VF token; the guest's PF driver cannot then
  manage VFs it never enabled. It works on neither common NIC family.
- **OVS or a Linux bridge on the host.** Needs `CONFIG_INET`-adjacent
  networking in hull and a second switch beside oar-net; oar-net already
  is the switch.
- **oar roles inside a guest.** A device served from inside a guest
  cannot reach a tenant's memory without virtio-vhost-user, which Cloud
  Hypervisor lacks. vhost-user from a host process remains an option for
  performance later; it changes the transport, not the device.
  `storage-vm-nvme` later closes this gap for oar-blk with a host relay
  and memory windows, as an optional placement beside the software
  board.

## Boot

```
helm disk (dedicated drive, e.g. a Dell BOSS or an M.2 NVMe; >= 32 GB)
├── ESP     loader entries A and B (boot counters)
│           A: hull.efi (UKI)  hull.efi.extra.d/helm-guest.img
│           B: same, other versions
├── store   helm sealed store (>= 2 GiB, cold-start Requirement 1)
└── cache   image cache (hull UKIs, helm guest images, AKIMAGE chunks)
```

- The host's UEFI loads the boot loader from the ESP under Secure Boot.
  systemd-stub loads the UKI and passes the slot's `helm-guest.img` into
  the initrd as an extra file, measuring it into PCR 13; the UKI itself
  is measured into PCR 11 and the provisioning file into PCR 15 by
  hull-init as today. hull's UKI build (`hull-host-agent` task 10) is not
  written yet; if it does not use systemd-stub, the loader passes the
  file as a second initrd and hull-init extends PCR 13 with its digest
  before using it. hull-init verifies the helm guest image's signature
  before the supervisor starts a guest from it.
- hull keeps no driver for the helm disk: by the time hull runs, all it
  needs is in its initrd, and the disk goes whole to the active helm
  guest by VFIO. Where the only disk controller also holds tenant drives
  (a single AHCI controller), the fallback passes one partition through
  virtio-blk instead, which needs the controller's driver in hull's
  kernel but no filesystem. That variant is recorded as weaker.
- helm writes a new hull UKI or helm guest image to the inactive slot
  and sets the loader's one-shot next entry with three tries. The new
  slot runs at the next host power cycle; a slot whose helm group does
  not reach the controller in 300 s falls back. `keep_image` names both
  digests of the slot to promote it.
- `boot_image` (link 25) carries the hull UKI as kind `hull` and the
  helm guest image as new `HostImageKind::helm_guest = 6`.
- Factory install and recovery follow `bluefield2-control-card`
  Requirement 5, with the host instead of the card: the host's UEFI
  HTTP-boots the installer over the control port's NIC from kythira
  metal's boot layer (proxyDHCP), only when the controller marked the
  host for install. The installer writes the layout and both slots, sets
  the boot order (Redfish `Bios` where there is a BMC, `efivars`
  otherwise), checks IOMMU groups for the configured devices, and powers
  off. Secure Boot key enrollment stays an operator step.
- As built (task 10a, `helm/helm_disk.hpp`): the partitions are
  `ak-helm-esp`, `ak-helm-store`, `ak-helm-state` (ext4, helm's files as
  on the card) and `ak-helm-cache`, named apart from the card's so a
  disk is never taken for the other. There is no separate boot loader:
  the host UEFI's own entries `ak-helm-a` and `ak-helm-b` load
  `EFI/ak/hull-a.efi` or `hull-b.efi` directly, and the one-shot entry
  is UEFI `BootNext`, as on the card (bluefield2-control-card task 6):
  one try, then the primary again, instead of a three-try counter.
  systemd-stub passes only `*.raw` extra files, into
  `/.extra/sysext/` and PCR 13, so the slot holds
  `hull-X.efi.extra.d/helm-guest.raw` and its descriptor
  `helm-guest.raw.akhi.raw`, and hull's default image path moved there.
  A slot is a pair: hull and helm guest images are written together to
  the inactive slot (only when the pair differs from it, else it is
  only armed again), recorded as two sealed-store descriptors (a slot
  with one of them is unknown), and promoted only after keep_image has
  named both digests within the trial, one policy at a time.
  `boot_image` now accepts kind `helm_guest`, kept by its own
  `BootImageKeeper` (`helm.helm-guest-image`). Both keepers feed the
  updater in helm's daemon since task 5b.
- As built (task 5b, `hull/helm_disk_boot.hpp`, `helm/helm_disk_boot.hpp`):
  a helm guest cannot reach its host's UEFI variables, so hull sets the
  helm disk's boot entries for it. Chosen by the coordinator on
  2026-12-26 (Clark may change it; the alternatives were Redfish only,
  which leaves hosts without a BMC unable to update, and no in-place
  updates at all). helm sends HELM_DISK_BOOT (mailbox 0x0063, one of
  helm's own unsigned commands): `read`, `arm_next` (BootNext = the
  slot's entry) or `make_primary` (the slot's entry first of the two in
  BootOrder). hull does exactly that through `CardBootControl` with the
  `ak-helm-a`/`ak-helm-b` names on efivarfs, which hull-init mounts on
  kvm (the strict hull kernel gains `CONFIG_EFIVAR_FS`, a pseudo
  filesystem), and touches nothing else. No controller signature is
  needed: helm already writes both slots' images, and the firmware and
  hull check their signatures before running them. Every answer carries
  the entries as they are after it. helm's `RelayedBootControl` stands
  in for `CardBootControl` under `HelmDiskUpdater`: its state is hull's
  last answer, so the updater boots only once hull has answered a
  `read` (asked again every 5 s until then), and arm and promote
  requests succeed once queued; a refusal leaves the host as it was (an
  unarmed slot is not tried, an unpromoted one falls back). On kvm the
  rack caches and the boot layer feed the helm disk.
- As built (task 10b, `ak-host-install`): the card installer's code
  with the helm disk's names (`card::InstallProfile`). The ESP is 3 GiB:
  two slots of two images of up to 512 MiB, and room for one more being
  written beside the file it replaces. `--disk` has no default (a
  host's helm disk has no fixed name), and the payload is read before
  the disk is touched. The boot order is set through `efivars` on every
  host, since the installer runs on the host's own UEFI; Redfish
  `Boot.BootOrder` is left for firmware that rewrites it.
- As built (task 10d): that Redfish step is helm's, not the installer's,
  because the BMC's credentials live only in helm's sealed store. On a
  kvm host with a Redfish BMC, whenever hull's HELM_DISK_BOOT answer
  names a primary slot helm has not yet put first, helm reads the
  system's `Boot.BootOrder` and its `BootOptions`, finds `ak-helm-a`
  and `ak-helm-b` by DisplayName, and PATCHes the order with the
  primary's entry, then the other's, in front of the rest (If-Match the
  system's ETag). It writes nothing when they already lead, and tries a
  failure again on hull's next answer. The BootOrder read with the
  system is taken leniently (anything but a list of `Boot####` is
  ignored) so a BMC's odd value cannot stop the power calls; each
  BootOption is parsed strictly and fuzzed. The one-shot `BootNext`
  stays hull's efivars write.
- As built (task 10c, `hull/build-installer.sh`, `hull/install-smoke.sh`):
  the installer's kernel is a new `host-installer` variant, the x86_64
  card installer kernel plus the helm disk's controllers (NVMe, AHCI
  through the SCSI disk layer). The UKI's command line is fixed, so
  `--disk` is chosen when the installer is built. The smoke test runs
  the installer under OVMF without Secure Boot (hull/boot-smoke.sh
  covers that), then boots the written disk through the installer's
  own entries: systemd-stub's PCR 13 is non-zero and hull-init finds
  the helm guest image matching its descriptor (its signature waits
  for the helm image keys of task 5b).
- As built (task 12a, `hull/build-helm-guest.sh`): the helm guest image is
  one ELF, the vmlinux of a new x86_64 `helm-guest` kernel variant (the
  card installer kernel plus `PVH`, vsock, the CRB TPM and NVMe) with
  the initramfs built in, because hull-agent hands Cloud Hypervisor the
  image alone as the kernel, with no command line (the variant's
  built-in one names the serial console). PID 1 is ak-card-init with
  one cgroup and helm as its only service: the guest's seat is its
  budget, so nothing is pinned inside it. Missing partitions and
  ak-state are logged and ignored, as on a card, which is what a
  standby guest without the helm disk sees. The image's helm.conf and
  certificates come from `--etc`; one image per fleet with enrollment
  by TPM or window replaces them once the enrollment client lands
  (task 7b). As built (server-provisioning task 8): the image's
  helm.conf may name no `server-id`; helm learns it when it enrolls and
  keeps it in its sealed enrollment record on the helm disk, so the
  guest image carries only fleet values.
- As built (task 12b, `harbor/kvm.sh`): one cardless server is an L1 VM
  with OVMF Secure Boot (the hull image's throwaway certificate as PK,
  KEK and db), swtpm, the helm disk as a virtio disk at `00:04.0` and
  the control port as a virtio NIC at `00:03.0` on QEMU's user network.
  The host installer writes both slots and the boot entries; hull then
  runs from slot A and passes both functions to the active guest. The
  emulated IOMMU is 48 bits wide: Cloud Hypervisor maps the passed-through
  disk's BARs, which q35 puts above QEMU's 39-bit default. A VMM's run
  directory is the agent's with the VM's group (0770) and its API socket
  is the agent's listening socket, handed down as fd 3, because the
  agent runs without CAP_DAC_OVERRIDE and Cloud Hypervisor makes the
  socket it binds itself 0600.

## Power

| Action | `kvm` |
|---|---|
| `on` | refused, `use_redfish_driver`; kythira metal powers on by `redfish`, `ipmi` or `manual` |
| `hold` | host keeps running hull and helm; helm sends no tenant commands |
| `cycle` | helm reports, flushes the store, relays the signed `host_power` command (mailbox 0x0060); hull stops guests (or refuses without `force`), boards and the helm group, then reboots |
| `off` | as `cycle`, then power off; BMC `GracefulShutdown` if hull does not answer within the command timeout |

hull verifies the relayed `host_power` command against the controller's
key exactly as any command, so a compromised helm guest cannot power the
host off by itself.

As built (task 11): helm reports the outcome when hull answers rather
than before relaying, so a refusal (`conflict` for tenants without
`force`, `stale_sequence` for a replay) reaches the controller as itself.
hull answers before anything stops and keeps the helm group running for
a 5 s grace after its `ok`, which is when helm reports and flushes its
store; tenants and the software boards stop at once. On `kvm`, `hold`
needs no tenant VM even with `force` (helm cannot stop a tenant without
hull) and only marks the host held. The BMC fallback reports and
flushes first, because a reset or ForceOff ends helm with the host.
As built (task 11b): the BMC is optional on `kvm` and named in helm.conf
as on a BlueField-2 (`bmc-redfish` or `bmc-ipmi`, credentials sealed in
the store). It is only the fallback: it sets no HTTP Boot override
(the host boots its helm disk), is not helm's backplane, and does not
set the cold start's stagger. A BMC that cannot be opened at start
leaves helm running without a fallback, since hull still powers the
host.

Cold start: the stagger is the BMC's AC recovery delay, written by helm
from each `power_policy` record (as `bluefield2-control-card` design
"Cold start"), or the host firmware's own AC recovery delay. LKG boot
is the helm disk's promoted slot.

## Migration

Within `kvm`, the helm group grows and shrinks live: `helm_group`
(mailbox 0x0061, from the signed `helm_group` record, link 27) sets the
standby count and their images, and hull starts or stops standbys.

Between profiles, tenant functions are vfio-user sockets on one side and
card PCIe functions on the other, so no tenant keeps its devices across
the move, and helm's per-server credentials are bound to the profile's
hardware identity. The move is therefore a drain, as between
`bluefield2` placements:

1. The controller drains the server (live moves, `evacuate`, or stopping
   guests), refusing while a guest runs.
2. It decommissions the server (sealed store erased, certificate
   revoked, server ID retired).
3. The operator installs or removes the card. To `kvm`: the host is
   marked for install and gets a helm disk. From `kvm`: the helm disk
   is wiped by decommission and becomes a spare drive.
4. The server enrolls under its new profile and a new server ID; the
   controller may place the drained guests back.

Guests keep MAC, NIC ID, addresses, volumes and keys throughout, because
those are controller state carried by the drain.

## harbor `kvm` mode

```
L0 (workstation, reliant)
└── QEMU L1 (x86-64, q35, intel-iommu, swtpm as TPM, NIC for uplink, NIC for control)
     hull on profile kvm
     ├── CH L2: helm guest(s)          (nested KVM)
     ├── oar-net, oar-blk processes    (VfioVirtioUplink on L1's virtio NIC)
     └── CH L2: tenant guests
```

- The topology file gets `profile: kvm`; `harbor/l1/run.sh` gives L1 two
  virtio NICs (control, uplink) bound to `vfio-pci` by hull-init, a
  virtio-blk helm disk, swtpm, and enough memory for two helm guests and
  two tenants.
- Two `kvm` servers on harbor's datacenter bridge exercise VPC traffic
  and volumes across servers.
- Migration cases reuse harbor's existing profile (`harbor`) and, once
  built, its `bluefield2` mode, running the same guest checks before and
  after each move.
- The per-change job runs on the nested-KVM runner (harbor task 9). L2
  is nested inside L1, so this is three levels on a CI runner VM; if that
  is too slow, the per-change job runs unit tests and the scheduled job
  runs the scenarios.

## Number reservations

Checked against `main` and open drafts on 2026-12-01, and again by task 1
on 2026-12-25 (against `main` and the open `bluefield2-control-card` and
hull image PRs):

| Space | Numbers |
|---|---|
| Profiles | 5 `kvm` |
| Host image kinds | 6 `helm_guest` (5 is `card`) |
| Link records | 27 `helm_group`. The 2026-12-01 pick, 41, was found taken on 2026-12-24 by `bluefield2-control-card` task 1: fleet-cells holds 40-49 (41 is `cell_key_revocations`), `card_placement` became 26 and `host_firmware_apply` 28 |
| Report kinds | 41 `helm_group_status` (40 is `card_status`) |
| Mailbox commands | 0x0060 `host_power`, 0x0061 `helm_group`, 0x0065 `iscsi_boot` (storage-vm-nvme task 17d), 0x0066 `helm_handover` (task 5b-5) |
| Mailbox events | 0x0209 `helm_group_status` (task 5b; 0x0208 is storage-vm-nvme's `direct_drive`), 0x020A `handover_asked` (task 5b-5) |
| vsock ports | 1023 helm guest image stream, guest to hull (task 5b-5) |
| Mailbox frame kinds | 6 `heartbeat` |
| Trust levels (kythira metal) | `hosted-tpm`, `hosted-software` |
| Decode errors | `bad_helm_group` |

### Formats (task 1)

- `helm_group` (link 27, `proto/helm_group.hpp`): a fixed 0x80-byte
  signed frame `'AKHG'` with `group_version`, `guests` (1-3, the active
  guest included), a `handover` flag and `standby_image`, the digest of
  the `helm_guest` image the standbys boot (zero: the active guest's).
  The design asked for "count, images"; one standby image is enough,
  because a handover leaves every guest on the new image, and a separate
  `handover` flag makes the controller's intent explicit instead of
  inferring it from a changed image. A handover needs `guests >= 2` and a
  non-zero image.
- As built (task 5b-6): helm keeps the newest verified `helm_group` (in
  the sealed store as `helm.helm-group`) and relays it to hull on
  receipt, after each HOST_FAULT `agent_restarted` and at start, since
  hull holds the applied group in memory only and a restarted agent
  begins again from hull.conf's. An older or equal `group_version` is
  refused by helm before hull sees it.
- The mailbox commands carry whole records. `HOST_POWER` (0x0060) and
  `HELM_GROUP` (0x0061) are helm commands (unsigned slot, `key_id` 0, like
  `STANDING_CHUNK`) whose body is exactly the controller-signed
  `host_power` (link 21, 0x60 bytes) or `helm_group` frame helm received.
  hull verifies the record's own signature and server ID, and refuses a
  `host_power` whose `seq` is below its sequence floor (it is in the
  envelope space). helm therefore relays what it already verifies and
  keeps, and the controller signs each order once, not once per path.
  Until tasks 5 and 11 hull answers both `unsupported`.
- `helm_group_status` (report 41): `group_version` (0: hull.conf's group),
  the active guest's epoch, failovers since boot, the active guest's id
  (0 between a fence and a promotion), what the report follows
  (`HelmGroupChange`), `measured_image` (the image in PCR 13), then one
  entry per guest (id, `starting/standby/active/fenced`, restarts in
  place, image) and per software board (oar-net, oar-blk, restarts).
  Exactly the named guest is active.
- As built (task 5b): hull's `KvmHost` sends the body to the active
  guest as mailbox event `HELM_GROUP_STATUS` (0x0209), because a whole
  body (up to 192 bytes with three guests and two boards) is more than
  one slot's 160. The event has `STANDING_CHUNK`'s layout (total,
  offset, length, piece) and its chunk rules, so the largest body is two
  pieces sent back to back. hull sends it after each connection of the
  active guest and whenever the encoded body changes (a guest starting,
  going standby or active, a fence, a resize, a board restart); helm's
  `CommandRouter` puts the pieces together, drops a body whose pieces do
  not follow on, and reports hull's body unchanged under its own header.
  A group with nothing to report (between a fence and the next
  promotion there is no connection anyway) sends nothing.
- `hardware_identity`: two of the fixed part's reserved bytes become
  `key_custody` (`tpm` or `software`, non-zero exactly with profile `kvm`)
  and `guest_flags` (bit 0 confidential guest, `kvm` only). Earlier
  reports keep their encoding.
- `heartbeat` frames carry helm's heartbeat count in the doorbell field,
  no body, and are never acknowledged.
- helm names the profile (`profile kvm`) but refuses it as unsupported
  until its mailbox link, power and boot disk exist, and `boot_image`
  refuses kind `helm_guest` until task 10 gives it the helm disk's slots.

## Open questions

1. What NIC is in the first cardless host? It decides whether
   `VfioPmdUplink` (Intel) or `XdpUplink` (ConnectX) comes first.
2. Does Cloud Hypervisor's KVM backend run SEV-SNP guests well enough for
   a confidential helm guest? (Task 13.) Answered on paper under Trust
   boundary: SEV-SNP yes since v52, through IGVM firmware rather than
   direct kernel boot; TDX no. Whether vsock and VFIO work under SNP
   needs a bench run.
3. Does every candidate host have a disk device alone in its IOMMU group
   for the helm disk (BOSS, spare M.2)? If not, the partition fallback
   ships first.
4. Is three-level nesting fast enough for a per-change harbor `kvm` job
   on the CI runners?
