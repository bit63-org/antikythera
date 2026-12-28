# Design Document — harbor: the virt-on-virt prototype

## Overview

```
L0 workstation (nested KVM)
├── netns srv1 ── fd00::1 ─┐
│   ├── helm process (control plane, sideband sockets, power sequencing)
│   ├── board processes (ak-testdev / oar-net / oar-blk), vfio-user sockets
│   └── QEMU L1 (q35, intel-iommu, a PCIe root port and vfio-user-pci per slot)
│         └── hull: kernel + agent + cloud-hypervisor
│               └── L2 guests
├── netns srv2 ── fd00::2 ─┤  (same shape)
└── br-dc  ◄───────────────┘  "datacenter network"
```

## QEMU topology (phase 1)

```
-machine q35,accel=kvm,kernel-irqchip=split,memory-backend=mem
-cpu host -smp 4 -m 4G
-object memory-backend-memfd,id=mem,size=4G,share=on
-device intel-iommu,intremap=on,caching-mode=on,device-iotlb=off
-device pcie-root-port,id=slot0,chassis=2,slot=0
-device '{"driver":"vfio-user-pci","bus":"slot0","socket":{"type":"unix","path":"…/slot0.sock"}}'
```

The default topology (`--topology rootports`) puts each slot on its own
`pcie-root-port`. The opt-in `--topology switch` puts the slots behind an
emulated switch (`x3130-upstream` on a root port, one `xio3130-downstream`
per slot), which is closer to a real backplane. Phase 1 measured both on
QEMU 10.2.1 (2026-11-18): the emulated switch downstream ports expose no
ACS capability, so each endpoint shares an IOMMU group with its port and
the switch topology fails the group checks; rootports passes every check.
That is a limit of the emulated hardware, not of the vfio-user client.

L1 guest image for phases 1–5: the Ubuntu 24.04 server cloud image with
its stock kernel, configured by a cloud-init seed that adds
`intel_iommu=on iommu.strict=1 pci=noats` to the kernel command line and
reboots once. Phase 1 needs nothing the stock kernel lacks; a custom debug
kernel (`harbor/kernel/l1-debug.config`) is introduced only when a phase
needs one. Phase 6 replaces the image with the strict hull UKI.

Phase 1 reaches L1 over QEMU user networking with an SSH port forward on
127.0.0.1. That is debug scaffolding for phases 1–5 only.

## Phase 1 checks

Run inside L1 by `l1/phase1-check.sh`, with the device unbound so sysfs
`resource0` can be mapped directly:

| Check | How |
|---|---|
| IOMMU on, strict, ATS off | `/proc/cmdline`, `/sys/class/iommu` |
| N devices, distinct slot IDs | `lspci -d 1de5:a001`, BAR0 `SLOT_ID` |
| one IOMMU group per slot | `/sys/kernel/iommu_groups/<g>/devices` holds only that device |
| ATS not enabled; ACS on every upstream bridge | `lspci -vvv` |
| MMIO reaches the board | BAR0 magic `AKTD`, scratch write/read patterns |
| reset reaches the board | `RESET_COUNT` increments after sysfs `reset`; `phase1.sh` also checks the board process logged it |

DMA and MSI-X need a driver and are phase 2 (a VFIO test program in the
L2 guest).

## Phase 2: passthrough to L2

```
L0  ak-testdev (slot N) ◄── vfio-user ── QEMU vfio-user-pci ── intel-iommu
L1  vfio-pci (type1, through the vIOMMU) ── Cloud Hypervisor v54.0
L2  vfio-pci (no-IOMMU) ── ak-guest-testdev
```

`phase2.sh` boots L1 exactly as phase 1 does, then `l1/phase2-check.sh`
binds every test device to `vfio-pci` in L1 and boots an L2 guest with all
but the last. Cloud Hypervisor maps all of L2's RAM into L1's vfio
container, so L1's intel-iommu holds those mappings and QEMU forwards each
one to the board process as a vfio-user DMA region.

The L2 guest is L1's own kernel, decompressed to the ELF `vmlinux` Cloud
Hypervisor boots through PVH, and a busybox initramfs with the vfio
modules and `ak-guest-testdev` (`l1/l2-image.sh`). Nothing beyond L1's
packages is downloaded, and it boots in seconds even two levels down.
L2 has no IOMMU, so vfio runs in no-IOMMU mode there and the guest program
gives the device guest-physical addresses from `/proc/self/pagemap`; those
are the IOVAs L1's vIOMMU translates, so the full translation path is
still exercised. (With a type1 group the program maps a fixed IOVA
instead, for later phases that give L2 a virtio-iommu.)

| Check | How |
|---|---|
| MMIO from L2 | magic, version, `SLOT_ID` matches the slot L1 read before binding, scratch patterns |
| MSI-X from L2 | each vector's `IRQ_DOORBELL` write arrives on its eventfd within 2 s, no other vector fires |
| DMA from L2 | 4 KiB fill lands in the guest buffer; a 512-byte fill writes exactly 512 bytes; length 0 reports an error |
| reset from L2 | `VFIO_DEVICE_RESET` increments `RESET_COUNT` and clears `SCRATCH`; L0 sees the board process log it |
| hot-plug | `ch-remote add-device`; the guest finds the new function, passes every check above on it |
| unplug | `ch-remote remove-device`; the guest sees it go, L1 has it back on `vfio-pci`, Cloud Hypervisor exits 0 on guest poweroff |

The guest reports through `L2: ` marker lines on its serial console; the
L1 script watches for them to sequence the hot-plug. Measured on tikhov
(2026-11-19, QEMU 10.2.1, Ubuntu 24.04 L1 kernel 6.8): every check passes.

Two board-process defects surfaced on the way, both fixed:

- **DMA region cap.** Behind a vIOMMU QEMU registers one vfio-user DMA
  region per IOMMU mapping, so L2's 512 MiB arrives as 256 regions of
  2 MiB. `ak-testdev` and the shared `VirtioBinding` allowed 64; both now
  allow 65536 (the cap only stops a runaway client).
- **DMA by command.** `vfu_sgl_write` sends the data to the client as a
  vfio-user command; the client is at that moment blocked on the BAR0
  write that started the fill, and the two messages collide on the single
  socket. `ak-testdev` now writes through a local mapping (`vfu_sgl_get`),
  as a DMA engine would.

## Topologies and placements (task 6)

A topology file (`harbor/topologies/*.topo`, format in `harbor/topology.py`)
names 1-3 servers, the boards in each server's slots, and the functions on
each board (`mailbox`, `nic`, `blk`), under one placement:

| Placement | Control board (carries the mailbox) | Network roles |
|---|---|---|
| combined | also carries every NIC of the server | one `ak-oar-net`, one VTEP, on the control board |
| split | the mailbox only | one board each, each its own `ak-oar-net` and VTEP |

In both, helm and each data-plane role are separate processes joined only
by helm's sideband (helm-control-plane Requirement 7.2): a combined board
is one slot whose function 0 is helm's mailbox and whose other functions
are served by the network role's process. `topology.py render` writes one
server's run: `helm.conf` (a `slot` per data-plane board, the mailbox, and
`l1/run.sh --rendered` as the host), the QEMU devices, hull's allow-list
and the expected PCI tree. Slot N's root port is fixed at L1 address
`00:(0x10+N).0`, so hull.conf can name the port before L1 boots; a board's
functions are device 0, functions 0-7, the mailbox first.

`harbor/placement.sh` runs `ak-helm` on each render. helm powers the board
processes, serves the mailbox and releases L1 (QEMU in the foreground, so
holding the host stops it). The run checks that helm booted every slot
with none faulted, that there is one process per board and one VTEP per
network role, and, inside L1 (`l1/topology-check.sh`), that every
function sits at its port and number with its ID, alone in its IOMMU
group, and that `hull-init` accepts the rendered allow-list and
inventories exactly those functions.

Two defects surfaced on the first runs, both fixed:

- **Multi-function boards share an IOMMU group.** Linux groups every
  function of a multi-function endpoint unless each function carries ACS,
  and libvfio-user v0.8 could not add an ACS capability. On the combined
  board, the mailbox and both NICs landed in one group, and `hull-init`
  refused them, as it should. `vcpkg-overlays/libvfio-user` patch 0002
  adds ACS. Every vfio-user function (`src/oar/vfu/acs.hpp`: the mailbox,
  the virtio functions and `ak-testdev`) now carries an ACS capability
  that advertises no features: the board has no peer-to-peer path between
  functions, and Linux reads features a function does not advertise as
  hard-wired enabled.
- **Two network roles showed the host the same MAC.** Every role gave its
  function *n* the placeholder MAC `02:ff:ff:ff:00:n`. In the split
  placement, L1's cloud-init found `02:ff:ff:ff:00:00` on two NICs, refused
  to configure any network, and L1 never came up on SSH. hull never binds
  a NIC driver, so it would not have noticed, but any host with one does.
  Byte 3 of a placeholder MAC is now the board's sideband EID, which is
  unique on a server (`NetRoleConfig::placeholder_board`).

## The datacenter network (task 7)

```
L0
├── netns dc ── br-dc  fd61:6b68:6172::ff:1
│                 ├── veth dc-srv1 ── netns srv1: dc0 ::1:1, VTEPs ::1:(10+slot)
│                 ├── veth dc-srv2 ── netns srv2: dc0 ::2:1, VTEPs ::2:(10+slot)
│                 └── veth dc-srv3 ── netns srv3: dc0 ::3:1, VTEPs ::3:(10+slot)
└── (L0's own network: helm, L1 QEMU, the controller link, L1's SSH)
```

`harbor/dcnet.sh` builds this from `topology.py dc-plan`'s words. What
lives where, and why:

- **Board processes in the server's namespace.** The data plane is what
  crosses the datacenter: each network role is a VTEP with an address of
  its own on its server's `dc0`, on the Geneve port 6081, so traffic
  between servers goes over `br-dc` and nothing else (oar-net Requirement
  7.2). Storage roles sit there too, for the cross-server block cases. The
  rendered `helm.conf` prefixes each slot's command with `dcnet.sh exec
  SERVER --`, which execs the role in the namespace, so helm signals and
  reaps the role itself, as on hardware.
- **helm and L1 on L0's network.** L1 reaches the internet for its
  packages and L0 reaches L1's SSH through QEMU's user network, and the
  controller link is scaffolding until a test controller serves several
  servers (task 8). Moving helm into the namespace needs an outbound path
  for L1 (slirp4netns or passt) and is not needed for any phase yet.
- **The bridge in a namespace of its own.** `br-dc` and its address
  (`::ff:1`, where a datacenter-side service such as the controller can
  listen) live in the `dc` namespace, so a run never touches the host's
  network and leaves nothing behind when its holder processes exit.
- **No root needed.** As an ordinary user, `dc` is made with a new user
  namespace and the servers' namespaces inside it; the caller is root in
  it, and only there. util-linux's `nsenter` before 2.40 calls
  `setgroups()` when it joins a user namespace, which an unprivileged one
  refuses, so `dcnet.sh` joins with Python's `os.setns` instead. As root
  it makes plain network namespaces. Ubuntu 24.04's AppArmor policy takes
  the capabilities away from unprivileged user namespaces; there harbor
  runs as root.
- **Addresses with `nodad`.** Duplicate address detection would keep a
  new address tentative for a second, and a role binding its VTEP in that
  second gets `EADDRNOTAVAIL`. The plan never repeats an address.
- **No multicast snooping on `br-dc`.** Nothing on it sends MLD queries,
  and neighbour discovery must flood.

Measured on an Ubuntu 24.04 VM (2026-12-28): three servers with two VTEPs
each, every address answering from every other server, in both modes;
`down` leaves no namespace or link behind. Hosted CI runs the same for
every shipped topology (`ci.yml` harbor-host).

## Phases 3 to 5 (task 8)

Each phase is a test-controller script run against real helm and hull, so
the checks are the controller's `expect` lines plus what L0 can see
(Cloud Hypervisor processes in L1, `tcpdump` on `br-dc`).

- **One controller per server.** helm takes one `controller` address;
  giving each server its own `ak-test-controller` keeps the scripts
  per-server and avoids teaching the test controller about fleets. Phase
  5's map is the same on both, so each server learns the other's VTEP.
- **Keys at build time.** hull-agent only obeys a key compiled in with
  `AK_HULL_CONTROLLER_KEYS`, so `phase5.sh keys DIR` makes the key pair
  first and prints the cmake argument; the job builds with it.
- **Controller on L0's loopback.** helm runs on L0, so the controller link
  never crosses `br-dc`; only board processes (the data plane) do.

## Fault injection (task 10)

A board in harbor is a process, so the faults a real slot suffers need a
stand-in: `harbor/board.py` wraps every board when the render is made
with `--faults`.

- **The wrapper is the slot.** helm holds the wrapper's PID; the board is
  its child (PR_SET_PDEATHSIG), and the wrapper exits with it. helm's
  sideband path is the wrapper's socket, which only listens once the
  board's own does, so link-ready still means the board is up.
- **Pulling the cable.** SIGUSR1 closes the relayed connection at both
  ends and refuses new ones for the seconds in `BOARD.drop`. This found a
  helm bug: a sideband that closed under a live board stayed attached and
  failed every request until the board died, because only the sequencer
  (process alive and ready file present) decided a board was lost. helm
  now checks each binding between requests (`Binding::gone`, POLLHUP on a
  socket) and dials it again on every check until it answers. No power
  cycle, no replay (the role kept its state) and no device_lost to hull
  (the functions still carry traffic).
- **Hot-plug after a power cycle.** QEMU's vfio-user-pci goes into an
  error state when its server closes and cannot reconnect, so a restarted
  board would leave dead functions in L1. The wrapper, started while L1's
  QMP socket answers, removes the slot (device_del of function 0 takes
  every function) and adds the functions back, function 0 last, once the
  new board listens on each socket (read from /proc/net/unix: a probe
  connection would be the vfio-user server's one client). The cases run
  without hull in L1; with hull holding a function open, L1 would wait
  for it to let go before the slot is removed (not yet exercised).
- **Held resets.** `BOARD.stall` (`once SECONDS` or `always`) delays the
  board's start inside the wrapper. helm's sequencer blocks its loop for
  the whole link timeout of each attempt (30 s, three attempts): the
  stuck case takes about 95 s during which helm serves nothing else.
  Recorded here, not changed.

Measured locally (2026-12-28, Ubuntu 24.04 VM under TCG, real ak-helm,
ak-oar-net and ak-oar-blk in the server namespace, L1 replaced by a stub
QMP server): all four cases pass on split.topo and nothing is left
running afterwards.

## Scripts

| Script | Purpose |
|---|---|
| `harbor/check-host.sh` | read-only preflight, printed as a PASS/WARN/FAIL table with fixes: `svm`/`vmx`, nested KVM, `/dev/kvm`, host IOMMU, hugepages, vhost/vfio/tun/bridge modules, free RAM and disk, cores not requested by k3s pods (read from the pod cgroups, no sudo), QEMU and `vfio-user-pci`, tools, image, `ak-testdev`; `--report-only` for CI |
| `harbor/deps.sh` | idempotent steps: `system` apt packages (Debian 13, Ubuntu 24.04), pinned QEMU 10.2.4 built from the SHA-256-checked tarball, the verified L1 image and Cloud Hypervisor, all but `system` into `harbor/.prefix` (libvfio-user comes from vcpkg) |
| `harbor/l1/run.sh`, `stop.sh` | start/stop one server: board processes first, then QEMU |
| `harbor/l1/phase1-check.sh` | runs inside L1: groups, ATS, ACS, MMIO, reset |
| `harbor/l1/phase2-check.sh` | runs inside L1: vfio-pci binding, L2 boot, guest checks, hot-plug and unplug |
| `harbor/l1/l2-image.sh` | runs inside L1: builds the L2 kernel and initramfs from L1's own |
| `harbor/phaseN.sh` | set up, check, tear down for phase N |
| `harbor/topology.py`, `harbor/topologies/` | topology files: parse, placement rules, render a server's helm.conf, QEMU devices, hull.conf and expected tree |
| `harbor/placement.sh` | the placement run: the datacenter network, one `ak-helm` per server's render, the L0 and datacenter checks, then `l1/topology-check.sh` inside each L1 |
| `harbor/dcnet.sh` | the datacenter network: `br-dc` and one namespace per server (`up`, `exec`, `check`, `status`, `down`, `probe`) |
| `harbor/faults.sh`, `harbor/board.py` | fault injection after the placement checks (`placement.sh --faults`): kill, drop, stall, stuck; the slot wrapper with the sideband relay, held resets and QMP hot-plug (task 10) |
| `harbor/servers.sh` | library for phases 3 to 5: PKI, one test controller and one `ak-helm` per server, L1, hull in L1 |
| `harbor/l1/hull-setup.sh`, `l1/tenant-init.sh` | run inside L1: 1 GiB page, hull mounts and cgroup, tenant image, `hull-init` |
| `.github/workflows/harbor.yml` | phases 1 to 5 and the placement run on a self-hosted `harbor` runner (task 9) |

## Risks to retire early

1. Whether QEMU's vfio-user client works behind an emulated vIOMMU for
   nested passthrough to L2. Retired by phase 2: MMIO, MSI-X, DMA and
   reset all work from L2, and so do hot-plug and unplug.
2. ACS on emulated switch downstream ports. Retired: QEMU 10.2.1's
   xio3130 ports lack it, so phase 1 defaults to root ports (see above).
3. Reset propagation from L1 through QEMU to the board process. Retired:
   phase 1 resets from L1, phase 2 from L2.
