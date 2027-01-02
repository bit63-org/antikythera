# harbor

The virt-on-virt prototype: the whole antikythera system as nested VMs and
processes on one Linux workstation with nested KVM. See
[`.kiro/specs/harbor-virt-on-virt/`](../.kiro/specs/harbor-virt-on-virt/).

## Setting up a fresh host

harbor runs on Debian 13 or Ubuntu 24.04, x86-64, with KVM and nested
virtualization. Two scripts get a host ready:

- `harbor/check-host.sh` is a read-only preflight. It checks:
  - the CPU's `svm`/`vmx` flag, nested KVM and access to `/dev/kvm`
  - the host IOMMU, hugepages, and the vhost, vfio, tun and bridge modules
  - free RAM and disk
  - the cores that k3s pods have not requested
  - QEMU, the L1 image and the test binaries

  It prints a PASS/WARN/FAIL table with a fix under it for each problem,
  and exits non-zero on any FAIL. It changes nothing on the host.
  `--servers 3` sizes the checks for the three-server run, and
  `--report-only` always exits 0 (CI uses it).
- `harbor/deps.sh` installs everything else. Each step is idempotent, so it
  is safe to re-run:
  - `system`: the apt packages, with sudo, only those missing
  - `qemu`: QEMU 10.2.4, built from the upstream tarball after its pinned
    SHA-256 is checked
  - `image`: the Ubuntu 24.04 L1 image, checked against `SHA256SUMS`
  - `ch`: Cloud Hypervisor v54.0, pinned by SHA-256

  Everything except `system` goes into `harbor/.prefix` (or
  `$HARBOR_PREFIX`), so the system's own QEMU is never replaced.

```bash
harbor/check-host.sh                  # see what is missing; fix any host FAILs it lists
HARBOR_JOBS=8 harbor/deps.sh          # system packages, QEMU, L1 image, Cloud Hypervisor
vcpkg install --x-feature=vfio-user
cmake -B build -G Ninja -DAK_VFIO_USER=ON && cmake --build build   # build/src/ak-testdev, ak-guest-testdev
harbor/check-host.sh                  # every row should now be PASS
```

The QEMU build runs under `nice`. `HARBOR_JOBS` defaults to `nproc`; on a
host shared with CI runners, such as reliant, set it to the free-core
count that `check-host.sh` reports. Fixes that need root, such as
joining the `kvm` group or turning on nested KVM, are printed by
`check-host.sh` but never applied by either script.

## Phase 1: the emulated backplane

Prerequisites: a host set up as above.

Run:

```bash
harbor/phase1.sh                       # 2 slots, one PCIe root port each
harbor/phase1.sh --topology switch     # opt-in: slots behind an emulated PCIe switch
harbor/phase1.sh --keep                # leave L1 running to poke at it
```

Phase 1 boots one L1 server with N `ak-testdev` board processes, then
checks inside L1:

- IOMMU on, strict, ATS off
- one IOMMU group per slot
- ACS on every bridge above each slot
- MMIO reaching each board process
- a function reset reaching each board process

It exits non-zero on any failure. On failure the logs stay in
`harbor/.run/phase1/`: the board processes' `slot*.log`, L1's
`console.log`, and the exact `qemu.cmdline`.

## Phase 2: passthrough to an L2 guest

Extra prerequisites: `harbor/deps.sh ch` (Cloud Hypervisor v54.0 static
binaries, pinned by SHA-256) and `ak-guest-testdev`, which the normal build
produces (`build/src/ak-guest-testdev`, a static PIE).

```bash
harbor/phase2.sh                 # 2 slots: slot 0 at boot, slot 1 hot-plugged
harbor/phase2.sh --slots 3       # slots 0-1 at boot, slot 2 hot-plugged
harbor/phase2.sh --keep          # leave L1 running (SSH on 127.0.0.1:2223)
```

Phase 2 boots L1 as phase 1 does (on SSH port 2223, so both can run on one
host), binds every test device to `vfio-pci` in L1, and starts an L2 guest
under Cloud Hypervisor with all but the last device. The L2 guest is L1's
own kernel (decompressed to the ELF `vmlinux` Cloud Hypervisor boots) and a
busybox initramfs built inside L1 by `l1/l2-image.sh`, so nothing more is
downloaded. In the guest, `ak-guest-testdev` drives each device through
vfio and checks:

- MMIO: BAR0 magic, version, slot ID, scratch patterns
- MSI-X: each of the 4 vectors arrives on its own eventfd and only there
- DMA: the board process fills a guest buffer, writes exactly the length
  asked, and rejects a zero length
- reset: `VFIO_DEVICE_RESET` reaches the board process

The L2 guest has no IOMMU of its own, so it uses vfio's no-IOMMU mode and
gives the device guest-physical addresses; those still pass through L1's
vIOMMU and QEMU's vfio-user client on the way to the board process. Then
the last device is hot-plugged into the running guest (`ch-remote
add-device`), checked the same way, and unplugged (`ch-remote
remove-device`); the guest must see it arrive and leave, and L1 must have
it back on `vfio-pci`. From L0, `phase2.sh` also checks that every board
process logged the guest's reset and never refused a DMA mapping.

On failure the logs stay in `harbor/.run/phase2/`: `l2-console.log` is the
guest's serial console, next to phase 1's `slot*.log`, `console.log` and
`qemu.cmdline`.

## Test controller

`ak-test-controller` (built from `src/harbor/`) stands in for kythira's EC2
module until it exists: it listens for one server's helm over mutually
authenticated TLS, waits for it to register, then runs a script of signed
commands, mapping updates and expectations, printing every report helm
sends. Phases 3 to 5 drive the system with it.

```bash
openssl genpkey -algorithm ed25519 -out controller-ed25519.pem   # its public key goes in hull's key table
ak-test-controller --listen 0.0.0.0:7443 \
    --ca server-ca.pem --cert controller.pem --key controller-key.pem \
    --signing-key controller-ed25519.pem --key-id 1 --server-id 7 \
    --script phase3.txt
```

```text
# phase3.txt
create-network 0x55
expect ok
create-vm 0x1001 2 1024
expect accepted
map-update 0x55 1 0x10,02:00:00:00:00:10,fd00::1,10.0.0.16   # NIC,MAC,VTEP[,GUEST_IP ...][,nocheck][,sg][,subnet=ID]
wait map_applied
```

Command sequence numbers start after the `last_command_seq` in helm's
inventory, as the real controller's do. The full script language is in
`src/harbor/test_controller.hpp`. Exit status 0 means every line passed,
1 that one failed (its line number is printed), 2 a usage or setup error.

## helm daemon

`ak-helm` is helm as a running daemon: it powers each slot's board process
(the PowerSequencer over harbor's `ProcessBackplane`), opens each board's
sideband socket once it is ready, reads the role's functions and cleans
them into the pool, then releases the host and connects to the controller
over mTLS, so the first inventory the controller sees already lists every
function. Controller commands go through the CommandRouter and mapping
updates to every net role; `SIGTERM` holds the host and powers the slots
off.

```bash
ak-helm --check harbor/helm.conf.example   # parse a configuration only
ak-helm --config /etc/antikythera/helm.conf
```

The configuration format is in `src/helm/helm_config.hpp`; see
[`helm.conf.example`](helm.conf.example). The mailbox to hull
(MailboxDevice, helm task 8) is not built yet, so until it is every
command the router relays is answered `internal_error`; registration,
inventory, slot power, cleaning, mapping updates and status reports run.

## oar-net virtio-net function

`ak-oar-net` (built with `-DAK_VFIO_USER=ON`) serves one virtio-net NIC
over vfio-user, with the MAC, MTU and NIC ID helm would assign. Until the
VSwitch exists, `--tap IFNAME` bridges its frames to a TAP device:

```bash
sudo build/src/ak-oar-net --socket /tmp/n.sock --nic-id 7 \
    --mac 02:00:5e:10:20:30 --mtu 1500 --tap aknet0 &
sudo harbor/oar_net_smoke.py /tmp/n.sock aknet0
```

`oar_net_smoke.py` plays the vfio-user client and the guest driver itself
(no QEMU), checking the PCI identity and capabilities, a frame each way
through the TAP, and that the guest cannot rewrite the MAC. Passing the
function through to an L2 guest follows phase 2's path with `ak-testdev`.

## oar-blk storage role

`ak-oar-blk` (built with `-DAK_VFIO_USER=ON`) serves virtio-blk functions
over vfio-user, one socket per `--function`, and takes helm's sideband on
`--sideband` with the addresses from helm's `slot` directive:

```bash
build/src/ak-oar-blk --volumes /var/lib/antikythera/volumes \
    --sideband /run/antikythera/slot2-sideband.sock \
    --addr 0x12 --helm-addr 0x08 --eid 18 --helm-eid 8 \
    --function /tmp/b0.sock --function /tmp/b1.sock
```

Volumes are files in `--volumes`, created, rewrapped and erased only on
helm's request; between attachments each function is an empty disk with
no key. Booting an L2 guest from a volume is oar-blk task 7.

## Placements: topology files

A topology file (`topologies/*.topo`, format in `topology.py`) names the
servers, the boards in each server's slots, the functions each board
carries (`mailbox`, `nic`, `blk`), and the placement:

- **combined:** one board carries the mailbox and the server's NICs. helm
  serves the mailbox; one `ak-oar-net` serves the NICs, with one VTEP.
- **split:** a control board carries only the mailbox, and each network
  role has a board of its own, with its own process and VTEP.

```text
# topologies/split.topo
placement split
server srv1 cpus 4 mem 4G ssh-port 2241
board ctl slot 0
function mailbox ctl
board net0 slot 1
function nic net0
function nic net0
board net1 slot 2
function nic net1
```

`topology.py check FILE` validates a file and prints its layout.
`topology.py render` writes one server's run files:

- `helm.conf` for `ak-helm`: a `slot` per data-plane board, the mailbox,
  and `l1/run.sh --rendered DIR` as the host
- `qemu.args`: slot N's root port at L1 address `00:(0x10+N).0`, and a
  board's functions at device 0, functions 0-7, with the mailbox first
- `hull.conf`: hull's allow-list for that layout
- `expect`: what the in-L1 check looks for

```bash
harbor/placement.sh                               # combined, split, then two-server
harbor/placement.sh harbor/topologies/split.topo  # one file
harbor/placement.sh harbor/topologies/three-server.topo
harbor/placement.sh --keep my.topo                # leave it running afterwards
```

For each file, `placement.sh` brings up the datacenter network (below),
renders every server, makes throwaway TLS and controller keys, and runs
`ak-helm --check` and then one `ak-helm` per server, side by side. helm
powers the board processes inside its server's namespace, serves the
mailbox and releases L1. The run then checks:

- **L0:** helm booted every data-plane slot with none faulted, and there
  is one board process per board, with one VTEP per network role; every
  board runs in its server's namespace, and each VTEP listens at its own
  address on port 6081
- **datacenter:** from every server, every address of every other server
  answers over `br-dc` (`dcnet.sh check`)
- **L1** (`l1/topology-check.sh`): every function is at the port and
  function number the topology gives, with its PCI ID, alone in its IOMMU
  group; `hull-init` accepts the rendered `hull.conf` and inventories
  exactly those functions

Stopping helm stops L1 and the boards, and the run fails if anything helm
started is still running. Every vfio-user function carries an ACS
capability (libvfio-user patch 0002), so the functions of a multi-function
board get IOMMU groups of their own. Without it, hull refuses a combined
board. The host needs `ak-helm`, `ak-oar-net`,
`ak-oar-blk` and `hull-init` built with `-DAK_VFIO_USER=ON`.

## The datacenter network: several servers

`dcnet.sh` gives each server of a topology a network namespace of its own,
joined by a bridge, `br-dc`, that stands in for the datacenter network
(task 7). `topology.py dc-plan FILE` picks the addresses, all on the ULA
prefix `fd61:6b68:6172::/64`:

| Address | Who |
|---|---|
| `::ff:1` | the datacenter itself, on `br-dc` |
| `::N:1` | server N (its place in the topology file, from 1) |
| `::N:(10+slot)` | the network role on that slot of server N: its VTEP, on port 6081 |

```bash
harbor/dcnet.sh up $(harbor/topology.py dc-plan harbor/topologies/three-server.topo)
harbor/dcnet.sh check                       # every server pings every other one
harbor/dcnet.sh exec srv2 -- ip -6 addr     # run something in srv2's namespace
harbor/dcnet.sh down
```

Every board process of a server runs in that server's namespace: the
rendered `helm.conf` starts each one through `dcnet.sh exec`, which execs
it there, so helm still holds the board's own PID. helm, the L1 QEMU and
the controller link stay on L0's own network: only the data plane crosses
`br-dc`. The bridge sits in a namespace of its own too, so nothing on the
host's network changes and `down` (or killing the `sleep` processes that
hold the namespaces) leaves nothing behind.

As an ordinary user the namespaces belong to an unprivileged user
namespace (the board processes are root only inside it); as root they are
plain network namespaces. Ubuntu 24.04 refuses unprivileged user
namespaces their capabilities by default, so there run as root, or set
`kernel.apparmor_restrict_unprivileged_userns=0`. `dcnet.sh probe` and
`check-host.sh` say which applies. Addresses are added with `nodad`, so a
VTEP can bind the moment `up` returns.

## Fault injection: boards that die, cables that come out, resets that hang

`placement.sh --faults harbor/topologies/split.topo` runs the placement
checks and then breaks one slot at a time (task 10). With `--faults` the
render starts every board under `board.py`, a slot wrapper that gives a
bare process what a real slot has: helm's sideband goes through it, so it
can be pulled (SIGUSR1); its next reset can be held (`BOARD.stall`); and
after helm power-cycles the slot it hot-plugs the board's functions back
into L1 over QEMU's QMP socket, as a real host sees a slot power cycle
(QEMU cannot reconnect a vfio-user device to a restarted server).

| Case | Fault | What must happen |
|---|---|---|
| kill | SIGKILL a network role | helm power-cycles the slot, the new board's functions come back in L1, the L0 and L1 checks pass again, no other board restarts |
| drop | its sideband pulled for 20 s | helm logs `sideband dropped, dialling it again` and redials until the board answers; the slot is never power-cycled and the board keeps its PID |
| stall | a kill whose next reset hangs 45 s | helm's first power cycle times out (30 s link timeout), the second brings it back |
| stuck | a kill whose reset never ends | after three power cycles helm faults that slot alone; helm, L1 and every other board carry on |

```bash
harbor/placement.sh --faults harbor/topologies/split.topo
echo 20 >harbor/.run/placement-split-srv1/blk0.drop     # by hand: pull blk0's cable for 20 s
pkill -USR1 -f 'board.py --name blk0 '
```

## Phases 3 to 5: helm, hull and the test controller

`phase3.sh`, `phase4.sh` and `phase5.sh` drive the real control plane on
top of a placement (task 8). `servers.sh`, which all three source, brings
the servers up: the datacenter network, a CA with one certificate for the
controller and one per server, an `ak-test-controller` per server on
`127.0.0.1:7440+N` running that phase's script, an `ak-helm` per server's
render (its `controller` line names that controller), then L1. Inside each
L1, `l1/hull-setup.sh` reserves one 1 GiB page, mounts `/run/hull/mem`,
makes the `hull` cgroup, builds the tenant image (`l2-image.sh` with
`virtio-net virtio-blk` and `l1/tenant-init.sh`, which runs
`ak-harbor-tenant`) and starts `hull-init`; the phase waits for the agent's
`hull-agent: server N` line and the controller's `server N registered`.

| Script | Topology | What the controller script checks |
|---|---|---|
| `phase3.sh` | combined | `create-network`, `create-vm`, a booting NIC, a second NIC hot-plugged and detached, `destroy-vm` (then `unknown_vm`): one Cloud Hypervisor runs, then none |
| `phase4.sh` | combined | `create-volume`, `attach-volume`, `detach-volume`, `delete-volume` on oar-blk |
| `phase5.sh` | two-server | a VM on each server, NICs on one VNI, a shared map: the tenants ping each other and `tcpdump` on `br-dc` sees the echo both ways between the two VTEPs |

hull-agent takes commands only under a key compiled in, so build it with
the key the phases will use:

```bash
cmake -B build $(harbor/phase5.sh keys /tmp/harbor-keys) -DAK_VFIO_USER=ON
cmake --build build --target ak-helm hull-agent ak-test-controller ak-harbor-tenant
harbor/phase3.sh --keys /tmp/harbor-keys
```

## The harbor runner job

`.github/workflows/harbor.yml` runs phase 1, phase 2, the placement run
(combined, split, two servers) and phases 3 to 5 on a self-hosted runner labelled `harbor`,
once the repository variable `AK_HARBOR_RUNNER` is `true` (task 9). It
caches the pinned QEMU and the L1 image between runs and keeps the run
directory's logs as an artifact on failure. The parts that need no KVM
(shellcheck, the topology tests, the datacenter network for every shipped
topology) run on a hosted runner in `ci.yml`'s `harbor-host` job.

## bluefield2 mode: the card as a VM

For the BlueField-2 control card
([`.kiro/specs/bluefield2-control-card/`](../.kiro/specs/bluefield2-control-card/),
task 10): the card is a VM, the server's host is an L1 VM, and `bmc_sim.py`
(ak-bmc-sim) is the server's BMC. A BlueField-2 takes its power from the
slot, so ak-bmc-sim starts the card VM with the host, stops it when the
host goes off, and on a host restart keeps the card running or resets it
(`--warm-reset keep|reset`).

- **card VM:** UEFI Secure Boot with a throwaway key enrolled as PK, KEK
  and db; its eMMC as a 16 GiB virtio disk that the factory installer
  partitions; the out-of-band port on `br-dc` (user networking without
  one); 8 vCPUs and 16 GiB unless told otherwise.
- **host L1:** q35 with an emulated IOMMU, OVMF, the host port first in
  boot order (helm's UEFI HTTP Boot), and every function on a root port of
  its own.
- **functions:** the host port, the mailbox and the guest NICs are NIC
  pairs over unix sockets in the run directory. The card's end listens and
  the host's reconnects, so either VM can restart alone. A guest NIC
  hot-plug is a QMP `device_add` on a spare host root port, wired to one
  of the card's spare NICs. A real card makes its representors in
  software, so the card VM needs no PCI hot-plug.
- **ak-bmc-sim:** Redfish power, boot override, `Bios` and
  `Bios/Settings` (a staged job lands at the next boot), and iDRAC's AC
  recovery attributes. A control socket injects faults: AC loss, BIOS
  drift, an unreachable BMC, a card reboot.

```bash
harbor/bf2/build.sh --arch x86_64 --bin-dir build/src --linux-src ~/linux \
    --out /tmp/bf2                         # kernels, signed image, installer
harbor/bluefield2.sh prepare --image-dir /tmp/bf2/image \
    --installer /tmp/bf2/installer/installer.efi --cert /tmp/bf2/db.crt --pki /tmp/bf2/pki
harbor/bluefield2.sh smoke                 # the per-change check
harbor/bluefield2.sh faults                # task 11's faults that need no controller
```

```bash
harbor/bf2/build.sh ... --hull build/src   # also the host's signed hull image
harbor/bluefield2.sh prepare ... --host-cert /tmp/bf2/db.crt --host-tpm
harbor/bluefield2.sh hull-boot --hull-dir /tmp/bf2/hull --pki /tmp/bf2/pki \
    --controller build/src/ak-test-controller
```

```bash
harbor/bluefield2.sh install && harbor/bluefield2.sh up && harbor/bluefield2.sh power on
harbor/bluefield2.sh bmc '{"op":"ac","present":false}'
harbor/bluefield2.sh nic add g2
harbor/bluefield2.sh down
```

`smoke` installs the card from its signed installer, powers the server
on, and checks five things:

- the card boots its eMMC to helm under Secure Boot;
- helm on the `bluefield2` profile seals the BMC credentials the install
  left in `ak-state`, reaches ak-bmc-sim, and serves the mailbox and
  HTTP Boot on the representors;
- the host network-boots from the host port;
- a guest NIC plugs in and unplugs;
- a warm reset leaves the card alone, and power off stops both VMs.

`faults` installs and boots the same way, then drives five faults
through ak-bmc-sim's control socket and checks that each ends with helm
serving the host again:

1. the card reset alone under a running host (the host VM keeps running);
2. the BMC unreachable at a card boot: the BIOS cannot be read, so helm
   keeps the host parked (no DHCP or HTTP on the host port) until a boot
   that reaches it;
3. host firmware drift (`PxeDev1EnDis` turned on behind helm's back):
   parked until put back;
4. cold start by AC loss: both VMs stop, and when AC returns the BMC's
   recovery policy powers the host on and the card with it;
5. both slots refused by Secure Boot: the card's UEFI falls back to its
   out-of-band port (second in its boot order), and a reinstall brings
   helm back.

`hull-boot` is the host's whole boot from the card (dpu-profiles
Requirement 4, with helm as the provisioning carrier). ak-test-controller
assigns `hull.efi` with a signed `boot_image` record that names the
model profile of `models/harbor-bf2` (boot_image v2);
`harbor/bf2/boot_layer.py`, a read-only path-style object store at
10.0.2.102:80 on the card's user network, holds the image under
`v1/images/<sha256>/data` and the profiles under `v1/profiles/<sha256>`;
helm fetches both into its sealed store and serves the image to the
host's UEFI HTTP Boot. The image is the one-for-every-model kind
(`.kiro/specs/host-model-profiles/`): no hull.conf baked in, so hull-init
asks helm for the frame and the profile over the mailbox, a virtio-net
function with the reserved MAC `02:41:4b:4d:42:01` that hull finds by
its mailbox table and drives with its own VFIO driver. The host runs
OVMF with Secure Boot (the image's signer enrolled) and a swtpm TPM. The
scenario checks that PCR 11 is what `hull/build-image.sh` predicted, that
hull-init's PCR 15 is exactly one extend of the provisioning frame it
asked helm for, that hull-init took model `harbor-bf2`'s allow-list from
the profile the frame names, and that it then starts the agent with
server 7 and helm's boot epoch. Last, the controller assigns the same
image with `models/harbor-bf2-one`'s profile and power-cycles the host,
which must boot that model (the same PCR 11, one guest NIC function).

`role-faults` (x86_64, `--oob-bridge none`) needs a card image built
from a tree with `ak-oar-net` (`AK_VFIO_USER=ON`): bf2/build.sh then adds
the data role as an init.conf service, a helm.conf slot with no ARGV for
it, and `ak-harbor-card-agent`, a fault agent only harbor's image
carries, which `bluefield2.sh` reaches through a QEMU hostfwd. It crashes
helm (SIGSEGV), kills oar-net, and starts a process in oar-net's cgroup
that takes memory until `memory.oom.group` kills the cgroup whole. Each
time ak-card-init restarts only that service, helm logs `slot 1:
recovered` once it reopens the data role's sideband, the card VM is not
reset and the host VM keeps running.

`hull-boot --load` (x86_64, `--oob-bridge none`) is task 11's load test
(Requirement 6.7). With hull's agent up, ak-test-controller sends
`vm-status` commands, which helm relays to hull over the mailbox. It
times each one (`command N: round trip X us` in controller.log), first
with the card idle and then with the fault agent spinning every CPU of
the oar-net and oar-blk cgroups. Every command must come back before
helm's command timeout, the controller link must stay up, helm must not
restart and the card must not reset. bf2/build.sh builds hull-init and
hull-agent again in OUT/hull-build with harbor's controller key compiled
in, because hull-agent takes commands only under a compiled-in key.

`card-update` (needs bf2/build.sh's OUT/image-update) tests the card's
own image update and its decommission. ak-test-controller assigns the
second image (`card-image`), helm fetches it from the boot layer and
writes the inactive slot with nothing restarted. Two host power cycles
show slot B booted on trial and then, after `power-policy`'s keep_image,
as the primary. A `decommission` ends it: helm reports it and clears its
keys, media and identity. Each power cycle drops helm's controller link,
and `wait-reconnect` waits for helm to register again.

`storage-vm` (storage-vm-nvme task 19f) is the host_storage placement:
helm and oar-net on the card, oar-blk only in a storage VM on the host.
It needs `bf2/build.sh --storage-vm` (trees built with
`AK_HOST_STORAGE_VM`, ak-storage-vm with SPDK, the patched Cloud
Hypervisor), which builds its own card image (helm's slot 4 is the
storage VM's sideband, and the card runs as host-storage with oar-net on
uplink p1) and `OUT/hull-storage/hull-storage.efi` with the model
`harbor-bf2-storage`. Prepare with `--storage-vm` (the host's NVMe drive
and storage function) and `--host-cpus 6`:

```bash
harbor/bf2/build.sh --arch x86_64 --bin-dir build/src --linux-src /tmp/linux \
    --out /tmp/bf2 --hull build/src --storage-vm
harbor/bluefield2.sh prepare ... --host-cert /tmp/bf2/db.crt --host-tpm --storage-vm \
    --host-cpus 6 --host-mem 12G --card-mem 8G --oob-bridge none
harbor/bluefield2.sh storage-vm --hull-dir /tmp/bf2/hull-storage --pki /tmp/bf2/pki \
    --controller build/src/ak-test-controller
```

The controller's host-storage `card-placement` applies at a host power
cycle; then the host boots hull-storage, hull boots storage VM 1, oar-blk
in it formats the drive and serves, helm's slot 4 opens over the host
port, `bf2/storage_net.py` on the far end of p1 gets an ARP answer from
the storage VM on VLAN 30, and a tenant times I/O to a volume the storage
VM serves. `.github/workflows/harbor-bluefield2-storage.yml` runs it.

helm.conf carries the R640 firmware policy and `up` gives ak-bmc-sim a
BIOS that meets it. `BF2_BMC_TIME_SCALE=0.05` shortens ak-bmc-sim's AC
recovery delay.

Under KVM it takes a few minutes. Under TCG, with no `/dev/kvm`, the
installer and the card's boot take about four minutes each.
`.github/workflows/harbor-bluefield2.yml` runs it on a self-hosted runner
labelled `harbor`, but only once the repository variable
`AK_HARBOR_RUNNER` is `true`:

- `x86_64` on pull requests;
- the real `arm64` image under TCG nightly.

The card's helm.conf (written by `bf2/build.sh`) reaches ak-bmc-sim at
10.0.2.100:443 and a controller at 10.0.2.101:7443 through QEMU's user
network, forwarded to L0 by `bf2/fwd.py`; set `BF2_CONTROLLER_PORT` to
the port an `ak-test-controller` listens on (default 7443). With none
listening, helm keeps the host parked and retries its link. The host
fetching hull from helm's HTTP Boot waits on the provisioning carrier
(the note on #217).

## kvm mode: a cardless server on nested KVM

For servers without a helm card
([`.kiro/specs/helm-kvm-guests/`](../.kiro/specs/helm-kvm-guests/), task
12): the server is an L1 VM with no card at all. It boots its helm disk
under UEFI Secure Boot with a software TPM, and hull starts the helm group
as Cloud Hypervisor guests inside it. That needs nested KVM on L0.

- **L1:** q35 with an emulated IOMMU, OVMF with the hull image's
  throwaway certificate as PK, KEK and db, and swtpm. The helm disk is a
  virtio disk at `00:04.0` and the control port a virtio NIC at `00:03.0`
  on QEMU's user network. hull passes both to the active guest.
- **helm guest:** `hull/build-helm-guest.sh`'s image with a throwaway PKI.
  Its descriptor is signed with the run's image key. Its helm.conf
  dials a controller at 10.0.2.2:7443, which is L0's port 7443.

```bash
harbor/kvm.sh keys                         # prints the CMake arguments
cmake -B build-kvm -DCMAKE_BUILD_TYPE=Release -DAK_VFIO_USER=OFF <those arguments>
cmake --build build-kvm --target hull-init hull-agent ak-host-install ak-card-init ak-helm ak-image-pack
harbor/kvm.sh build --bin-dir build-kvm/src --linux /path/to/linux
harbor/kvm.sh smoke                        # install, boot, helm guest 1 on the mailbox
```

`install`, `up`, `wait REGEX`, `console` and `down` run the steps one at a
time. hull-agent prints each change in the helm group on L1's console:
`helm guest N active`, `helm guest N fenced` and `helm mailbox:
connected`, and the image passes `--vmm-stderr` so Cloud Hypervisor's
errors land there too. Without `/dev/kvm`, L1 runs on TCG: hull starts
and promotes helm guest 1 on the emulated SVM, but the guest is too slow
to dial the mailbox before it is fenced, so `smoke` refuses to run.

`build --storage-vm` adds storage VM 1
([`.kiro/specs/storage-vm-nvme/`](../.kiro/specs/storage-vm-nvme/), tasks
13 and 14) with L1's NVMe drive, and `latency` then runs task 12's
interrupt latency comparison: for each of `interrupts relay` (phase 1) and
`interrupts direct` (phase 2) it installs that hull image, starts
`ak-test-controller` on L0's port 7443, creates VM 1 and a 1 GiB volume on
the storage VM's drive (which that image's storage VM formats:
`blank-drives format`) and attaches it as NVMe. The tenant,
`ak-harbor-tenant`, times queue-depth-1 4 KiB reads and writes and prints
them on its console, which the debug image puts on L1's;
`latency-summary.md` compares the two modes. The `--bin-dir` tree then
also needs SPDK (`AK_VFIO_USER=ON`) and the `ak-storage-vm`,
`ak-storage-relay`, `ak-harbor-tenant` and `ak-test-controller` targets.

`build --storage-vm --direct-drives` adds a whole NVMe drive behind L1's
root port `00:0b.0`, hull.conf's direct drive 6.0
([`.kiro/specs/storage-vm-nvme/`](../.kiro/specs/storage-vm-nvme/), task
20d), and `drives` runs its case on latency's direct image. L1 first
boots with a drive whose Sanitize Status log does not say Global Data
Erased: hull must hold it ("data present at boot") and leave its data.
Then L1 boots with a blank drive and the test controller: VM 1 gets the
drive at `create-vm 1 1 1024 drive 6 0` (a second VM asking for it gets
`conflict`) and boots by a volume, and its tenant finds the drive blank
and writes a pattern on it. After `destroy-vm 1` hull sanitizes the drive
and it is ready again; VM 2 gets it and must find it blank. hull prints
each step (`direct drive 6.0 (...): ready`, `in use`, `sanitizing`,
`direct drive slot 6 sanitized: ok (...)`). QEMU's nvme device has no
Sanitize command or log, so this needs `deps.sh qemu`'s QEMU, with
`qemu-patches/0002`; its `sanitized=on|off` property says whether the
drive starts as erased.

## Layout

| Path | Purpose |
|---|---|
| `lib.sh` | shared paths, pins and helpers |
| `check-host.sh` | prerequisites check; reports every problem at once |
| `kvm.sh` | kvm mode: a cardless server L1 running hull and its helm guests |
| `latency_summary.py` | `kvm.sh latency`'s table: relay against direct interrupts |
| `deps.sh` | pinned QEMU build and verified L1 image download |
| `l1/run.sh`, `l1/stop.sh` | start and stop one server (board processes, then QEMU) |
| `l1/phase1-check.sh`, `l1/testdev_mmio.py` | the checks that run inside L1 |
| `phase1.sh` | phase 1 end to end |
| `l1/phase2-check.sh` | runs inside L1: vfio-pci binding, L2 boot, guest checks, hot-plug and unplug |
| `l1/l2-image.sh`, `l1/l2-init.sh` | build the L2 guest inside L1 (kernel + busybox initramfs) and its `/init` |
| `phase2.sh` | phase 2 end to end |
| `topology.py`, `topologies/` | topology files: parse, check placement rules, render a server's helm.conf, QEMU devices and hull.conf |
| `placement.sh`, `l1/topology-check.sh` | the placement run: ak-helm on a render, then the L0 checks and the in-L1 PCIe and hull-init checks |
| `faults.sh`, `board.py` | fault injection (`placement.sh --faults`): the cases, and the slot wrapper every board then runs under |
| `helm.conf.example` | sample `ak-helm` configuration (ctest parses it) |
| `oar_net_smoke.py` | drives a running `ak-oar-net` over vfio-user without QEMU (see below) |
| `mailbox_smoke.py` | drives helm's mailbox function (`tests/mailbox_vfu_probe`) over vfio-user; runs in ctest when libvfio-user is built |
| `bluefield2.sh`, `bf2/vm.sh`, `bf2/qmp.py`, `bf2/fwd.py`, `bf2/build.sh` | bluefield2 mode: prepare, install, power, hot-plug, smoke; the two VMs' QEMU; QMP; the image and installer build |
| `bf2/storage_net.py` | bluefield2 storage VM case: the storage network's far end on the card's uplink |
| `bf2/ipv4_pcap.py` | bluefield2 storage VM case: prints the host port's IPv4 frames (DHCP, HTTP Boot) when the host does not boot |
| `bf2/link_sampler.py` | bluefield2 storage VM case: samples both ends of the host port's virtio queues and the card's link counters, and examines the card's QEMU (threads, sockets, gdb) when it stops answering QMP |
| `bf2/link_relay.py` | bluefield2 storage VM case: every link between the two QEMUs (the storage link and each host function), dropping what a side does not take instead of stalling QEMU |
| `bmc_sim.py` | ak-bmc-sim, the bluefield2 mode's BMC (Redfish power, BIOS jobs, AC recovery, coupled card power) |
| `kernel/` | hull kernel fragments (strict `hull.config`, per-arch, `l1-debug.config`), resolver and checker; see [`kernel/README.md`](kernel/README.md) |
