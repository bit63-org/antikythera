# Implementation Plan — hull: the minimal host and its agent

## Status: 9/11 tasks complete

## Tasks

- [x] 1. Kernel config fragment for harbor L1 (permissive: includes IP for
  debugging) and the target `hull.config` (strict). _Requirements: 2_ —
  `harbor/kernel/`: `hull.config`, `x86_64.config`, `l1-debug.config`,
  `build.sh` (allnoconfig + fragments) and `check-config.py`, which
  checks the resolved .config against the fragments and Requirements
  2.2/2.3. CI resolves both variants against Ubuntu's linux-source-6.8.0
  and builds the strict kernel, which boots under QEMU (TCG) to the
  missing-init panic with the IOMMU in strict mode and VFIO loaded. The
  2.4 command line comes with the UKI (task 10).
- [x] 2. Phase-1 check script for L1: IOMMU groups, ATS state, ACS on
  ports, reset reaching the device server. `harbor/l1/phase1-check.sh`
  (harbor task 4); passes on nested KVM with the `rootports` topology
  (2026-11-18).
  _Requirements: 5.2_
- [x] 3. Init binary: mounts, `vfio-pci` binding by allow-list, IOMMU group
  check. _Requirements: 3.1, 5.1, 5.2, 5.3_ — `src/hull/init_main.cpp`
  (`hull-init`) over `src/hull/host_setup.*`: mounts `/proc`
  (`hidepid=2`), `/sys`, `/dev`, `/run`, 1 GiB hugetlbfs and cgroup v2
  with the VM controllers on; reads the allow-list `/etc/hull/hull.conf`
  from the signed initramfs (the mailbox's PCI ID, one line per slot
  naming its downstream port, function type and PCI ID, and where the
  server ID comes from); finds the mailbox (exactly one) and each slot's
  functions in sysfs, numbered per slot in address order, VFs reset by
  FLR and the rest by bus reset; binds each to `vfio-pci` and checks the
  binding took; requires each, the mailbox included, to be alone in its
  IOMMU group; writes `/run/hull/inventory` and execs `hull-agent`. Any
  failure exits, which as PID 1 panics the kernel. `src/hull/agent_main.cpp`
  (`hull-agent`) loads the compiled-in controller keys (CMake cache
  variable `AK_HULL_CONTROLLER_KEYS`; it refuses to start with none),
  the inventory and the CPU and huge-page resources, creates the VM
  cgroup parent, maps the mailbox, drops every capability but the seven
  it needs to run jails (`capabilities.*`, Requirement 9.1) with
  no_new_privs, sends `HOST_FAULT agent_restarted` and runs the poll
  loop over the MSI-X eventfd and the VMMs' pidfds. Tested over a fake
  sysfs tree, including `hull-init` end to end with a stand-in agent
  (`tests/host_setup_test.cpp`) and the capability drop in a child;
  parsers fuzzed by `fuzz_host_config`. SR-IOV boards (Requirement 5.3):
  an allow-list `sriov port <bdf> pf <vendor>:<device> vfs <n>` line
  makes init find that one PF below the port, bind it to `vfio-pci`, turn
  on `vfio_pci`'s `enable_sriov` parameter and set `sriov_numvfs` before
  discovery, so the slot lines pick up the VFs; the PF is never opened,
  never in the inventory, and may not share an ID with a slot on its
  port. Tested over the fake tree. Not yet run against a real SR-IOV
  board; guest use of such VFs needs the VF token (design.md "Init").
- [x] 4. MailboxClient over VFIO (BAR0 mmap, MSI-X eventfd, no DMA).
  _Requirements: 3_ — `src/hull/`: `MailboxClient` (doorbell check, one
  copy of `CMD_SLOT` with 32-bit reads, `authenticate()`, body decode,
  `CommandHandler`, exactly one response written in full before
  `RSP_DOORBELL`; refusals answer `malformed`, `wrong_server`, `bad_signature`,
  `stale_sequence` or `unsupported`, and only a slot naming no command
  type goes unanswered; events through `send_event`). The doorbell
  baseline is taken at `attach()`, so a command left in the slot from
  before an agent restart is never re-run. `VfioMailbox` opens the group
  in a type1 container with an empty IOMMU domain (no `MAP_DMA`), maps
  BAR0 (pread/pwrite when it cannot be mapped), enables memory space and
  bus mastering for the MSI-X write, and wires vector 0 to an eventfd.
  Tested end to end against helm's `MailboxDevice`; fuzzed from slot
  bytes. The real-VFIO path runs in harbor.
- [x] 5. SignatureVerifier (OpenSSL Ed25519) and sequence tracking.
  _Requirements: 4_ — `src/hull/`: `SignatureVerifier`, `SequenceTracker`
  and `authenticate()` (decode, server ID, signature, sequence). The
  compiled-in key table arrives with the agent binary (task 3);
  `authenticate()` takes the key ID and server ID from the signed slot
  header (mailbox protocol v3) and the agent's own server ID as an
  argument.
- [x] 6. Resource allocator: cores (whole, SMT-aware) and 1 GiB pages.
  _Requirements: 6.1, 8.1_ — `src/hull/`: `CpuTopology` (strict cpulist
  parser, fuzzed; sysfs SMT siblings, isolated CPUs, free 1 GiB pages) and
  `ResourceAllocator` (whole cores, only cores fully in the isolated set,
  memory rounded up to whole GiB, refusal without partial allocation).
  Not NUMA-aware yet: one pool of cores and pages.
- [x] 7. Jail construction (namespaces, cgroup, Landlock, UID).
  _Requirements: 6.1, 9.1_ — `src/hull/`: `spawn_jailed()` (clone3 into
  new user/PID/mount/IPC/net/UTS/cgroup namespaces, a 1:1 map of the VM's
  own UID/GID from `UidPool`, fresh `/proc`, Landlock ruleset built in the
  parent from the spec's path rules with TCP denied and abstract sockets
  and signals scoped where the ABI allows, every capability set emptied,
  no_new_privs, no core dumps, RLIMIT_MEMLOCK set from outside for VFIO
  pinning, a clean environment; a failing child step is reported with its
  errno) and `VmCgroup` (per-VM cgroup v2 node with cpuset, hugetlb.1GB,
  pids and memory limits from the `Allocation`, entered atomically with
  CLONE_INTO_CGROUP). Tested by running a probe inside real jails, as root
  in CI and unprivileged in ctest. The VmSupervisor (task 8) composes them
  with the Cloud Hypervisor arguments; seccomp stays Cloud Hypervisor's own.
- [x] 8. VmSupervisor: create/destroy with Cloud Hypervisor; reset and
  `DEVICE_RELEASED`. _Requirements: 6_ — `src/hull/`: `VmSupervisor`
  (`CREATE_VM` allocates, launches and sends `vm.create`, rolling back on
  any failure; `DESTROY_VM` kills and reaps the VMM, then resets each held
  function and queues one `DEVICE_RELEASED` per function; an exit hull did
  not cause queues `VM_EXITED` first; events go out only after the
  command's response; `LIST_VMS`/`VM_STATUS` answer with the payloads now
  defined in `mailbox.hpp`), `JailedVmmLauncher` (UID, 0700 run
  directory, cgroup, jail, wait for `vmm.ping`; the handle releases all of
  it), `ChApiClient` (one HTTP/1.1 request per connection over the API
  socket with a deadline; strict reply parser and a strict bounded JSON
  reader for `vm.info`, both fuzzed in `fuzz_vmm_reply`),
  `vm_config_json` (vCPUs pinned 1:1 to the allocated cores, 1 GiB pages,
  serial and console off), `DeviceInventory` and `SysfsFunctionResetter`
  (`reset_method` bus or flr, then `reset`), and `AgentHandler`, which
  dispatches every command. Tested with fakes and end to end against
  `tests/fake_vmm`, a stand-in that takes Cloud Hypervisor's command line
  and answers its API, inside real jails (root in kernel-interop,
  unprivileged in ctest). A created VM boots once task 9 attaches its
  volume; the real Cloud Hypervisor runs in harbor (phase 3).
- [x] 9. Attach/detach via the VMM API socket with eject timeout policy.
  _Requirements: 7_ — `src/hull/vm_supervisor.*`: `ATTACH_DEVICE` and
  `ATTACH_VOLUME` check the boot inventory (slot, type, function) and
  that no VM holds the function, hand its VFIO group node to the VM's UID
  (`VmmHandle::grant_group`, chown 0600, refusing anything but a
  character device), then `vm.add-device`: a cold-plug before boot, a
  hot-plug after. The first storage function attached to a created VM is
  its boot volume and the VM boots right after (Requirement 6.2). A
  timed-out add is resolved from `vm.info`, so a function the VMM did
  take is never booked as free. `DETACH_DEVICE` and `DETACH_VOLUME` send
  `vm.remove-device`; before boot that releases at once (`ok`), after it
  the agent answers `accepted` and `poll_detaches()` releases the
  function once it leaves `vm.info` (the guest ejected it). At the
  timeout `destroy_vm` kills the VM (`VM_EXITED`, then every function
  released); `force` resets the function in place, because Cloud
  Hypervisor cannot hot-unplug without the guest, and releases it when
  the guest ejects it or the VM ends. Every release revokes the group
  node, resets the function and sends `DEVICE_RELEASED`. helm now waits
  `timeout_s` longer than `release_timeout` for that event after a
  detach. Tested with fakes and end to end against `tests/fake_vmm`;
  the group-node handover is tested on real device nodes as root.
  `DetachPolicy::wait` (block-volume task 13) gets no deadline: helm
  relays it only after the guest let go, so the agent releases the
  function whenever the eject completes and never forces it.
- [x] 10. UKI build, Secure Boot signing and measured boot in harbor (OVMF
  with Secure Boot at L0). _Requirements: 1_
  As built: `hull/build-image.sh` stages hull-init as `/init`, the
  agent, Cloud Hypervisor (pinned digest) and the allow-list, writes a
  reproducible cpio (`hull/mkcpio.py`) and a signed UKI (ukify +
  sbsign), and predicts PCR 11 (`hull/pcr11.py`); the kernel gains the
  TPM drivers and forced lockdown in confidentiality mode; hull-init
  prints PCR 11 at boot. `hull/boot-smoke.sh` boots it in QEMU with
  OVMF's Secure Boot build and swtpm (CI job `hull-image`): signed
  boots and its PCR 11 matches the prediction, tampered and
  foreign-signed images are refused. Left open: how the provisioning
  frame reaches hull-init over UEFI HTTP Boot (the strict kernel has no
  block layer), and with it a PCR 15 boot test; a run as harbor's L1 on
  reliant. See `docs/hull-image.md`.
- [ ] 11. Host overhead measurement and documentation. _Requirements: 8.2_
- [x] 12. Service VMs: `service-vm` provisioning lines matched against
  the allow-list; `HostImageKind::service_vm = 8`; start before the
  mailbox with pinned cores, VFIO drives, the storage function, vsock
  (khold) or vTPM on the TPM proxy (S3); held devices refused in
  commands and subtracted from capacity; restart with backoff; mailbox
  `service_vm` (0x0062) stop/start/sanitize with per-drive results;
  helm reports service VMs; dedicated by default (tenant `CREATE_VM`
  refused, zero tenant capacity); `service-vm-mixed` socket-split checks
  in hull-init (NUMA locality of drives, whole cores, node-local locked
  memory, strict IOMMU, tenant pool on the other node), falling back to
  dedicated with the failed check reported; parser unit tests and fuzz targets; harbor
  case with a khold and an S3 service VM. Needs kythira
  metal-host-lifecycle task 18 for the provisioning lines and khold
  task 32. _Requirements: 11_
  - [x] 12a. Numbers and parsers: `HostImageKind::service_vm = 8`;
    provisioning frame version 3 carrying the layout
    (`proto/provisioning.hpp`); the `service-vm` / `service-vm-mixed`
    line parser (`hull/service_vm_config.hpp`, fuzzed) and the hull.conf
    allow-list lines; `hull/nvme_admin.hpp`, hull's own NVMe admin queue
    over VFIO for drive serials and sanitize (fuzzed against a hostile
    controller); mailbox `SERVICE_VM` 0x0062 (status/stop/start/sanitize,
    `ServiceVmState` answer) and event `DRIVE_SANITIZED` 0x0205. See
    design "Decisions made building task 12".
  - [x] 12b-1. The supervisor (`hull/service_vm_supervisor.hpp`): plans
    from layout + allow-list + serials, the jailed launch (VFIO drives and
    function, vsock, an S3 vTPM on the TPM proxy, the frame as initrd),
    restart with backoff, heartbeat fence, stop and start; one image per
    service (`service-vm-image <service> <path>`).
  - [x] 12b-2. Wiring: hull-init binds the allow-listed functions and the
    layout's VFs and hands the agent the frame; the agent reads the
    drives' serials, starts the VMs before the mailbox, relays khold's
    sideband and both heartbeats, reports losses as host faults, refuses
    held devices, and is dedicated by default (`hull/service_vm_host.hpp`;
    hull-agent `--provisioning-frame`). A layout that does not fit is
    logged and runs nothing, the host still dedicated; `service-vm-mixed`
    runs dedicated until 12d. Reporting the refusal to helm is 12e.
  - [x] 12c. The `SERVICE_VM` handler: status, stop, start, sanitize
    (`hull/service_vm_commands.hpp`). Sanitize stops the VM and runs
    NVMe Sanitize on each of its drives over hull's admin queue, one
    `DRIVE_SANITIZED` event per drive by serial; the VM stays stopped.
    While it runs, stop, start and sanitize answer `conflict`.
  - [x] 12d. `service-vm-mixed` socket split checks
    (`hull/socket_split.hpp`, run by hull-agent before anything starts):
    two NUMA nodes, one drive node, whole cores on it, its free pages,
    a strict IOMMU, tenant CPUs left on another node. Passing gives
    tenants only the other nodes' CPUs and pages (`cpuset.mems`);
    failing runs dedicated with the check logged (reported in 12e).
  - [x] 12e-1. Reporting: hull's `SERVICE_VM_STATE` event (0x0206) on
    each change and each mailbox connection, helm's `service_vm_state`
    (43) and `drive_sanitized` (44) reports, `service_vms` and the split
    byte in `hardware_identity`. `SERVICE_VM` itself already relays as
    any controller command does.
  - [x] 12e-2. helm: service VM images in the helm disk slot and
    `boot_image` kind `service_vm`; khold's sideband from the helm guest.
    The `HostImage` and `HostRelease` descriptors name a service VM
    image's service (`ak-image-pack --service`), helm keeps one
    assignment per service and writes `service-vm-<service>.raw` with
    its descriptor into the slot, and hull refuses an image signed for
    the other service. ak-khold takes `--sideband vsock:2050` and
    `--heartbeat` (`khold/service_vm_link.hpp`); helm needs only its
    `slot S vsock:1057 ...` line.
  - [x] 12f. harbor case: `harbor/kvm.sh build --service-vms` and its
    smoke, the `service-vms` job of `harbor-kvm.yml` (Clark's go for up
    to 10 reliant runs, 2026-12-28). kythira's real images (khold task
    32a and metal task 7c), built per run by kythira's
    `images/uki/build.sh` with the run's keys and packed with
    `ak-image-pack --kind service-vm --service ...`; the node binaries
    from kythira's Metal Module `service-vm-nodes` artifact. hull-init
    reads the layout from a v3 frame baked into the image (`server-id
    file`, now measured into PCR 15 like the partition's); the installer
    writes both images into the slots; ak-test-controller's new
    `issue-role-certificate` answers khold's request through helm. The
    khold VM runs to a serving node with helm's certificate and its
    heartbeat; the S3 VM reads the frame and hull's PCR 15 through the
    TPM proxy, then cannot enroll (kythira metal task 16 takes an
    antikythera host's PCR 15) and is fenced and restarted, which the
    case checks. See design "Decisions made building task 12f". Passed
    on reliant in run 6 of the 10 (2026-12-29).
- [x] 13. Provisioning a `kvm` host from helm (design "Where a cardless
  host's frame comes from"). Re-check link type 36 and event 0x0207
  against `main` first. _Requirements: 11.1, 12_
  - [x] 13a. Codec: `provision` chunks (`chunk`/`chunks` in the
    mailbox frame header, 64-byte bodies) and the body's status word (not
    yet, chunk, unprovisioned); the `PROVISIONED` event 0x0207; the
    `service_vm_layout` link record 36 with its signature and generation
    rules. Unit tests, signing vectors for the record, fuzz targets.
    - The provision chunks and status word are BUILT by
      host-model-profiles task 7 (`helm/mailbox_frame.hpp`
      `provision_answer`, `ProvisionAssembly`); reuse them. Left here:
      `PROVISIONED` and `service_vm_layout`.
    - BUILT 2026-12-30: `proto/service_vm_layout.hpp` (AKSL v1, vector
      113), link record 36, event 0x0207, `fuzz_service_vm_layout`.
  - [x] 13b. helm: keep the newest verified `service_vm_layout` in the
    sealed store; on `kvm`, answer a frameless `provision_request` with
    `begin_host_boot()` and a v3 frame, chunked; spend no epoch for a
    hull whose hello carries one; on `provisioned`, check the digest and
    renew the attestation. The card's frame writer takes the layout from
    the same record.
    - BUILT 2026-12-30: `helm/service_vm_layout_keeper`,
      `helm/kvm_provisioning` (gated), `EthernetMailbox` unprovisioned
      answer; helm-main wires both and renews on `PROVISIONED`. See
      design "Decisions made building task 13" for helm's unenrolled
      limit.
  - [x] 13c. hull: allow `server-id mailbox` on `kvm` (hull-init passes
    `--provision-from-helm`); the agent asks the active guest, reassembles,
    extends PCR 15, decodes, sends `PROVISIONED`, then starts service VMs
    and opens the command path; the unprovisioned state (server ID 0,
    asking every 5 s) and a late frame.
    - BUILT 2026-12-30: `HelmFrameFetch` and `KvmHost::adopt`
      (`hull/kvm_host`), hull-agent `--provision-from-helm`, hull-init
      on `kvm` with `server-id mailbox`.
  - [x] 13d. hull-init on an HTTP-booted BlueField-2: ask for chunks, so
    such a host can carry a layout (lifts the 64-byte limit of task 12a).
    - BUILT by host-model-profiles task 7 (hull-init asks for chunks
      and measures frame + profile); only the layout itself is left.
    - BUILT 2026-12-30: `HostBooter::set_layout` puts the kept record's
      lines into the card's frame.
  - [x] 13e. harbor case (Requirement 12.6) replacing case 12f's baked
    frame; runs need Clark's go. kythira's side is metal task 16c, which
    must send `service_vm_layout`; metal already takes PCR 15 from the
    host's latest quote, which helm's renewal keeps current.
    - BUILT 2026-12-31 (AK #386): `harbor/kvm.sh smoke` after
      `build --service-vms` boots the host twice (unprovisioned, late
      frame, helm restart with no new epoch; then a power cut, the next
      epoch and the stored layout), with `harbor/enroll_endpoint.py`
      standing in for metal's enrollment. helm now answers
      "unprovisioned" before it enrolls. Passed on reliant (runs 5-6).
      kythira metal 16c is still open.
    - kythira metal 16c-3 landed January 1, 2027 (kythira `fe52135`):
      metal now sends `service_vm_layout` and `boot_image` version 2.

