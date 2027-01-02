# Implementation Plan — Storage VM: emulated NVMe without a DPU

Each task is one PR unless noted. Nothing here is built until it is
taken from the queue: Clark's standing rule (2026-12-01) allows one
building thread at a time. Tasks 1-13 and 17 run in the cloud and in harbor.
Task 14 runs harbor on reliant and task 15 runs on reliant directly;
both need Clark's typed go. Task 18's bench step needs a BlueField-2
server and Clark's typed go. This spec builds on `helm-kvm-guests` tasks
1-5 (the `kvm` profile, hull's supervisor and software boards) and on
oar-blk's block layer.

- [x] 1. Numbers and formats (the numbers as built are in the design's
  "Number reservations"; oar-blk's existing role refuses any interface
  but virtio-blk until tasks 9 and 17)
  - re-check the reservations in the design against `main`;
    `HostImageKind::storage_vm = 7`; guest block interface enum
    (`virtio_blk`, `nvme`, `nvme_tcp`, `iscsi`) in `hardware_identity`
    and in `prepare_function`; storage VM fields in the capacity report;
    codec vectors and fuzz targets for every changed record
  - _Requirements: 1.3, 1.5, 6.2, 6.4, 9.4_

- [x] 2. Cloud Hypervisor checks and patches (paper first, then overlay)
  - confirm the release with a hot-pluggable ivshmem (shared-memory)
    device and file-backed memory zones; if missing, carry a patch; write
    down the phase 2 notify BAR patch (`ioeventfd` slots with supplied
    fds) for upstream
  - built: v54.0 has file-backed zones but one cold-plugged ivshmem device
    behind a feature the release leaves out. Two carried patches
    (`hull/cloud-hypervisor/patches/`: several windows with hot-add and
    remove; VFIO DMA into windows), a pinned reproducible build
    (`build.sh`), a KVM check (`window-check.sh`, CI workflow
    `storage-vm-cloud-hypervisor`) and the notify BAR on paper, in
    `docs/storage-vm-cloud-hypervisor.md`. Task 5 must split tenant RAM
    into power-of-two zones (one window each) and cold-plug the storage
    VM's drives before any window.
  - _Requirements: 4.2, 4.5_

- [x] 3. SPDK and libvfio-user overlay ports
  - SPDK as a QUIET optional dependency (`AK_HAS_SPDK`), pinned release,
    vcpkg overlay, `DEPENDENCIES.md`; libvfio-user overlay patches: vsock
    transport and window DMA controller; unit tests of both against a
    loopback pair
  - _Requirements: 12.3, 4.3_

- [x] 4. The relay
  - libvfio-user pass-through server per controller; message rewriting
    (DMA map fd to window and offset, IRQ fds to notify slots, doorbell
    sparse-mmap from hull's doorbell file); window identity by
    `(st_dev, st_ino)`; register shadow and CSTS.CFS while the storage VM
    is away; replay of DMA maps and IRQs on reconnect; jail; unit tests
    and fuzz targets for the rewriter and the notify protocol
  - _Requirements: 3.1-3.6, 4.4, 7.2, 12.1_
  - 4a done: `src/hull/storage_relay/` (vfio-user message checks, window
    table and its wire form, notify frames, one controller's session with
    the rewriting, shadow, away answers and replay; no I/O), unit tests
    `storage_relay_test`, fuzz targets `fuzz_relay_session`,
    `fuzz_window_table`, `fuzz_relay_notify`. A message-level proxy
    rather than a libvfio-user device; rules in
    `docs/storage-vm-relay.md`.
  - 4b done: `ak-storage-relay` (epoll loop, hull's control channel with
    fds, tenant `SCM_RIGHTS`, notify connections to irqfds, reconnect,
    fault reports) and `relay_jail_spec()`; tests
    `storage_relay_process_test` over real sockets, fuzz target
    `fuzz_relay_control`. hull starting it and doing the hybrid-vsock
    connects is task 5.
  - 4c done: libvfio-user overlay patch 0005 (`vfu_setup_irq_notify()`:
    slots in `DEVICE_SET_IRQS` data, notify frames instead of eventfd
    writes), CMake `AK_HAS_VFU_NOTIFY`; `vfu_storage_test` feeds the
    relay session's rewritten `DEVICE_SET_IRQS` to libvfio-user and
    checks that each raised vector's frame names the tenant's eventfd.
    SPDK opening the notify connection and calling
    `vfu_setup_irq_notify()` per controller is task 9. One frame per
    interrupt; batching is left to harbor's latency numbers (task 12).

- [ ] 5. hull: storage VM, windows and inventory
  - `hull.conf` directives (`storage-vm`, `storage-vm-drive`,
    `storage-vm-net`) with parser tests; start the storage VM from the
    verified image with pinned vCPUs, locked huge pages, VFIO drives and
    vsock; file-backed tenant RAM for tenants with storage-VM volumes;
    window hot-add before the first controller and removal after the
    last; function kind `vfio-user storage-vm <n>`; capacity subtraction;
    default three-vCPU budget; more than one storage VM per host and a
    tenant pinned to its own; storage VM given only its sideband and
    storage role certificate
  - _Requirements: 1.1, 1.2, 1.4, 4.1, 4.2, 6.3, 8.1, 8.2, 8.4, 9.2, 9.3_
  - 5a done: `storage-vm <n> cpus <list> [memory <MiB>] slot <n>
    functions <n> [image <path>]`, `storage-vm-drive <n> pci <bdf>`,
    `storage-vm-net <n> pci <bdf> | oar-net vlan <v>` in
    `hull/kvm_config` (at most 8, at least 3 vCPUs, 4096 MiB default,
    never with board oar-blk, nothing in two places); storage VM cores in
    `kvm_reserved_cpus`, pages in `kvm_storage_vm_hugepages`; inventory
    kind `vfio-user storage-vm <n>`, which the supervisor refuses to
    attach until 5b.
  - 5b done: `hull/storage_vm_supervisor` (storage_vm image check, VMM
    ID storage_vm_vm_id(n) in the range tenants are refused, pinned
    vCPUs, prefaulted 1 GiB pages, vsock CID 3 with relay/notify/sideband
    ports 2048-2050, drives and a PCI network function cold-plugged
    before boot; windows counted per tenant, added once the VM is up,
    re-added after a restart, which comes back `recovering`);
    `VmmApi::add_ivshmem` (vm.add-ivshmem of CH patch 0001).
  - 5c-1 done: `hull/tenant_memory` (tenant RAM as power-of-two zones,
    one file each in `/run/hull/mem/vm-<id>/`, a hugetlbfs mount hull-init
    makes; directory 0711, files 0660 owned by the tenant VMM and shared
    with the storage VM VMM's group; every VMM's Landlock allows the
    directory); `VmExtras.memory_zones` (Cloud Hypervisor file-backed
    shared zones) and `pci_segments`; windows per zone with IDs 1-62 per
    storage VM at fixed PCI addresses (segment 1 + (n-1)/31, device
    1 + (n-1)%31, the storage VM has 3 segments), all of a tenant's or
    none; the storage VM VMM's RLIMIT_MEMLOCK raised before windows are
    added and lowered after they go (`VmmHandle::set_memlock`).
  - 5c-2 done: doorbell pages, one 16 KiB file per function in
    `/run/hull/doorbell/sv-<n>/fn-<f>`, kept across storage VM restarts
    and in its configuration from boot (ivshmem "ak-db-<f>" at segment
    3 + f/31, device 1 + f%31; 6 PCI segments); controller vsock ports
    4096 + function; `hull/storage_relay_host` (Cloud Hypervisor hybrid
    vsock CONNECT and `<socket>_<port>` listeners, the window table from
    zone files, and hull's end of the relay control channel).
  - 5c-3 done: `hull/storage_attach` (one jailed ak-storage-relay per
    storage VM, restarted with its controllers if it exits; attach =
    files shared with the storage VM VMM's group, windows, relay
    controller with its doorbell file and window table, CONNECT to vsock
    port 4096 + function and storage_up; storage VM up = notify
    listener and every controller's stream; lost = storage_down; a
    tenant on one storage VM only); `VmSupervisor::set_storage_functions`
    (every tenant's RAM as zone files on such a host, storage functions
    attached by the relay's socket, released by closing the controller).
  - 5c-4 done: `storage_vm_plans` (each PCI drive and NIC alone in its
    IOMMU group or the storage VM is refused, by name; an oar-net VLAN
    network function is the socket `<boards>/oar-net/storage-<n>.sock`,
    cold-plugged with vm.add-user-device).
  - 5c-5 done: oar-net serves each storage VM's VLAN network function
    like helm's control port (`--storage-port VLAN:SOCKET`, one
    ControlPort per VLAN, the uplink taps several VLANs); hull fills
    `BoardRule::storage_vlans` and passes them to the board; two storage
    VMs on one VLAN are refused.
  - 5c-6 done: hull-agent's kvm mode starts every storage VM in
    hull.conf from its image (verified with the helm image keys, its
    pages and cores kept from tenants), one ak-storage-relay each
    (`--storage-relay`), and attaches tenants' storage functions
    through them (`hull/storage_vm_host`, stepped by KvmHost before the
    tenants); helm's active guest reaches storage VM n's oar-blk
    sideband on host vsock port 1040 + n, which hull joins to the
    storage VM's port 2050 frame for frame (SidebandRelay's stream
    peer), for the active guest only; a dial while the storage VM is
    down is closed. Sockets the agent makes or uses across UIDs follow
    the agent's lack of CAP_DAC_OVERRIDE: the relay's control socket is
    the relay's, the notify listener is shared with the storage VM
    VMM's group, the storage VM's vsock socket is taken by the agent.
    The storage role certificate needs no hull code (helm maps storage
    slots to StorageRole::initiator) and a tenant is held to one
    storage VM by StorageAttach.
  - left (5c): the hull image carrying ak-storage-relay and the
    storage VM image (task 6), capacity's storage VM state from hull

- [x] 6. Storage VM image
  - minimal kernel (virtio, vsock, no NVMe driver), agent that maps
    windows and the control window, SPDK, oar-blk; signed image built
    reproducibly; delivered in the helm disk boot slot and by
    `boot_image` kind `storage_vm`; measured and verified by hull-init
  - _Requirements: 1.2, 1.3, 5.6_
  - 6a done: the image (design "The storage VM image").
    `harbor/kernel/storage-vm.config` (own fragment, no NVMe or block
    driver; check-config's storage-vm lists), `hull/build-storage-vm.sh`
    (ak-card-init, `hull/storage-vm-init.conf`, ak-storage-vm; image =
    vmlinux, descriptor kind storage-vm), `hull/storage-vm-smoke.sh`
    (QEMU TCG with an emulated NVMe drive: boots, takes the drive with
    vfio-pci no-IOMMU, SPDK attaches it as nvme0n1, dials hull; in
    vfio-user.yml). hull boots a storage VM with `ak.storage_vm`,
    `ak.slot`, `ak.functions` and `hugepages` on its command line
    (`proto/storage_vm_boot.hpp`, `storage_vm_payload`); hull.conf's
    storage-vm slot is now 0 to 111 (the sideband address 0x10 + slot).
    `ak-storage-vm --boot` takes everything from it and loads stores on
    the drives it finds (`StorageVmServiceConfig::found_drives`: a blank
    drive is left unassigned). SPDK builds for x86-64-v2 (port-version
    6): a native build on an AVX-512 host died with SIGILL in DPDK on
    other CPUs. Default image `/.extra/sysext/storage-vm.raw`; hull-init
    matches every storage VM's image against its descriptor at boot.
  - 6b done: the helm disk slot carries the storage VM image
    (`storage-vm.raw` and its descriptor in the UKI's extra.d) as a
    third member of the slot's set: `HelmDiskUpdater::apply` takes the
    storage VM descriptor (or none), writes and records it with the
    pair, and a slot on trial needs keep_image for it too; a slot
    written without one has the old files removed (`write_esp_files`
    `remove`). `boot_image` accepts kind `storage_vm`; helm keeps it in
    its own sealed-store object (`DaemonConfig::storage_vm_images`).
    Every keeper kind now has its own object: the helm guest keeper had
    shared `helm.boot-image` with the hull keeper, so either assignment
    overwrote the other's across a restart. ak-host-install writes
    `storage-vm.raw` from its payload when there is one
    (`hull/build-installer.sh --storage-vm`).
  - Left (task 10/11): formatting a blank drive once the controller
    assigns it to the storage VM (no carrier yet; `--boot` leaves it
    unassigned); kythira metal assigning storage VM images.
  - 6d done (2027-01-01, priority list item DP): boot mode's settings
    come from outside the image.
    - Image stores: helm.conf `image-store ID PATH` (repeatable, at most
      16; PATH an image store file on helm's state partition, checked at
      start as the boot layer's is, `helm/image_store_table.hpp`). helm
      sends the table to every blk role each time its sideband comes up,
      before any attachment: oar request `image_stores` (vendor type
      0x2C, chunked, secret, both ends wipe it), each entry the file's
      text as it is plus the certificates of the `ca_file` it names
      (`S3Config::ca_pem`), since the storage VM has no file to open. The
      storage VM's role keeps each store's SHA-256, not its text; a table
      is checked whole before it replaces helm's stores (a bad one is
      refused, the old one stays); an ID it names overrides a started
      `--image-store`; volumes open from a store it changes or drops keep
      theirs until they close (at most 64 kept, then `busy` until
      restart). `--boot` makes a 256 MiB chunk cache under
      /run/ak-storage-vm. A role that predates the request answers
      `unsupported`, which helm counts (`image_stores_refused`) and goes
      on. Later the controller could send the same table.
    - Blank drives: a drive hull gives the storage VM (its storage-vm-drive
      lines are the assignment) with no volume store gets one only when
      its Sanitize Status log says no user data was written since it was
      made or last sanitized (Global Data Erased) and no sanitize runs,
      as a new drive or one metal just wiped does (`erased_verdict`). Any
      other drive, one that cannot say included, is held: left as it is
      and logged "held, not formatted". A drive with a store is loaded and
      never formatted, and one whose store fails to read is held.
      `ak.format_blank` still skips the check for harbor and the bench
      (QEMU's NVMe drive keeps no sanitize log, so harbor's kvm smoke
      now expects the drive held).
    - The storage network function inside the image was already done
      (10b).
    - Left: kythira metal sending the storage VM image's `boot_image`
      (kythira side only; helm takes kind `storage_vm` since 6b).

- [x] 7. AK bdev
  - SPDK bdev module over oar-blk's `BlockBackend` chain with a worker
    pool and reactor completion; owner check and XTS as in
    `VirtioBlkFunction`; `KeySlot` rules unchanged; builds for x86-64 and
    arm64; unit tests with a malloc backend and the existing XTS vectors
  - _Requirements: 5.1, 11.1_
  - Done: `oar/blk/volume_engine` (`BackendWorker`, `BackendWorkerPool`,
    `VolumeEngine`: XTS, key slot, zero-block rule, the backend's role
    thread) in `ak_oar_blk`, which ci.yml builds for x86-64 and arm64;
    `oar/blk/spdk/ak_bdev` (module `ak`, `ak::oar_blk_spdk`, only with
    SPDK, so x86-64 only until an arm64 SPDK build exists, task 16 or
    18). Tests `volume_engine_test` (IEEE 1619 vector 10, async backend,
    close) and `ak_bdev_test` (SPDK app without hugepages). The owner
    check stays at attach, against the volume header, before the backend
    reaches the engine (task 9 wires it). The storage VM must run SPDK
    with `bdev_auto_examine` off. A pool of workers spreads volumes, each
    volume's backend on one worker; a native lvol path is the design's
    later option.

- [x] 8. Local volumes on drives
  - `LvolBackend` (thin lvol per volume, oar-blk volume header in block
    0); create, open, delete with crypto-erase and unmap; SMART for the
    capacity report; Sanitize for decommission; tests against SPDK's
    NVMe emulation and a QEMU NVMe drive
  - _Requirements: 5.2, 5.5, 5.7, 6.4_
  - 8a done: `oar/blk/spdk/lvol_backend` (`VolumeStore` per drive,
    `LvolBackend` per volume) and `lvol_backend_test` on malloc drives.
    Blobstore blobs, typed `ak-volumes` and named by an `ak.volume_id`
    xattr, rather than lvol's API: SPDK installs no public way to an
    lvol's blob or its bdev, and the AK bdev should be a volume's only
    way in. Same machinery (an lvol is a blob), thin, deleted with unmap.
    Flushes go to the drive through the store's own descriptor (SPDK's
    blobstore and lvols never flush), so the store takes no bdev claim.
    Discard is write zeroes, so trimmed ranges read back as zeros.
    Payloads are staged through SPDK DMA memory (one copy each way).
  - 8b done: `oar/blk/drive_health` decodes Identify Controller (serial,
    model, firmware, SANICAP), the SMART page and the Sanitize Status
    page with `ak::wire` (`drive_health_test`, `fuzz_drive_logs`);
    `oar/blk/spdk/drive_admin` sends them through the NVMe bdev's admin
    passthrough and runs a decommission sanitize: crypto erase, then
    block erase, overwrite only on a drive with neither, polling the
    status page for progress (helm's `decommission_progress` step
    `media`, wired in task 9). `drive_admin_test` runs against SPDK's
    NVMe emulation: an NVMe/TCP loopback drive (the test's own NVMe-oF
    target over a malloc bdev), which takes Identify and SMART and
    supports no Sanitize. The QEMU NVMe drive case needs SPDK inside a
    VM, so it moves to harbor's `storage-vm` mode (task 13), where a real
    sanitize also runs. `ak::spdk` now links the nvmf app subsystem.
  - 8b left: SMART (critical warning, wear, spare) for the capacity
    report, Sanitize for decommission, and the QEMU NVMe drive test
    (needs a VM: with task 13's harbor mode)

- [x] 9. NVMe controller per volume and helm wiring
  - one NVMe-oF subsystem and namespace per volume with the identify data
    of the design (volume ID serial, model, block size, write protect
    for read-only); queue cap; shadow doorbells; virtio-blk option;
    oar-blk sideband over vsock; `prepare_function` interface field;
    attach and detach order with windows
  - _Requirements: 2.1-2.7, 6.1-6.3_
  - 9a done: `oar/blk/spdk/volume_controller` (subsystem
    `nqn.2026-12.org.bit63.kythira:<volume ID>`, one namespace on the AK
    bdev, one listener; serial = volume ID without its dash, as the
    field is 20 bytes; model `Kythira Block Volume`); AK bdev
    `read_only`; SPDK patch 0004 reports a namespace whose bdev takes no
    writes as write protected and fails writes with Namespace Is Write
    Protected. Tested over NVMe/TCP loopback with SPDK's host driver.
  - 9b done: firmware revision = the oar-blk release (the project
    version), through SPDK patch 0005 (`spdk_nvmf_subsystem_opts.fr`,
    used by Identify Controller and the Firmware Slot log page).
  - 9c done: `oar/blk/spdk/storage_transport` adds the vfio-user
    transport with max_qpairs_per_ctrlr = queue cap (default 8) + 1 and
    BAR0 mappable. SPDK turns shadow doorbells off with a mappable BAR0,
    and the doorbell file already spares the guest's exit, so
    Requirement 2.4 now asks for exit-free doorbells (design
    "Doorbells").
  - 9d done: `ATTACH_VOLUME` names the guest interface (optional
    `interface u8 | rsvd [3]`, 24 bytes; 1 virtio_blk or 2 nvme), and
    helm passes it to `prepare_function` for local and network volumes.
    Kythira's controller sends it once its placement picks NVMe.
  - 9e done: `oar/blk/spdk/storage_role` (StorageRole, an OarHandler):
    local volumes on the drives' stores (create on the drive with the
    most free space, delete = crypto-erase and release), prepare an
    `nvme` function for the volume's owner (AK bdev + VolumeController
    on the function's vfio-user directory), deliver and drop keys, clean.
    virtio-blk, image and network volumes answer unsupported for now.
  - 9f done: controllers on the relay's vsock ports. SPDK patch 0007
    gives the vfio-user listener `vsock_port`, `doorbells` (BAR0's
    memory is the function's doorbell page, not a file of SPDK's),
    `dma_windows`, `irq_notify_fd` and `irq_notify_controller`, and a
    callback when a client attaches. `oar/blk/spdk/storage_vm_endpoints`
    listens each function there and, at each attach, adds exactly the
    windows named by the window record (`proto/storage_vm_layout.hpp`)
    hull writes into the function's slot of the storage VM's record
    table (device `ak-rec` at segment 5, device 31; first in page 0 of
    the doorbell file, moved because the tenant's VMM holds that file
    whole and could rewrite its record to reach other tenants' windows),
    windows mapped at 2 MiB boundaries through sysfs `resource2`. StorageRole uses it
    in the storage VM.
  - 9g done: `ak-storage-vm`, the storage VM's program. SPDK's app with
    the JSON config that attaches the drives (bdev auto examine off);
    `StorageVmService` adds the vfio-user transport, loads the store on
    each `--drive` and makes one on each `--format-drive` (a drive with
    no store is an error, never formatted unasked), and serves helm's
    sideband on vsock port 2050 as VsockLink frames (helm's
    VsockBinding), one connection at a time. The notify connection to
    the host (CID 2, port 2049) is dialled before any controller and
    redialled at the same descriptor number when it drops. SIGTERM
    cleans every function and unloads the stores before SPDK stops.
  - 9h done: the virtio-blk option. SPDK patch 0008 gives SPDK's
    virtio-blk over vfio-user endpoint the same relay options as 0007
    (`vsock_port`, `bar4_file` = the function's doorbell page,
    `dma_windows`, notify), an attach callback, a delete with a
    completion, a public create call and `VIRTIO_BLK_F_RO` for a bdev
    without writes; it also fixes two faults a tenant could cause (an
    over-long BAR4 common-config access overflowing a 4-byte value, and
    a ring poll on a freed device after a hang-up).
    `oar/blk/spdk/virtio_controller` creates and destroys an endpoint per
    attachment; StorageRole prepares `virtio_blk` functions with it. The
    relay hands out the doorbell file for BAR4's notification area as it
    does for NVMe's BAR0 (the first of the two offered). Tested by a
    virtio driver in the test over vfio-user. Left for task 11: the
    relay's away answers are NVMe's, so a storage VM restart is not yet
    transparent to a virtio-blk guest.
  - 9i done: detach order with windows. Each function's record-table
    slot ends in a held word: hull sets it when it opens the function's
    windows, `StorageVmEndpoints::release` zeroes it once the controller
    is gone and the windows dropped, and `StorageAttach` takes a
    tenant's windows out only when the storage VM has let go (or is
    down); until then the function is releasing and refuses a new
    attach. Unplugging an ivshmem device the storage VM still maps would
    revoke the mapping under SPDK. hull-agent's StorageVmHost steps every
    100 ms while anything is releasing (the cleared word wakes no fd).

- [x] 10. Network and image back ends in the storage VM
  - storage network function (oar-net infrastructure NIC by default,
    VFIO port or VF as an option); khold and hold initiators; image
    volumes with the overlay on an lvol; local and network volumes side
    by side
  - _Requirements: 5.3, 5.4_
  - Done (10a): network volumes in StorageRole. The hold/khold half of
    BlkRole (signed configs and layouts kept per volume, the attachment's
    backend, initiator faults as reports) is `oar/blk/network_configs`,
    shared by both roles; the AK bdev sits over a NetworkVolumeBackend or
    KholdVolumeBackend, re-routed and grown (`AkBdev::grow`) by later
    configs; enrollment and `hold_reports` as oar-blk's. ak-storage-vm
    takes `--server-id`, `--controller-key`, `--storage-ca/-key/-cert`.
    Left: the storage network function inside the image and the per-host
    values in boot mode (10b), image volumes with the overlay on an lvol
    (10c).
  - Done (10b): hull.conf `storage-vm-net ... address A/LEN [gateway G]`
    (one per family) and this server's ID reach the storage VM as
    `ak.server_id`, `ak.ip`, `ak.gw`; `ak-storage-vm --boot` brings up its
    one Ethernet interface over rtnetlink (`oar/blk/storage_vm_net`) and,
    with `AK_STORAGE_VM_CONTROLLER_KEYS` and `AK_STORAGE_CA_FILE` compiled
    in, takes network volumes with a storage key made under /run each
    boot. The QEMU smoke boots with a virtio-net NIC.
  - Done (10c): image volumes in StorageRole. The image half of BlkRole
    (`open_image`, `open_image_volume`, `load_image_store`) is
    `oar/blk/image_volumes`, shared by both roles; the lvol store now
    keeps image-volume headers, whose data area is the attachment's
    overlay (`OverlayStorage`, `backend_overlay_storage` over the
    volume's LvolBackend; `LazyImageParams.overlay_storage`). Each image
    function's engine has its own backend worker, the manifest fetch and
    the key steps run on the sideband thread, and drop_key and cleaning
    discard the overlay. ak-storage-vm takes `--image-cache`,
    `--image-cache-bytes`, `--image-store ID=PATH`. Left as a gap: boot
    mode has no image stores (the image carries no store configuration
    or credentials; a later task must say where they come from). Closed
    by 6d: helm sends them (`image_stores`).

- [ ] 11. Restart and update
  - heartbeat and exit detection; fence and restart with the same drives
    and windows; sideband reopen and key re-delivery before re-enable;
    planned update on a new image; restart reported as a host fault;
    paper check of carrying controller state with vfio-user migration
  - _Requirements: 7.1-7.6_
  - Done (11a): hull's side. ak-storage-vm beats on vsock port 2051
    every 5 s, each beat after a round trip through its SPDK reactor;
    StorageVmHost listens on "<vsock>_2051" and the supervisor fences a
    VM with no beat within 60 s of boot or for three intervals after
    (killed, reaped, restarted as after an exit). `restart()` is the
    planned stop (relaunched at once, from the image file as it is
    then). Each loss is a HOST_FAULT device_lost naming the storage
    VM's hull.conf slot, detail = reason << 32 | wait status (1 exited,
    2 fenced, 3 planned). StorageAttach retries a controller with no
    stream while its storage VM is up (100 ms doubling to 2 s), so a
    restarted storage VM's controllers are joined as helm prepares them
    again; the VM stays `recovering` until all are.
  - Done (11b): the storage VM's role registers a function's AK bdev on
    prepare but brings its controller (vfio-user socket or virtio-blk
    endpoint) up only with the first key, and a failed bring-up drops
    the key again (Requirement 7.3: no controller before its key).
    helm keeps each committed ATTACH_VOLUME; hull's device_lost for a
    slot with a role makes the daemon drop that sideband and dial it
    every check, reporting nothing more, and once the new role answers
    the router prepares every volume still attached through it again
    (same config, network attachment included) and delivers its key.
    An image volume cannot come back (its key lived only for the
    attachment, so its overlay is unreadable): it, and any attachment
    the new role refuses, is reported device_lost with the volume ID
    for the controller to detach.
  - Done (11c): virtio-blk on a storage VM is reported device_lost on a
    restart rather than replayed (coordinator's pick, 2026-12-27): the
    relay keeps the guest's device, but unlike an NVMe driver resetting
    a controller, Linux's virtio-blk cannot recover a device whose ring
    state is gone, so a replayed function would leave its I/O hanging.
    helm tells a storage VM's loss from a software board's by the
    non-zero reason in the detail's high word (a board's is a bare wait
    status, and hull re-plugs its functions, so those are replayed).
    The vfio-user migration paper check is in the design ("Carrying
    controller state"). Left, as follow-ups: virtio ring resume (below);
    what triggers a planned update (nothing stages a new storage VM
    image while hull runs yet); storage VM restarts in
    `helm_group_status` (its boards list has no storage VM entry; that
    needs a report format change on both sides); NIC functions on a
    restarted oar-net board are not replayed.
  - Follow-up (unscheduled): virtio-blk ring resume across a restart.
    An SPDK `vfu_virtio` patch that re-enables each queue at a saved
    position, an in-flight table per queue kept outside the storage VM
    (hull-owned, mapped in like the record table, so a crash cannot
    lose it), and the relay shadowing and replaying the driver's
    common-configuration writes. Requests the old storage VM had taken
    but not completed are run again from the table, in avail order.

- [x] 12. Phase 2 interrupts
  - the notify BAR (task 2's patch) wired by hull to each tenant's
    `irqfd`; relay leaves the interrupt path; same guest-visible device;
    latency compared with phase 1 in harbor
  - _Requirements: 4.5, 3.6_
  - Done (12a): Cloud Hypervisor patch 0003, the notify device
    (`--notify slots=<n>`, `vm.notify-set` with an eventfd over
    `SCM_RIGHTS`, `ch-remote notify-set`), new pins in harbor/lib.sh,
    and window-check.sh step 5 (a wired slot signals its eventfd, an
    unwired one does not, refusals) under KVM in CI.
  - Done (12b): libvfio-user patch 0006 (`vfu_setup_irq_direct`, slot
    bit 31 raises a vector by a store); hull gives each storage VM the
    notify device `ak-ntf` (64 slots per function, segment 5 device 30)
    and wires the vectors the relay offers (`irq_wire` / `irqs_wired`
    control frames, `vm.notify-set` with the irqfd); the relay upgrades
    a vector only after hull has wired it, per generation; the storage
    VM maps the device's BAR0 and gives each controller its row. Also
    fixed: the relay read a tenant's pipelined messages so that one's
    fds could land on the message before it. Left: the harbor latency
    comparison with phase 1, which runs on reliant (Clark's); the
    window-check under KVM covers the device itself.
  - Done (12c, 12-29): the harbor latency comparison (task 14b's
    scenario) ran on reliant. Medians of three rounds per mode, queue
    depth 1, 4 KiB, 0 errors, one interrupt per I/O in both modes:

    | run | pattern | p50 relay | p50 direct | mean relay | mean direct |
    |---|---|---:|---:|---:|---:|
    | 1 | read | 4193 µs | 2907 µs | 4970 µs | 3777 µs |
    | 1 | write | 4217 µs | 3035 µs | 5206 µs | 3945 µs |
    | 1 | read-unwritten | 3005 µs | 2080 µs | 3761 µs | 3494 µs |
    | 2 | read | 2973 µs | 2017 µs | 3617 µs | 3052 µs |
    | 2 | write | 3087 µs | 2029 µs | 4085 µs | 3181 µs |
    | 2 | read-unwritten | 2941 µs | 2013 µs | 3659 µs | 2974 µs |

    Direct interrupts cut the median by 30-34% in both runs; the tails
    (p99) moved 2-25% and are mostly noise. These are nested numbers:
    tenant and storage VM run under Cloud Hypervisor inside harbor's
    QEMU L1, so every I/O pays nested exits and L1 vCPU scheduling, and
    reliant ran other harbor jobs during both runs. What the direct path
    saves (a relay wake-up and an eventfd hop per completion) is a fixed
    cost that is far smaller on hardware, so only the direction carries
    over; task 15 measures it on bare metal. Also unmeasured: the storage
    VM maps tenant windows through sysfs `resource2`, possibly uncached,
    which slows both modes alike.
  - Bugs the runs found, all fixed: PCI hot-plug missing from the helm
    guest and storage VM kernels (and ak-card-init's one-shot device
    setup); hull's tenant gate opening one command late; the harbor hull
    image using upstream Cloud Hypervisor; tenant zone files faulted into
    the storage VM's hugetlb cgroup (now fallocate'd); a tenant boot
    waiting on a controller that comes up only with the key helm sends
    after the attach (hull now boots once the controller serves); jailed
    VMMs' and relays' RLIMIT_NOFILE (an fd per MSI-X vector).

- [ ] 13. harbor `storage-vm` mode
  - topology flag; QEMU NVMe drives in L1 with their own IOMMU groups
    (and `DriveAdmin`'s SMART and sanitize against one, from task 8);
    khold cluster in containers (Docker and rootless Podman); lifecycle
    and fault scenarios of Requirement 13.2-13.3, including hostile PRPs
    and controller reset loops; guest moves to and from a software-board
    server with contents checked; fuzzing of the NVMe command path in
    harbor; scheduled nested job
  - _Requirements: 12.2, 13.1-13.4, 11.5_
  - 13a built: `harbor/kvm.sh build --storage-vm` adds storage VM 1 to
    the kvm topology. L1 gets a QEMU NVMe drive (00:05.0) and a second
    NIC (00:06.0) on the root bus, each alone in its IOMMU group;
    hull.conf passes both to the storage VM; the storage VM image is
    built, signed with the run's image key and installed in both slots;
    the hull image carries `ak-storage-relay`. `smoke` then also waits
    for the image check, "storage VM 1 up", SPDK taking the drive, the
    storage network's address, "serving" and the first heartbeat
    (hull-agent now logs storage VM up, lost, recovered and heartbeat,
    and a debug image puts the storage VM's console on L1's).
    Workflow `harbor kvm` has a `kvm storage VM smoke` job, gated on
    `AK_HARBOR_RUNNER` like the helm one. Not run here (no nested KVM in
    the sandbox); running it is task 14. Left: a tenant attached through
    the relay with I/O checked, SMART and sanitize on the L1 drive,
    khold containers, the Requirement 13.2-13.3 fault scenarios, guest
    moves, NVMe command fuzzing in harbor and the scheduled job.

- [ ] 14. harbor `storage-vm` run on reliant (needs Clark's typed go)
  - the task 13 scenarios on reliant's nested KVM with a Linux and a
    Windows guest; fio across a storage VM restart with no I/O errors
  - _Requirements: 7.4, 13.1-13.3_
  - 14a run (12-27, Clark's go in the build thread): the `kvm storage
    VM smoke` passes on reliant's runner with #347. Storage VM 1 boots
    under Cloud Hypervisor, SPDK takes L1's NVMe drive, the relay
    starts, the storage VM reaches hull's notify port, oar-blk serves
    (the blank drive stays unassigned, as designed) and its heartbeat
    reaches hull. Fixes that run needed: hull-init binds storage VM
    drives and NICs to vfio-pci; the relay's and software boards'
    Landlock jails open the shared library paths of a dynamic build;
    storage VM launch and relay failures are logged.
  - Left, and needed before the task 12 latency comparison can run: a
    tenant attached through the relay doing timed I/O. AK #346
    (bluefield2-control-card task 11, `hull-boot --guests`) already
    runs two tenants on hull in harbor, and the kvm scenario can reuse
    its pieces: the test controller's script verbs (`create-vm`,
    `attach-device`, and the `create-volume` / `attach-volume` verbs it
    already parses), hull booting a tenant from a kernel payload
    (`hull/build-image.sh --guest-kernel/--guest-initramfs`), and the
    tiny signed guest program `ak-harbor-tenant`. Still to build, each
    new to nested KVM: `harbor/kvm.sh` starting the test controller
    (helm.conf already names it at 10.0.2.2:7443) with the PKI and a
    script; helm assigning and formatting the storage VM's blank drive
    and preparing a function on it for `create-volume` /
    `attach-volume`; an NVMe timing mode in `ak-harbor-tenant`; hull
    attaching the tenant through the relay; then the run with
    `StorageAttachConfig::direct_interrupts` off (phase 1) and on
    (phase 2). A relay-only bench without a guest would leave out guest
    interrupt injection, which is what the comparison measures. Linux
    and Windows guests and fio across a restart follow from the same
    scenario.
  - 14b built (12-28, the latency comparison's scenario):
    `harbor/kvm.sh latency` on a `build --storage-vm` run. Pieces:
    hull.conf's `storage-vm` line takes `interrupts relay|direct`
    (StorageAttachConfig.relay_interrupts; direct by default) and
    `blank-drives format` (`ak.format_blank=1`: the storage VM gives a
    drive with no ak-volumes store a new one, only on SPDK's -EILSEQ, so
    a restart keeps its volumes). Formatting stays the controller's
    decision on real servers; this stands in for the assignment, which
    has no OarLink request yet. kvm.sh adds helm's `slot 4 vsock:1041`
    line for storage VM 1, builds the tenant kernel (helm-guest variant)
    and ak-harbor-tenant initramfs, isolates L1's cores 1-5 and one more
    1 GiB page for the tenant, and builds two hull images and installers,
    one per mode. `latency` starts ak-test-controller on L0's
    127.0.0.1:7443 (helm.conf's 10.0.2.2:7443), and per mode creates VM
    1, volume 0x51 (1 GiB) and attaches it as NVMe (`attach-volume ...
    nvme`, the test controller's new interface argument) on slot 4
    function 0. hull logs the attach and its interrupt mode, and each
    vector it wires to the notify device; a debug image's tenants get a
    serial console on L1's. ak-harbor-tenant, given an NVMe namespace,
    runs three rounds: fill 64 MiB, then 4 KiB random reads and writes
    there and reads of never-written space (the blobstore answers those
    with no drive I/O, so they measure the path alone), each with the
    NVMe queues' interrupt count. `harbor/latency_summary.py` writes the
    medians over the rounds; the harbor kvm workflow's storage VM job
    runs it after the smoke and puts the table in the job summary.

- [ ] 15. reliant direct run (deferred: needs a PCIe NVMe adapter and
  drive fitted to reliant, then Clark's typed go)
  - launcher doing hull's part on reliant's Linux; spare NVMe drive by
    VFIO; fio in a tenant against local and khold volumes vs. native fio;
    cores used per configuration and interrupt phase; host export over
    NVMe/TCP checked from reliant's kernel; budget table in the design
    replaced with the measurements
  - _Requirements: 8.2, 8.3, 10.2, 13.5_

- [x] 16. DPU binding (paper until a BlueField-3 is in budget)
  - loopback NVMe/TCP export of the AK bdev for stock SNAP; SNAP-4 custom
    bdev question
  - _Requirements: 11.2, 11.3_
  - Done on paper in `docs/storage-vm-dpu-binding.md`. The loopback
    export is the existing `VolumeController` on 127.0.0.1 with SNAP's
    host NQN and a DH-HMAC-CHAP secret, so it needs no new code. The SNAP-4
    RPC sequence is written out. Serial, model, UUID and block size
    match the storage VM; firmware revision, NGUID and write protection
    cannot be set through SNAP's RPCs. SNAP-4 does load custom bdev
    modules (open question 1), but they are built against its SPDK fork
    for each release, so that stays an option to measure. Running it on
    a card waits for a BlueField-3.

- [ ] 17. NVMe/TCP and iSCSI targets in the storage VM
  - SPDK NVMe-oF TCP and iSCSI targets on the AK bdev; per-attachment host
    NQN / initiator name with DH-HMAC-CHAP / CHAP secrets from helm;
    oar-net rule per guest NIC to the reserved target address and port;
    secrets to the guest through launch parameters; iSCSI boot through
    `IScsiDxe`; no memory window for network-only tenants; one interface
    per volume at a time; harbor scenarios with a Linux initiator and
    hostile-PDU fuzzing
  - _Requirements: 1.5, 14.1-14.4, 14.6, 14.7_
  - 17a built: the storage VM's role serves NVMe/TCP and iSCSI as target
    functions (`fn | 0x8000`) on the AK bdev, with
    one host NQN and DH-HMAC-CHAP secret, or one initiator name with
    CHAP (optionally mutual), per attachment. These come from the new
    OarLink request `target_access` (0x29). Nobody may log in, and no key
    is taken, before it arrives. The storage VM puts the storage target
    address on its storage interface and adds SPDK's TCP transport. The
    listeners are IPv4 only for now; fd00:ec2::252 is on the interface
    but nothing listens on it yet.
  - 17b built: the role lists its target functions after its emulated
    ones, so helm's pool tracks them and the controller names one.
    ATTACH_VOLUME takes interface 3 (`nvme_tcp`) or 4 (`iscsi`), at a
    target function only (and a target function serves nothing else).
    helm draws the logins (one host NQN or initiator name per VM, a
    fresh DH-HMAC-CHAP or CHAP secret per attachment, bidirectional or
    mutual always), sends `target_access` after the prepare, keeps them
    with the attachment for a role restart and for the guest, and opens
    the storage port to the VM's NICs (`storage_access`) while any such
    attachment lasts. hull plugs nothing for a target function, so helm
    cleans it at the detach without waiting for DEVICE_RELEASED. Left:
    the guest's half through hull's launch parameters (helm holds the
    logins: `CommandRouter::target_credentials`), oar-net on a kvm host
    routing the target address to the storage VM's VLAN port, IPv6
    listeners, `IScsiDxe` boot, the harbor scenarios with a Linux
    initiator, and hostile-PDU fuzzing.
  - 17c built: the turn-on flow. The guest's half goes through instance
    metadata, not launch parameters: helm sends each NIC's net role the
    VM's logins with the new OarLink request `storage_login` (0x2B,
    secret, removals before puts), and the guest reads them, with a
    token, at `/<version>/storage-logins/` and
    `/<version>/storage-logins/<vol-id>` (key=value lines: target NQN or
    IQN, both addresses, port, host NQN or initiator name, the secrets).
    It works the same on both host kinds and needs no change to hull.
    SPDK listens on IPv6 too (`--target-address6`; patch 0009 lets one
    iSCSI portal group hold both addresses). On a kvm host the first
    storage VM on an oar-net VLAN serves the target (`ak.target=1`; hull
    passes oar-net `--storage-target-port N`); oar-net's
    `StorageVmTarget` NATs guests' packets onto that VLAN port and back
    and answers the storage VM's ARP and neighbor solicitations for the
    alias prefixes, which the storage VM routes on-link. Other storage
    VMs offer no target functions. Left: `IScsiDxe` boot, the harbor
    scenarios with a Linux initiator (the first run will prove the kvm
    path end to end), hostile-PDU fuzzing, and the kythira controller
    sending ATTACH_VOLUME interface 3 or 4 at a target function.
  - 17d built: iSCSI boot (Requirement 14.4, `docs/guest-firmware.md`).
    Tenants boot EDK2's CloudHvX64 (`hull/guest-firmware/`, pinned
    commit, reproducible, held to `FW_SHA256`) in place of
    rust-hypervisor-firmware, with one patch: IScsiDxe takes one boot
    attempt from a platform library, whose fw_cfg instance reads
    `opt/org.bit63.antikythera/iscsi-boot` (`proto/iscsi_boot.hpp`).
    hull's Cloud Hypervisor gains the `fw_cfg` feature, so release hull
    images carry the patched build on every profile. hull gives every
    firmware VM that file, empty, at vm.create (Cloud Hypervisor opens it
    at boot), and a created VM whose first volume is an iSCSI
    attachment at a target function waits for it instead of booting.
    After committing such an attachment helm sends the new unsigned helm
    command ISCSI_BOOT (0x0065: VM, volume, both CHAP secrets); hull
    writes the settings (the target at 169.254.169.252:3260 LUN 0, the
    VM's initiator name, mutual CHAP) and boots the VM, or answers
    conflict for a data volume. The VM's NIC must be attached before its
    boot volume. `hull/guest-firmware/check.sh` boots a disk from the
    storage VM's own iSCSI target with mutual CHAP under QEMU and under
    Cloud Hypervisor (hosted workflow `guest-firmware`). Left: the
    harbor scenarios with a Linux initiator, hostile-PDU fuzzing, the
    kythira controller's ATTACH_VOLUME interface 3 or 4, and the OS's
    own login after the firmware's (Linux reads the firmware's iBFT
    table).

- [ ] 18. BlueField-2 NVMe front end (needs a BlueField-2 server)
  - storage VM on a `bluefield2` host with an NVMe/TCP initiator back end
    to the card's oar-blk over a ConnectX VF behind an eswitch rule;
    per-server `hull.conf` choice; controller picks per attachment between
    the front end and the card's own NVMe/TCP and iSCSI; harbor
    `bluefield2` mode first, then the bench card with Clark's typed go
  - _Requirements: 11.4, 14.5_

- [ ] 19. The storage VM in place of the card's oar-blk on a BlueField-2
  server (design "The storage VM on a BlueField-2 server"). Builds with
  `AK_HOST_STORAGE_VM` only. Re-check the numbers against `main` first.
  - [x] 19a. `CardPlacementKind::host_storage = 3` (codec, vectors,
    fuzz), `hardware_identity`'s placement, helm.conf `slot S
    host-storage-vm N`; helm runs no oar-blk on the card in it.
    - Built 2026-12-30: placement kind 3 (vector 120), `CardUse::
      host_storage = 4` (a control-type card, alone), `CardRunAs::
      host_storage` (AkPlacement word `host-storage`, init.conf `roles
      host-storage helm`). helm refuses the placement with
      `PolicyVerdict::unsupported` in a build without the option. The
      helm.conf line keeps the slot's MCTP addresses: `slot S
      host-storage-vm:N ADDR PEER EID PEER_EID` (N 1-8, needs `profile
      bluefield2`, `mailbox-link` and `card-efivars`). The existing
      card-placement fuzz target covers the new kind.
  - [x] 19b. hull: the storage VM host's helm side as an interface with
    vsock and host-port ends; `storage-vm*` lines under `profile
    bluefield2`; frame forwarding between vsock 2050 and the host port
    (ethertype and magic filter, storage VM numbers from `hull.conf`).
    - Built 2026-12-30: `StorageSidebandEnd`, with `GuestSidebands` (kvm)
      and `hull/host_port_sidebands` (bluefield2). The host port's one
      FrameLink carries both magics: `EthernetTransport` hands AKSB
      frames to a sideband sink before it decodes mailbox frames, and
      helm's `EthernetMailbox` skips them. A frame crosses only when its
      slot byte is the storage VM's number. hull-agent gets
      `--storage-conf` from hull-init and keeps the storage VMs' cores
      and pages from tenants.
  - [x] 19c. ak-storage-vm: the `sideband_ethernet` session end inside
    the VM, over vsock; helm's end on the host port's representor.
    - Built 2026-12-30: boot command line `ak.sideband=ether` (or
      `--sideband-ether N`). Each end makes a fresh X25519 key (the VM's
      per boot, helm's per start) and accepts any peer key: the host can
      read the VM's memory anyway (Requirement 19.7), and hull holds no
      key, so it can drop frames but not read them. An active MITM by
      the host is not prevented; it gains nothing reading memory does
      not. Compiled here without SPDK only up to SPDK's own calls.
  - [x] 19d. oar-net: the storage VM's host function as an
    infrastructure function (storage VLAN, guest storage address).
    - Built 2026-12-30: `ak-oar-net --storage-rep VLAN:REP,KIND[,...]`
      (REP in `--guest-port` syntax). The role sets the function's MAC
      and bridges the representor to the VLAN with a `ControlPort`.
      `--storage-target-port` counts it among the storage ports, so the
      guest storage address can route to it. It is never a tenant
      function. Who writes the card's oar-net line for a given host is
      19f's (harbor) and the controller's.
  - [x] 19e. `hull-storage` UKI variant (`hull/build-image.sh
    --storage-vm`), its release line, installer and docs.
    - Built 2026-12-30: `--storage-vm FILE --storage-vm-descriptor FILE`
      puts both in the initramfs at `/.extra/sysext/`, the default
      `storage-vm` path, and writes `hull-storage.efi` (os-release
      `VARIANT_ID=storage`). No installer: the card serves it over HTTP
      Boot. The release line is a second hull line; antikythera has no
      release build script yet, so kythira's pipeline adds it when it
      builds hull (docs/hull-image.md).
  - [ ] 19f. harbor `bluefield2` mode with a storage VM (runs need
    Clark's go), then the bench card when one exists.
    - Built 2026-12-31 (Clark's go for up to 10 runs): `harbor/
      bluefield2.sh storage-vm`, its own workflow
      (`harbor-bluefield2-storage.yml`) and card image (`bf2/build.sh
      --storage-vm`): the other cases must not see slot 4, which only
      this placement opens. ak-test-controller's `card-placement V
      host-storage CONTROL`; model `harbor-bf2-storage` (storage VM 1 on
      cores 3-5, drive 00:1a.0, storage function 00:1b.0, both on the
      host's root bus). The card's oar-net in this placement takes p1 as
      its uplink and pf0sv0 as storage port 1 on VLAN 30;
      `bf2/storage_net.py` on p1's far end checks the storage network
      with an ARP request the storage VM answers. Writing it found that
      the AF_PACKET port (`edge/packet_socket_port`) lost every VLAN tag
      the kernel takes out before packet sockets see a frame, so a
      VLAN on an AF_PACKET uplink never matched: it now puts the tag
      back (AF_XDP already saw it). Left: an uplink NIC that strips tags
      in hardware under AF_XDP (mlx5's default) needs rx-vlan-offload
      off or XDP's VLAN hint; the bench card.
  - _Requirements: 19_

- [x] 20. Direct-attached drives (design "Direct-attached drives"). Builds
  with `AK_DIRECT_DRIVES` only; re-check the numbers against `main`.
  - [x] 20a. `direct-drive` allow-list lines, `DeviceType::nvme_drive`,
    `GuestBlockInterface::direct_drive`, CREATE_VM only, ATTACH/DETACH
    refused; parser tests and fuzz.
    - Built 2026-12-30: line syntax `direct-drive <slot> port <bdf> id
      <vendor>:<device>` (the slot names the drives in device refs; the
      design's first form had none). CREATE_VM's last byte counts the
      drives. Covered by the existing `fuzz_host_config` and
      `fuzz_mailbox` targets, whose parsers now read them.
  - [x] 20b. Release path: sanitize, firmware check, `DRIVE_SANITIZED`,
    then `DEVICE_RELEASED`; failed drives kept out of the pool.
    - Built 2026-12-30: `hull/direct_drives` (library `ak_hull_direct`),
      with the service VM sanitize moved to `hull/drive_sanitize` so both
      share it. Never at boot: a drive with data then (Sanitize Status's
      Global Data Erased bit clear) is held, since it may be another
      part's drive named by mistake. New event `DIRECT_DRIVE` (0x0208).
      Left: an operator command to sanitize a drive held for data.
  - [x] 20c. helm: capacity rows and the `block_interfaces` bit.
    - Built 2026-12-30: the router keeps hull's drive states, takes only
      ready drives, and treats hull's sanitize as the drive's cleaning.
  - [x] 20d. harbor case on an emulated NVMe drive (runs need Clark's go).
    - Built 2027-01-01 (AK #390, passed on reliant run 5 of 10):
      `harbor/kvm.sh build --storage-vm --direct-drives` then `drives`,
      job "kvm direct drives". QEMU's nvme device had no Sanitize
      command or log, so harbor patches it
      (`harbor/qemu-patches/0002-hw-nvme-sanitize.patch`; `sanitized=`
      sets Global Data Erased at start). Boot 1: a drive with data is
      held and left alone. Boot 2 (a fresh install): VM 1 gets the drive
      (VM 3 conflict), its tenant finds it blank and writes a pattern,
      hull sanitizes it, VM 2 finds it blank, sanitized again. The
      drive's root port runs at 5 GT/s, since QEMU's port never sets
      Data Link Layer Link Active after the bus reset hull uses.
      No hardware_identity check: kvm's helm.conf has no board-serial.
    - Found: hull's mailbox client dropped DIRECT_DRIVE, DRIVE_SANITIZED
      and SERVICE_VM_STATE unsent (fixed in the same PR).
  - _Requirements: 20_

