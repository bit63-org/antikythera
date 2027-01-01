# Requirements Document — hull: the minimal host and its agent

## Introduction

hull is everything that runs on the server CPU outside the guests: a
stripped, immutable Linux kernel with KVM and VFIO, one small agent
process, and one jailed Cloud Hypervisor process per VM. Its job is to
partition CPU, memory, the IOMMU and interrupts, and to do exactly what
signed commands from the mailbox say — nothing more. It emulates no
devices, has no IP stack and loads no device drivers beyond `vfio-pci`.

### What this spec does not cover

- The mailbox wire format (`helm-control-plane`).
- Guest images and guest-side drivers.
- Confidential-VM support (out of scope; see product steering).

## Glossary

- **Agent** — `hull-agent`, the single privileged userspace process.
- **VMM** — a Cloud Hypervisor process, one per VM.
- **Jail** — the per-VMM confinement: own UID, namespaces, cgroup cpuset,
  Landlock ruleset, seccomp.
- **Inventory** — the fixed set of PCI functions enumerated at boot.

## Requirements

### Requirement 1: Immutable, measured host image

**User Story:** As the host's owner, I want the host software to be one
signed, measured artifact, so that what runs is exactly what was built.

#### Acceptance Criteria

1. The host SHALL boot from a single signed Unified Kernel Image (kernel,
   initramfs, command line) under UEFI Secure Boot with TPM measurement.
2. The root filesystem SHALL be the read-only initramfs; there SHALL be no
   persistent writable host filesystem.
3. Kernel module loading SHALL be disabled and kernel lockdown SHALL be in
   confidentiality mode.
4. The image SHALL contain no shell, no sshd and no package manager.

### Requirement 2: Minimal kernel

#### Acceptance Criteria

1. The kernel SHALL be built from `allnoconfig` plus a committed fragment
   (`harbor/kernel/hull.config` and per-arch fragments).
2. It SHALL include KVM, the IOMMU driver with interrupt remapping, VFIO
   and `vfio-pci` with SR-IOV support, IRQ bypass, PCIe port drivers,
   AER and DPC, a console, and `AF_UNIX`.
3. It SHALL NOT include `CONFIG_INET`, NIC drivers, USB, sound, GPU drivers,
   PCIe hot-plug (`pciehp`) or block filesystems beyond what the initramfs
   needs.
4. The command line SHALL enable the IOMMU in strict mode, disable ATS
   (`pci=noats`), reserve 1 GiB huge pages, and isolate guest cores.

### Requirement 3: The mailbox is read only through VFIO, with no DMA

**User Story:** As the host's owner, I want the host kernel never to parse
control-plane data, so that a compromised control plane meets only a
jailed, strict userspace parser.

#### Acceptance Criteria

1. The initramfs SHALL bind the mailbox function to `vfio-pci` by vendor
   and device ID before the agent starts.
2. The agent SHALL map BAR0 through VFIO and receive MSI-X via eventfd.
3. The agent SHALL create no DMA mappings in the mailbox's IOMMU domain.
4. The agent SHALL copy each slot out once, then decode it with
   `ak::helm::mailbox::decode`, then check that it names this server,
   then verify the signature and sequence number, then validate the
   body — rejecting at the first failure.

### Requirement 4: Signed commands only

#### Acceptance Criteria

1. The controller's Ed25519 public key(s) SHALL be compiled into the signed
   host image.
2. WHEN a command's signature does not verify THEN the agent SHALL reject
   it, respond with an error, and take no action.
3. Sequence numbers SHALL be strictly increasing; replays SHALL be rejected.
4. The agent SHALL be provisioned with its server ID, and SHALL reject a
   command whose signed slot header names another server (mailbox
   protocol v3) without verifying it or consuming a sequence number.

### Requirement 5: Device inventory and passthrough

**User Story:** As the controller, I want devices assigned to VMs by
passthrough only, so that the host never touches device data.

#### Acceptance Criteria

1. At boot the agent SHALL record the inventory and SHALL bind every
   data-plane function to `vfio-pci`.
2. The agent SHALL verify that every assignable function is alone in its
   IOMMU group and SHALL refuse to assign one that is not.
3. For SR-IOV data-plane boards the agent SHALL bind the PF to `vfio-pci`
   only to set `sriov_numvfs`, and SHALL create no DMA mapping for the PF.
4. The agent SHALL accept only functions from the boot inventory in any
   command.

### Requirement 6: VM lifecycle

#### Acceptance Criteria

1. `CREATE_VM` SHALL start one Cloud Hypervisor process in a fresh jail with
   dedicated whole cores (no SMT sibling shared with another VM), 1 GiB
   huge-page memory, no emulated virtio devices, and not QEMU's OVMF.
2. The VM SHALL boot through EDK2's Cloud Hypervisor platform
   (CloudHvX64, built with the iSCSI boot patch in `hull/guest-firmware/`;
   it replaced `rust-hypervisor-firmware`, which has no iSCSI initiator,
   for storage-vm-nvme Requirement 14.4) or direct kernel boot in harbor,
   from an attached volume.
3. `DESTROY_VM` SHALL kill the VMM, reset every function it held
   (secondary bus reset on the slot's downstream port, or VF FLR), and send
   one `DEVICE_RELEASED` event per function.
4. An unexpected VMM exit SHALL produce `VM_EXITED` and the same reset and
   release sequence.

### Requirement 7: Runtime attach and detach

#### Acceptance Criteria

1. `ATTACH_DEVICE` SHALL hot-plug a function into a running VM via the
   VMM's API socket (inside the jail).
2. `DETACH_DEVICE` and `DETACH_VOLUME` SHALL request guest eject, wait
   up to the command's timeout, then apply the command's policy (`force`
   or `destroy_vm`). Under `DETACH_VOLUME`'s third policy, `wait`
   (cooperative detach, block-volume-service Requirement 3.3), the agent
   SHALL NOT eject before helm reports the guest's release: helm relays
   such a command only after the storage role has seen the guest let go
   of the function, so the agent hot-unplugs at once and never forces or
   destroys the VM for it. `DETACH_DEVICE` does not take `wait`.
3. After detach the function SHALL be reset and released exactly as in
   Requirement 6.3.

### Requirement 8: Resource accounting

#### Acceptance Criteria

1. The agent SHALL refuse `CREATE_VM` if cores or huge pages are
   insufficient, without partial allocation.
2. Host overhead SHALL be bounded and measured: at most one core and a
   documented amount of RAM for the agent and kernel.

### Requirement 9: Safety of the agent itself

#### Acceptance Criteria

1. The agent SHALL be built with the hardening flags and SHALL drop every
   capability it does not need after setup.
2. All agent parsers SHALL have unit tests and fuzz targets.

### Requirement 10: Portability

#### Acceptance Criteria

1. Architecture differences (IOMMU, interrupt posting, boot mode) SHALL be
   per-platform configuration; the agent code SHALL be identical on x86-64
   and arm64.

### Requirement 11: Service VMs

**User Story:** As the operator of a storage host, I want hull to run
khold and S3 storage nodes in VMs that own some of the host's drives, so
that one antikythera host can serve customer VMs, EBS blocks and S3 blobs
(kythira metal-host-lifecycle Requirement 17, Clark 2026-12-08).

#### Acceptance Criteria

1. hull SHALL start the service VMs that the host's provisioning file
   lists (`service-vm` lines rendered by kythira's metal registry,
   measured into PCR 15 before use), after the helm group and boards and
   before it accepts any mailbox command, with no controller command (on
   a `kvm` host the file itself comes over the mailbox first:
   Requirement 12). Each line
   SHALL name the service (`khold` or `s3_storage`), pinned cores, memory,
   whole drives and one storage network function, and every device it
   names SHALL also be in `hull.conf`'s allow-list.
2. A service VM image SHALL be delivered like the storage VM image: in
   the helm disk's boot slot, measured by the boot loader, verified by
   hull-init against keys compiled into the hull UKI, updated by
   `boot_image` with host image kind `service_vm`, and kept in the host's
   LKG set (antikythera `cold-start` Requirement 2; kythira az-cold-start
   Requirement 4.6).
3. hull SHALL give a service VM only: its drives (each alone in its IOMMU
   group), its storage network function (an SR-IOV VF of a board hull
   already splits, or a whole port), for `khold` a vsock port to helm's
   sideband, and for `s3_storage` a virtual TPM backed by the host TPM
   proxy (`helm-kvm-guests` Requirement 7) with its own NV range. It SHALL
   get no tenant memory window and no mailbox access.
4. Devices, cores and memory held by a service VM SHALL be refused in
   every controller command and kept from the storage VM and oar-blk
   boards; hull SHALL subtract them from the capacity it reports, and
   helm SHALL report each service VM (service, state, drives, cores,
   memory, function, restarts) in `hardware_identity` and capacity.
5. When a service VM's Cloud Hypervisor exits or misses three
   heartbeats, hull SHALL kill it, reset its functions and start it again
   with the same devices, backing off on repeated failure, and SHALL
   report each restart as a host fault.
6. A signed mailbox command `service_vm` SHALL stop, start or sanitize
   one service VM. Sanitize SHALL restart it in a measured sanitize mode
   that runs NVMe Sanitize (crypto erase, else block erase) on each of
   its drives and reports the result per drive by serial. helm's
   decommission (`server-provisioning` Requirement 5.3) and a service
   layout change that frees drives SHALL use it.
7. A service VM SHALL be an untrusted, contained role (`product.md`
   threat model): it reaches helm only through its sideband, holds no
   helm credential, and reaches the host only through Cloud Hypervisor.
8. harbor SHALL run a host with a khold and an S3 service VM on emulated
   NVMe: start with no controller, restart after a crash, refuse a
   command naming a held drive, sanitize, and decommission.
9. A host whose provisioning file lists service VMs SHALL be dedicated
   by default (kythira metal-host-lifecycle Requirement 17.8): hull SHALL
   refuse every `CREATE_VM` for a tenant and SHALL report zero tenant
   capacity.
10. Only when the provisioning file sets `service-vm-mixed` (metal's
    per-host opt-in, Requirement 17.11) SHALL hull run tenants beside
    service VMs, and then only with a socket split that hull-init checks
    before it starts anything: at least two NUMA nodes; every service VM
    pinned to the node its drives' PCIe functions report (`numa_node` in
    sysfs), with whole physical cores (both SMT siblings) on that node
    and locked huge-page memory from it, never overcommitted; the IOMMU
    in strict mode (the measured kernel command line forbids lazy and
    passthrough modes); and the tenant core pool and tenant memory taken
    only from the other node. A host that fails any check SHALL boot
    dedicated and report which check failed in `hardware_identity`.

### Requirement 12: Provisioning a cardless host

**User Story:** As the operator of a `kvm` host, I want hull to get its
measured provisioning frame from helm, so that the host has a server ID,
a fresh boot epoch, a sequence floor, its cell and its service VM layout
even though helm boots after hull.

#### Acceptance Criteria

1. WHERE the profile is `kvm` and `hull.conf` says `server-id mailbox`,
   hull-agent SHALL ask the active helm guest for this boot's
   provisioning frame over the mailbox link before it starts any service
   VM, tenant or storage VM and before it accepts any command, and SHALL
   extend PCR 15 with the frame's SHA-256 before it decodes the frame.
2. The frame SHALL cross the link in numbered 64-byte `provision`
   chunks, so that a version 3 frame with a full layout fits. The same
   chunking SHALL serve an HTTP-booted BlueField-2 host.
3. hull SHALL take exactly one frame per boot and SHALL tell helm which
   one it measured (`provisioned` event: epoch, SHA-256). helm SHALL
   advance the boot epoch only for a hull that has no frame yet, and
   SHALL renew its attestation after `provisioned`, so that the quote
   kythira metal records holds this boot's PCR 15.
4. WHERE helm has no frame (a host not yet enrolled), hull SHALL run with
   server ID 0, so that it refuses every command and starts no service
   VM or tenant, and SHALL keep asking. It SHALL take the frame once
   helm has one, with no reboot.
5. helm SHALL take the host's service VM layout from a controller-signed
   `service_vm_layout` link record (server ID, generation, the
   `service-vm` lines), keep the newest in its sealed store, and write it
   into the frame of the next host boot.
6. harbor SHALL boot a `kvm` host with `server-id mailbox` and service
   VMs, and check that PCR 15, the epoch and the layout come from helm,
   that a helm restart within the boot spends no epoch, and that an
   unprovisioned host provisions without a reboot.
