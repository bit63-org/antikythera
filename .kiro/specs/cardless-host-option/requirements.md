# Requirements Document — A build option for cardless hosts

## Introduction

Clark (2026-12-28): "This mechanism along with all the code that allows a
bare metal host without a PCI card to run Hull on to interoperate with
the control plane should have a menu-config option to disable. The
option should default to disabled."

"This mechanism" is hull-host-agent Requirement 12, the cardless host's
provisioning frame (antikythera #366). "All the code" is everything that
lets a host with no helm card run hull: the `kvm` profile of
`helm-kvm-guests`, the storage VM of `storage-vm-nvme`, and the service
VMs of hull-host-agent Requirement 11, which today run only on `kvm`
hosts. Each of these needs a counterpart in kythira's control plane, and
those counterparts sit behind the same switch.

antikythera has no Kconfig today, only CMake `option()`s. kythira
has Kconfig (`kconfig-integration`), so this spec brings kythira's
Kconfig to antikythera, adds the option to both repositories, and says
how CI and harbor turn it on.

## Glossary

- **Cardless host**: a server whose helm runs in KVM guests on the host
  itself (`Profile::kvm`), with no BlueField or backplane card.
- **The option**: `CONFIG_AK_CARDLESS_HOSTS` in antikythera and
  `CONFIG_ANTIKYTHERA_CARDLESS_HOSTS` in kythira.
- **The storage VM option**: `CONFIG_AK_HOST_STORAGE_VM` in antikythera
  and `CONFIG_ANTIKYTHERA_HOST_STORAGE_VM` in kythira (Requirement 5):
  only the storage oar (oar-blk in a storage VM on the host), on a card
  host or a cardless one.

## Requirements

### Requirement 1: Kconfig in antikythera

**User Story:** As a builder of antikythera, I want `make menuconfig` /
`cmake --build build --target menuconfig` as in kythira, so that build
features are chosen the same way in both repositories.

#### Acceptance Criteria

1. antikythera SHALL have a top-level `Kconfig`, a `configs/` directory of
   defconfigs, and the `menuconfig`, `guiconfig`, `savedefconfig` and
   `kconfig-check` targets, following kythira's `kconfig-integration`
   (kconfiglib from `scripts/kconfig/requirements.txt`, the generated
   header under the build tree).
2. A configure without kconfiglib SHALL use every symbol's Kconfig
   default, so "default" means the same thing with or without it. A
   CMake cache variable of the same name (`-DAK_CARDLESS_HOSTS=ON`)
   SHALL override the default, and SHALL be a configure error if it
   contradicts a `.config` or defconfig that sets the symbol.
3. The existing CMake options (`AK_WERROR`, `AK_SANITIZE`, `AK_FUZZ`,
   `AK_TESTS`, `AK_XDP`, `AK_DPDK`, `AK_VFIO_USER`) SHALL keep working
   unchanged. Moving them into Kconfig is out of scope.

### Requirement 2: The option in antikythera

**User Story:** As an operator who runs only card hosts, I want the
cardless code left out of my build, so that it cannot be reached on my
fleet.

#### Acceptance Criteria

1. `CONFIG_AK_CARDLESS_HOSTS` SHALL default to `n`.
2. With the option off, the cardless code SHALL NOT be compiled or
   linked into any binary or image: hull's `kvm` profile, helm guest
   supervisor, software boards, sideband relay, TPM proxy, helm disk
   boot and service VM host (the storage VM has its own option,
   Requirement 5); helm's `kvm` profile (vsock
   mailbox and sidebands, helm disk, relayed boot control and host
   power); ak-khold's service VM link;
   `ak-host-install`; and hull-host-agent Requirement 12 except the
   chunked `provision` codec, which also serves HTTP-booted
   BlueField-2 hosts.
3. With the option off, a `hull.conf` or `helm.conf` that says `profile
   kvm` or a `service-vm` line, or a provisioning frame
   with a service VM layout SHALL be refused with an error that names
   the option, and the same build-time checks that reject any other bad
   configuration SHALL reject it.
4. Wire formats SHALL NOT depend on the option. Codecs, number
   reservations, signing vectors and fuzz targets for kvm records stay
   in every build. A helm or hull built without the option SHALL answer
   a kvm-only command or record (`HELM_GROUP` 0x0061, `HELM_DISK_BOOT`
   0x0063, `boot_image` of kind `helm_guest` or `storage_vm`, link
   `helm_group` 27, `service_vm_layout` 36) as unsupported, never act
   on it.
5. A build with the option on SHALL behave exactly as `main` does
   before this spec.

### Requirement 3: The option in kythira

**User Story:** As an operator of kythira's control plane, I want the
support for cardless antikythera hosts left out unless I choose it, to
match the antikythera build.

#### Acceptance Criteria

1. `CONFIG_ANTIKYTHERA_CARDLESS_HOSTS` SHALL default to `n` and be in
   the "Service Modules" menu, used by the metal, EC2 and khold modules.
2. With it off, metal SHALL refuse to enroll an antikythera host that
   reports the `kvm` profile or custody `hosted_tpm` /
   `hosted_software`, naming the option. It SHALL compile out the
   service VM support for antikythera hosts: the S3 service VM's
   enrollment through the host's TPM, the host PCR 15 record and check
   (metal task 16a), service VM reports (kinds 43, 44), the
   `service_vm_layout` record and the antikythera service VM images.
   EC2 SHALL compile out the relay of `host_power` to hull. khold SHALL
   compile out its service VM image.
3. kythira's own storage hosts (the `linux` host image and its `khold` /
   `s3_storage` roles) and antikythera card hosts SHALL NOT be
   affected.

### Requirement 4: CI and harbor build the code that is off by default

**User Story:** As a maintainer, I want CI to keep building and testing
the cardless code, so that defaulting it off does not let it rot.

#### Acceptance Criteria

1. Each repository SHALL have a defconfig with both options on, which
   every CI job that builds or tests cardless or storage VM code uses,
   and a defconfig with only the storage VM option on. Every other
   job, and one build leg made for the purpose, SHALL use the default,
   so that both settings compile and pass on every PR.
2. Tests of cardless code SHALL be registered only when the option is
   on. The option-off leg SHALL run a test showing that each refusal
   in Requirement 2.3 and 3.2 happens.
3. harbor's `kvm` mode, the storage VM and helm guest smoke tests, and
   the kythira jobs that build antikythera service VM images SHALL
   build with the option on, and say so in their logs.
4. Release builds SHALL use the default unless an operator's defconfig
   turns the option on.

### Requirement 5: An option for only the storage VM

**User Story:** As the operator of BlueField-2 servers, I want to enable
only the storage VM on the host, with helm and oar-net on the card, and
nothing else of the cardless code (Clark, 2026-12-28: "A configuration
option allowing only the storage oar as a VM should exist").

#### Acceptance Criteria

1. `CONFIG_AK_HOST_STORAGE_VM` SHALL default to `n` and be independent
   of `CONFIG_AK_CARDLESS_HOSTS`: either can be on without the other.
2. It SHALL gate the storage VM: hull's storage VM host, relay and
   memory windows, `ak-storage-vm` and its image scripts, the
   `hull-storage` UKI variant, the `host_storage` card placement in helm
   (`storage-vm-nvme` Requirement 19) and their tests. The storage VM's
   vsock-to-helm-guest end and its use on `kvm` hosts SHALL need both
   options.
3. With `AK_HOST_STORAGE_VM` on and `AK_CARDLESS_HOSTS` off, hull SHALL
   accept `storage-vm` lines only under `profile bluefield2` (and
   harbor's), and SHALL still refuse `profile kvm`, helm guests,
   software boards, the TPM proxy and service VMs.
4. With `AK_HOST_STORAGE_VM` off, `storage-vm` lines and a
   `host_storage` placement SHALL be refused with an error naming the
   option, and helm SHALL keep oar-blk on the card.
5. kythira's `CONFIG_ANTIKYTHERA_HOST_STORAGE_VM` (default `n`) SHALL
   gate EC2's choosing the `host_storage` placement and its placement
   rule that keeps tenants requiring card-held keys off such servers.
   It SHALL NOT need `ANTIKYTHERA_CARDLESS_HOSTS`.

### Requirement 6: An option for direct-attached drives

**User Story:** As an operator, I want direct-attached drives
(`storage-vm-nvme` Requirement 20) left out of my build unless I choose
them (Clark, 2026-12-28: "it should also be something that can be
disabled").

#### Acceptance Criteria

1. `CONFIG_AK_DIRECT_DRIVES` SHALL default to `n` and be independent of
   the other two options.
2. With it off, hull's direct drive code SHALL NOT be built, and a
   `direct-drive` line or a `CREATE_VM` naming an `nvme_drive` SHALL be
   refused (the line with an error naming the option, the command as
   `unsupported`).
3. kythira's `CONFIG_ANTIKYTHERA_DIRECT_DRIVES` (default `n`) SHALL gate
   EC2's instance-store placement and its use of direct drives.

### Requirement 7: EC2 refuses hosts by storage mode

**User Story:** As the operator of a kythira region, I want the EC2
backend to refuse antikythera hosts that offer direct-attached drives, a
storage oar in a host VM, or both, so that my fleet holds only hosts
whose storage I accept (Clark, 2026-12-28).

#### Acceptance Criteria

1. The EC2 module SHALL have two operator settings in its profile,
   `accept_direct_drives` and `accept_host_storage_vm`, each `false` by
   default. They SHALL be changeable at run time through the EC2 admin
   API, and every change SHALL be audited.
2. A host's storage modes SHALL come from its `hardware_identity`: the
   `direct_drive` bit of `block_interfaces`, and `storage_vms` above
   zero or the `host_storage` card placement. Both come from the host's
   signed, measured hull image, so a host cannot hide a mode its image
   allows.
3. When a host's hello or `hardware_identity` shows a mode the settings
   refuse, the data layer SHALL refuse the server as it refuses an
   unknown one: the fleet node closes the link, nothing is placed there,
   and the server's EC2 status says `refused: direct_drives`,
   `refused: host_storage_vm` or both. metal SHALL show that status.
4. A server already in service that starts showing a refused mode (a new
   image after a reboot), or whose mode a settings change makes refused,
   SHALL be cordoned rather than cut off: no new placements, running
   instances untouched, and the operator told. It leaves service only
   by the normal drain.
5. A kythira build with `ANTIKYTHERA_DIRECT_DRIVES` or
   `ANTIKYTHERA_HOST_STORAGE_VM` off SHALL treat the matching setting as
   `false` and refuse to set it, naming the build option.
6. Unit tests SHALL cover each mode against each setting, the cordon of a
   running server, and the audit record.
