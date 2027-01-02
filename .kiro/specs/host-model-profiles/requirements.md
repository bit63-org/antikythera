# Requirements Document — One host image for every server model

## Introduction

Clark (2026-12-28, on the image release pipeline): "I would rather have
one image."

Today a hull image fits one server model. Its signed, measured
initramfs carries `/etc/hull/hull.conf` (`src/hull/host_setup.hpp`,
`src/hull/kvm_config.hpp`), which names that model's hardware: the
mailbox function's IDs, every backplane slot's downstream port and
function IDs, SR-IOV boards and their VF counts, and on a cardless
(`kvm`) host the helm group's CPU lists and memory, the helm control
port and disk, the software boards with their uplinks, the storage VM
and the service VM drives, NICs and TPM ranges. A kvm host's helm guest
image carries a matching `helm.conf` (vsock slots, the board slots it
names), and the card image takes per-machine `--init-extra` lines (the
`link` and `address` lines naming the card's ports). So kythira's
release pipeline (kythira `.kiro/specs/image-release-pipeline/`, task 1)
would have to build, sign and register one hull, installer and helm
guest image per server model, per fleet, per release.

This spec takes the per-model part out of the images and puts it in a
record of its own, the **model profile**, which the release pipeline
signs with the same image key as the images and which hull checks and
measures before it uses a byte of it. The images become one per kind;
the profiles, which are small text, are one per model.

The allow-list is what keeps hull from giving a tenant a device it
should not have, so leaving the image must not make it easier to
change. Secure Boot no longer covers it; a signature by the fleet's
image key and a measurement the controller checks at enrollment do.

## Glossary

- **Model profile**: the signed record holding one server model's
  per-model configuration for hull (and the helm guest and card, where
  they need one). File name `model-profile.raw`.
- **Model**: a server hardware configuration that one profile fits:
  the same PCI topology (ports, slots, boards) and, for kvm hosts, the
  same CPU and memory budget. Named by a short string (`r640-bf2`,
  `r640-kvm`), which the controller records per host.
- **Image key**: the fleet's Ed25519 key that signs `HostImage` and
  `HostRelease` records (helm Requirement, `AK_HELM_IMAGE_KEYS`), and
  now model profiles.
- **Delivery path**: how a host's boot medium reaches it: helm's boot
  function (BlueField-2 boot disk emulation), a boot disk helm writes
  (kvm hosts, BlueField-3), or UEFI HTTP Boot (an HTTP-booted
  BlueField-2 host whose provisioning comes over the mailbox).

## Requirements

### Requirement 1: One image per kind

**User Story:** As the release pipeline, I want one hull image, one
hull installer and one helm guest image per release, so that adding a
server model does not multiply the images I build, sign and publish.

#### Acceptance Criteria

1. The hull, installer and helm guest images SHALL carry no per-model
   configuration: no `hull.conf` slot, sriov, mailbox, kvm or service
   VM lines, and no model-specific `helm.conf` lines.
2. The same hull image SHALL boot every supported model of the fleet,
   given that model's profile.
3. A build MAY still bake a `hull.conf` in for harbor and development
   (`--hull-conf`), and hull SHALL then use it only when the build says
   so (a build option, off in release builds); a release build SHALL
   refuse to start without a model profile.

### Requirement 2: A signed model profile

**User Story:** As an operator, I want each model's configuration
signed by the fleet's image key, so that only a release I approved can
change what hardware hull hands out.

#### Acceptance Criteria

1. A model profile SHALL be a binary record: a fixed header (magic,
   version, key ID, model name, release number, the SHA-256 and length
   of each section) and the sections it names, signed with Ed25519 over
   the header only, so the signed bytes stay far under AWS KMS's
   4096-byte RAW limit.
2. Its sections SHALL be the hull allow-list (`hull.conf` text, at most
   `max_config_bytes`), and optionally the helm guest's `helm.conf`
   lines and the card's init lines.
3. hull SHALL verify the profile with the image keys compiled into it
   (`helm/image_keys.hpp`) before parsing any section, and SHALL refuse
   to start on an unknown key ID, a bad signature, a section whose
   digest or length differs from the header, or any trailing bytes.
4. The decoder SHALL return `std::expected`, use `ak::wire`, and have
   unit tests and a fuzz target.
5. `ak-image-sign` SHALL sign and verify model profiles as it does
   host images (`--signed-bytes profile`, `--sig-profile`), so the
   release pipeline's KMS signer needs no new code.

### Requirement 3: Measured before use

**User Story:** As the controller, I want the profile a host booted
with in its attestation quote, so that a host running another model's
profile, or an older one, fails enrollment.

#### Acceptance Criteria

1. The host's Provisioning frame SHALL carry the SHA-256 of its model
   profile (a new frame version), so the PCR 15 measurement hull-init
   already makes of the frame covers the profile it names.
2. hull-init SHALL refuse a profile whose SHA-256 is not the frame's,
   before it parses the profile.
3. A frame of an earlier version SHALL mean "no profile", accepted only
   by a build that bakes `hull.conf` in (Requirement 1.3).
4. The controller SHALL be able to compute the expected PCR 15 from the
   frame it renders, as today; nothing about a profile changes PCR 11
   (the UKI) or PCR 13 (the stub's extra files).

### Requirement 4: Delivered on every path

**User Story:** As helm, I want to hand hull its profile the way I hand
it its Provisioning frame, so that every delivery path works.

#### Acceptance Criteria

1. Boot function and helm-written boot disk: the profile SHALL be a
   file in the `ak-provisioning` partition beside the frame (the
   partition becomes a small filesystem-free container of both, design
   "Partition layout"), read by hull-init with the frame.
2. HTTP Boot: hull SHALL fetch the profile over the mailbox in chunks
   (the STANDING_CHUNK rules), after the provision answer, and check it
   against the frame's digest. The provision answer SHALL carry the
   digest (the 64-byte limit that keeps HTTP-booted hosts from having
   service VMs today is lifted by the same chunked fetch).
3. hull-init SHALL find the mailbox function without the profile: from
   the frame's mailbox transport and a table of mailbox device IDs
   compiled into hull, refusing zero or several matches, as the
   `mailbox` line does today. The `mailbox` line leaves the profile.
4. On a kvm host, hull SHALL give each helm guest the profile's
   `helm.conf` section as an initrd file, as it gives a service VM its
   frame, so the helm guest image is one image too.

### Requirement 5: Chosen by the controller

**User Story:** As the controller, I want to say which profile each
host boots, so that a model is a fact I record, not one the host
reports.

#### Acceptance Criteria

1. helm SHALL take the profile's digest with the host's boot image
   (the controller's `boot_image`), fetch it from the boot store by
   digest (`v1/profiles/<digest>`) as it fetches images, verify it with
   the image keys, and refuse to boot a host whose profile does not
   verify.
2. helm SHALL put the digest in the frame it writes, so hull and the
   quote agree with what the controller asked for.
3. Kythira's counterparts (metal's model per host and profile per model
   and release, the release pipeline signing and publishing one profile
   per model) SHALL be specified in kythira, not here.

### Requirement 6: Card and harbor

**User Story:** As a maintainer, I want the card image and harbor to
follow the same rule, so that nothing per model is left in an image.

#### Acceptance Criteria

1. The card image's per-machine `--init-extra` lines SHALL move to the
   profile's card section, read by `ak-card-init` from the card's
   provisioning partition, measured the same way.
2. harbor's cases SHALL boot with profiles (signed with harbor's test
   key), so the release path is the tested path; a harbor build MAY
   keep a baked `hull.conf` for cases that test the fallback.

### Requirement 7: Guest memory and cores from the profile

Added 2026-12-31 (task 12): a release hull's command line is the UKI's
own and the same for every model, so it carries neither `hugepages=N`
nor `isolcpus=`, and a hull that reserves no 1 GiB pages cannot give a
tenant, helm guest or storage VM memory.

**User Story:** As the operator of a fleet with several server models,
I want each model's guest memory and guest cores in its profile, so
that one hull image gives every model's guests their memory.

#### Acceptance Criteria

1. The hull section SHALL be able to say how many 1 GiB pages hull
   reserves: an exact count, split evenly over the NUMA nodes that have
   memory, which stops the boot if the kernel gives fewer; or all of
   each node's free memory but a stated number of GiB. hull-init SHALL
   reserve them at runtime, before any VM starts.
2. The hull section SHALL be able to name the guest CPUs. Every other
   online CPU is the host's: hull-init SHALL keep its own work, the
   agent's and the VMMs' outside a VM's cgroup, unbound workqueues and
   newly requested interrupts on the host CPUs, and the agent SHALL use
   the named CPUs as its guest pool in place of the command line's
   isolated CPUs. A helm seat's or storage VM's CPU outside the named
   CPUs, a guest CPU that is not online, a list that leaves the host no
   CPU, or an `isolcpus=` naming other CPUs SHALL stop the boot.
3. A release image (`hull/build-image.sh --release`) SHALL refuse
   `hugepages=` and `isolcpus=` on its command line, so the profile is
   the only source.
4. The hull kernel SHALL be able to allocate 1 GiB pages after boot
   (the contiguous allocator), and the kernel config check SHALL
   require it.
5. Without either line hull SHALL behave as before (pages and isolated
   CPUs from the command line), so baked development images keep
   working.
