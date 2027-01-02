# Implementation Plan — One host image for every server model

Build after antikythera #363 (it edits `hull/build-image.sh` and
`build-installer.sh`) and the cardless option (`cardless-host-option`,
whose gates the kvm parts sit behind). kythira's counterparts are in
kythira `.kiro/specs/image-release-pipeline/` and metal-host-lifecycle.

- [x] 1. `proto/model_profile.hpp`: the `AKMP` record codec (design
  "The record"), signed bytes, section accessors; `model_profile_test`
  and `fuzz_model_profile`. _Requirements: 2.1, 2.2, 2.4_
  - Done. The codec has no hashing (proto never has), so the section
    digests are filled in and checked by `helm/model_profile.hpp`
    (`build_model_profile`, `verify_model_profile`; shared with hull,
    which wraps it with its compiled keys), which the test
    covers with the RFC 8032 keys. New `DecodeError::bad_model_profile`.
    Every section is at most 64 KiB (`max_model_section_size`, hull's
    `max_config_bytes`), so a whole record is at most 0xE0 + 192 KiB.
- [x] 2. Provisioning frame v4 (`profile_sha256`) and the partition's
  frame-then-profile layout; hull-init reads both, measures the frame
  as today, checks digest and signature with the compiled image keys,
  parses `hull.conf` from the profile; `AK_BAKED_HOST_CONFIG` fallback.
  _Requirements: 1.3, 2.3, 3, 4.1_
  - Done for the partition path (boot function, helm-written boot
    disk). A v4 frame's layout length may be 0. hull-init uses the
    image's `/etc/hull/hull.conf` only when the build has
    `AK_BAKED_HOST_CONFIG` and the file exists, and then refuses a
    frame that names a profile (two allow-lists); otherwise it reads
    the partition first, checks the profile (frame digest, record,
    signature, section digests), parses its hull section, requires it
    to say `server-id partition`, and writes it to
    `<run-dir>/hull.conf` for the agent (kvm reads it there).
  - `AK_BAKED_HOST_CONFIG` is ON by default until harbor boots with
    profiles (task 10), since every current harbor case and image bakes
    `hull.conf`; task 9 turns it off for release builds.
  - Without a partition and without a baked `hull.conf`, hull-init
    stops: the HTTP Boot path is task 7.
  - Not here: kythira's service VM init parses the frame hull hands it
    (AKPV v3 today) and must accept v4 before a storage host boots
    with a profile (kythira image-release-pipeline / metal).
- [x] 3. The mailbox table: hull-init finds the mailbox from the
  frame's transport without a `mailbox` line; the line leaves
  `hull.conf` (kept as a refusal with a message for old files).
  _Requirements: 4.3_
  - Done (design "Finding the mailbox without the profile"): bar0 row
    `1de5:a010`; Ethernet row a virtio-net function with the reserved
    mailbox MAC, else the BlueField-2 host port's function 0 (packet).
    Zero or several matches, or an unreadable MAC, stop the boot.
  - The reserved MAC was the coordinator's pick (2026-12-28 22:41Z),
    not Clark's; it is one constant to change. helm sets it with the new
    `mailbox-virtnet PF` config line; oar-net refuses a guest NIC with
    it; kythira's MAC allocator must avoid it.
  - The `mailbox` line is refused in profiles (hull-init and
    `ak-model-profile`) but still accepted in a baked `hull.conf`,
    where it wins: harbor's bf2 case uses `mailbox 8086:10d3 packet`,
    an e1000e no real card has, so it stays baked until task 10.
  - The first HTTP-booted hosts take the Ethernet row (only a
    BlueField-2 HTTP-boots), since there is no frame before the
    mailbox.
- [x] 4. `ak-model-profile` (build and check a profile from
  `models/<name>/`), `ak-image-sign --signed-bytes profile` /
  `--sig-profile` / verify; `models/` with harbor's models first.
  _Requirements: 2.5_
  - Done. `ak-model-profile --release N --key-id K models/<name> OUT`
    writes `OUT/profile.unsigned`; a directory holding that file is a
    profile directory to `ak-image-sign`, which signs it into
    `OUT/profile` and prints its SHA-256. Both check the hull section
    with `parse_host_config` and the card section with
    `parse_init_config`; the helm section is text-checked only until
    task 6 decides what it holds.
  - `models/harbor-kvm` only: harbor's bf2 case boots over HTTP with
    `server-id mailbox`, which profiles cannot do before task 7, and
    the other harbor allow-lists are generated per run (task 10 moves
    them here).
- [x] 5. helm: `boot_image` takes the profile digest; fetch
  `v1/profiles/<digest>`, verify, write frame v4 and the profile into
  the boot function's and the boot disk's partition.
  _Requirements: 4.1, 5_
  - Done (design "helm: the assignment and the image cache"):
    `boot_image` version 2, `ImageCache` slots keep their image's
    profile, `profile_fetch` over the boot stores, `HostBooter` writes
    the booted slot's profile with a v4 frame, `write_boot_disk` takes
    the profile and refuses one the frame does not name.
  - helm also checks the profile's `release` against the image's
    `image_version`; the spec did not say so, but a profile built for
    another release has no business with this hull.
  - HTTP Boot writers refuse a profile (`no_profile_carrier`) until
    task 7. kvm hosts get their frame from the helm guest (AK #366,
    behind the cardless option), so the helm disk slot is unchanged.
- [x] 6. kvm hosts: the helm guest's per-model `helm.conf` lines move
  to the profile's helm section, which hull passes each guest as an
  initrd file; the guest image builds without them.
  _Requirements: 4.4_
  - The section is `slot` lines only and only for a `profile kvm`
    model; see the design's "As built (task 6)". Unit-tested end to end
    (profile tools, initrd, helm merge); harbor's kvm case still boots
    a baked image, so no harbor case boots a kvm profile yet.
- [x] 7. HTTP Boot: PROVISION_CHUNK (STANDING_CHUNK rules) carrying the
  partition content after the provision answer; hull-init fetches,
  measures and checks it; HTTP-booted hosts can then have service VMs.
  _Requirements: 4.2_
  - Built as hull-host-agent task 13's chunked provision answer (13a's
    codec and 13d's hull-init fetch), one mechanism for both; see the
    design's "As built (task 7)". Status 2 (unprovisioned) is decoded
    only: helm's use of it and the agent's late frame stay in task 13.
  - The harbor HTTP Boot case with a profile is task 10.
- [x] 8. Card: the card section in the card's `ak-provisioning`
  partition, read by `ak-card-init`; `--init-extra` only for harbor.
  _Requirements: 6.1_
  - See the design's "As built (task 8)". Left open: helm reporting
    `/run/ak-card/model-profile` in card_status for the controller to
    check (the card has no PCR to measure it into); harbor's card VM
    keeps `--init-extra` until task 10 moves harbor to profiles.
- [x] 9. Images without per-model files: `hull/build-image.sh`,
  `build-installer.sh` and `build-helm-guest.sh` without `--hull-conf`
  / model `--etc` lines in release builds; release build refuses to
  start without a profile. _Requirements: 1.1, 1.2_
  - See the design's "As built (task 9)". Left: the helm guest's
    model-specific `helm.conf` lines need task 6 (the profile's helm
    section passed to the guest) before `build-helm-guest.sh --etc`
    can be generic; the kvm installer's `--disk` / `--check-device`
    arguments are per model and go with task 6 (both kvm, behind
    AK_CARDLESS_HOSTS); `--cmdline-extra` (isolated cores, hugepages)
    is still per machine.
- [x] 10. harbor: cases boot with test-key profiles; one case boots two
  models from one hull image; the HTTP Boot case with a profile.
  _Requirements: 6.2_
  - Done (AK #382, harbor-bluefield2 passed on reliant). The runs found
    and fixed two product bugs: hull-init freed the mailbox's VFIO
    function before its virtio-net driver (a segfault after every
    profile fetch over the Ethernet row), and helm's host_power cycle
    on a card reset the host without choosing its image again, so a
    new assignment only took effect at the next card boot.
  - BlueField-2 `hull-boot` boots a release-style image (no baked
    hull.conf) with `models/harbor-bf2`'s profile over HTTP Boot and the
    virtio-net mailbox, then the same image with `models/harbor-bf2-one`'s
    after a `host_power cycle` (design "harbor (task 10)").
    ak-test-controller `boot-image ... FILE [PROFILE]`.
  - The kvm cases stay baked until hull task 13 gives a kvm host a way
    to receive a profile.

## Open before a real fleet release

Found building kythira's image-release-pipeline task 1
(`release/build-images.sh`, docs/release-images.md). That script builds
every kind for the test fleet only and refuses any other fleet until
11-13 land; 14 and 15 are smaller.

- [x] 11. helm's identity from outside the image. Both the helm guest
  image (`hull/build-helm-guest.sh --etc`) and the card image
  (`card/build-image.sh --helm-conf`) bake a `helm.conf` whose
  `server-id` is a required number, with the host's certificate paths
  and its controller's address, so neither image is one per fleet.
  Needs: split `helm.conf` into the fleet's lines (controller name and
  address, CA, controller and image keys, enroll endpoint: these can
  come from the fleet profile, which needs keys for them, and be baked)
  and the host's (server ID), and a measured source for the host's.
  kvm: hull already holds the frame's server ID (partition mode) and
  could hand it to every helm guest beside `helm.conf.d/model.conf`;
  in mailbox mode hull learns it from helm, so helm needs it first,
  from its helm disk (written at install or at enrollment). Card: from
  `ak-provisioning` or from the enrolled certificate. The fleet
  profile (kythira `releases/fleet_profile.py`) gains the fleet's helm
  values: today the test fleet stands its boot CA in for the
  controller CA.
  - Built (server-provisioning tasks 8, 8a; kythira metal-host-lifecycle
    task 22): helm.conf's `server-id` is optional with `enroll`; helm
    learns the ID from kythira metal at enrollment (metal finds the
    antikythera host by its EK), keeps it in the sealed enrollment
    record and restarts under it. The certificate and key are fixed
    paths on `ak-state` that enrollment writes. A card's own BMC, host
    port MAC, board identity and VTEP come from a host section
    (`ak-helm --host /var/lib/ak/host.conf`), and helm writes the ID it
    runs as to `/run/ak/identity` for oar-net and oar-blk (`--identity`).
  - Left: how the host section reaches a real card (server-provisioning
    open question 2); the fleet profile's controller address and enroll
    endpoint (kythira `releases/fleet_profile.py`); the release
    stand-ins in `release/test-fleet/` dropping `server-id`.
- [x] 12. Huge pages on a release hull. `hugepages=N` and `isolcpus=`
  are per machine and a release hull's command line has neither (the
  stub ignores the loader's), and hull-init reserves no 1 GiB pages at
  runtime, so a release hull cannot give a tenant, helm guest or
  storage VM memory. Needs: hull-init reserving pages (and isolating
  cores, or hull-agent pinning without `isolcpus=`) from the model
  profile's hull section, before any VM starts.
  - Built as Requirement 7 (design "Huge pages and guest cores"): the
    hull section's `hugepages <n>` / `hugepages keep <GiB>` and
    `guest-cpus <cpulist>` lines, applied by hull-init
    (`src/hull/host_reserve.hpp`); `--release` refuses `hugepages=` and
    `isolcpus=`; the hull kernel gains CONTIG_ALLOC and ACPI NUMA;
    harbor's BlueField-2 profiles use the lines.
- [ ] 13. Images that hold signed images, signed in order. The kvm
  installer holds hull.efi and the helm guest's and storage VM's
  signed descriptors, the BlueField-2 hull-storage UKI holds the
  storage VM's descriptor, the card container holds two UKIs. The
  build stage makes them from unsigned parts (`release/assemble.sh`);
  kythira's sign stage must sign the inner images first, run
  `release/assemble.sh --signed` in the release builder, then
  Secure Boot sign and pack what it makes (kythira image-release-
  pipeline task 7). Also: `hull/build-installer.sh` archives each
  staged file with the time it was copied; `release/assemble.sh`
  clamps them to `SOURCE_DATE_EPOCH` and rebuilds the archive and UKI
  itself until `build-installer.sh` does (a `hull/` change, so it
  waits for a PR that runs harbor anyway).
- [x] 14. The kvm installer per model: its UKI command line carries
  ak-host-install's `--disk` (and `--check-device`), which name one
  model's helm disk. Built: `models/<name>/installer.args` on every
  kvm model (hull.conf `profile kvm`), checked by
  `release/installer_models.py` (only `--disk /dev/...`, once, and
  `--check-device BDF`; tests/installer_models_test.py), and
  `release/build-images.sh` builds `installer-<model>` for each, with
  `release/assemble.sh` reading the checked arguments the build kept in
  `parts/installer-args/`. Not in the profile: the installer runs before
  anything reads one. Left open:
  - `--disk` is a `/dev` name, and the installer has no udev, so a
    model whose helm disk's name depends on probe order needs
    ak-host-install to find the disk by its PCI function (hull.conf's
    `helm-disk`) instead (a `src/card/` change);
  - `harbor/kvm.sh` still passes its own `--disk /dev/vda` rather than
    reading `models/harbor-kvm/installer.args`, and harbor-kvm passes no
    `--check-device` because harbor's installer run passes none;
  - every kvm model in `models/` gets an installer; a fleet cannot yet
    name the models it runs (the fleet profile has no model list).
- [ ] 15. The card's data roles in a release: `release/build-images.sh`
  cross-builds the card with `AK_VFIO_USER=OFF`, as the arm64 CI job
  does, so the card image carries helm alone (no ak-oar-net or
  ak-oar-blk) until those build for arm64 there.
  - [x] 15a. Built for arm64: `.github/scripts/build-libvfio-user.sh
    --cross aarch64` cross-builds the overlay port's libvfio-user (the
    arm64 json-c and cmocka of `arm64-multiarch.sh`); the arm64 CI job
    and the release's card tree build with `AK_VFIO_USER=ON`, and the
    card image carries ak-oar-net and ak-oar-blk. The release refuses a
    card tree without them. `release/test-fleet/card-roles.conf` gives
    the card harbor's `oar-net` (combined) and `oar-net-data` (split
    data card) services, and `card-helm.conf` helm's slot 1. oar-blk
    has no service: a card's storage runs in host storage VMs
    (storage-vm-nvme Requirement 19).
  - [x] 15b. The role's host values from outside the image: helm
    (`identity-file /run/ak/identity` in `card-helm.conf`) writes the
    server ID it runs as and the host section's `vtep` once it knows
    them, and the combined card's `oar-net` service takes both with
    `ak-oar-net --identity /run/ak/identity` (AK #400). Left:
    `oar-net-data` on a split placement's data card has no local helm,
    so it still names the stand-in host (server-provisioning task 8a);
    the guest ports are still harbor's veth representors, not named by
    the model profile's card section.
