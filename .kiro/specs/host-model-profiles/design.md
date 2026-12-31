# Design Document — One host image for every server model

## Overview

A hull image today is the UKI plus everything a model needs. This
design splits it into the UKI (one per release, signed for Secure Boot,
measured into PCR 11) and a **model profile** (one per model per
release, signed by the image key, named by the Provisioning frame and so
measured into PCR 15 with it). hull-init reads the frame first, then the
profile it names, checks the profile's signature and digest, and only
then parses the allow-list it carries.

```
controller ── boot_image(image, profile digest) ──▶ helm
helm ── fetch v1/images/<d>, v1/profiles/<p>, verify both with image keys
helm ── writes ak-provisioning: frame v4 (…, profile_sha256) + profile
hull-init ── extend PCR 15 with SHA-256(frame)   (unchanged)
          ── read profile, SHA-256 == frame.profile_sha256?
          ── verify header signature with compiled image keys
          ── check each section's digest, parse hull.conf, carry on
```

What this changes about trust: the allow-list stops being covered by
Secure Boot and starts being covered by the fleet's image key (offline,
in KMS, used only after Clark approves a release) and by the attestation
quote (PCR 15 names the profile). A helm that wanted to give a host
another model's profile would have to name it in the frame, which
changes PCR 15 and fails enrollment; one that wanted to forge a profile
would need the image key, which also signs the images themselves.

## The record

`model-profile.raw`, little-endian, `proto/model_profile.hpp`:

```
0x00 magic          u32  'AKMP'
0x04 version        u16  1
0x06 key_id         u16  image key that signed it (non-zero)
0x08 release        u64  the release's image_version it was built for
0x10 model          [24] ASCII [a-z0-9-], NUL padded, non-empty
0x28 hull_len       u32  bytes of the hull section (1 .. 64 KiB)
0x2C helm_len       u32  bytes of the helm guest section (0 = none)
0x30 card_len       u32  bytes of the card section (0 = none)
0x34 reserved       u32  zero
0x38 hull_sha256    [32]
0x58 helm_sha256    [32] zero when helm_len is 0
0x78 card_sha256    [32] zero when card_len is 0
0x98 reserved       [8]  zero
0xA0 signature      [64] Ed25519 over [0, 0xA0)
0xE0 sections       hull, then helm, then card, back to back
```

Signing only the header keeps the signed bytes at 160, as for
descriptors (64) and releases (96), so the pipeline signs profiles with
the same KMS call. The sections are text in the formats hull and helm
already parse; the codec checks lengths, digests and that each is
printable ASCII lines ending in `\n`, and leaves meaning to the parsers.

`release` lets the controller and an operator see which release a
profile belongs to; hull does not compare it with anything (it has no
state across boots), the attestation does.

## Partition layout

`ak-provisioning` today holds the frame and nothing else. It becomes a
concatenation: the frame (its own length is in its header) followed, in
frame v4, by the profile (its length follows from its header). hull-init
extends PCR 15 with SHA-256 of the frame only, as now, so the expected
PCR 15 is still a function of the frame the controller renders; the
profile is bound through the frame's `profile_sha256`, not measured
separately. A frame of version 1 to 3 is followed by nothing.

Frame v4 = v3 plus `profile_sha256 [32]` after the fixed fields and
before the layout; v4 always carries one (no profile is a v1-v3 frame).

## helm: the assignment and the image cache

`boot_image` version 2 (0x100 bytes) is version 1 with
`profile_sha256 [32]` at 0xA0; the controller signs [0, 0xC0) and the
signature moves to 0xC0. Only a hull image may name a profile, and
version 1 still means "no profile", so a controller that does not name
profiles keeps working with baked-config images.

helm fetches `v1/profiles/<digest>` from the same boot stores as the
image, in order, taking the first object whose SHA-256 is the digest,
and checks it before storing anything: the assignment's digest, the
image keys, each section's digest, and that its `release` is the
image's `image_version` (another release's allow-list may not suit this
hull). It keeps the profile in the image's cache slot (the slot object
gains the profile's digest, the profile is stored as one more chunk), so:

- the LKG and previous images boot with the profiles they were kept
  with, never the newest assignment's, which names another release;
- a new profile for an image a slot already holds is fetched alone and
  staged beside the same chunks; `keep_image`, which names only the
  image, keeps that staged copy;
- a profile that cannot be fetched or does not check makes the
  assignment unavailable, exactly as an image that cannot be fetched:
  helm boots the LKG instead and reports it.

Whatever slot boots, its profile (or none) is what the frame names
(version 4, or version 3 without one) and what follows the frame in the
partition. HTTP Boot refuses a frame naming a profile until task 7.

## Finding the mailbox without the profile

The `mailbox <vendor>:<device> [packet]` line names the function hull
talks to helm through. hull needs it before it can fetch anything over
the mailbox, so on the HTTP Boot path it cannot come from the profile.
It moves into the image as a table of the mailbox functions antikythera
supports (helm's emulated mailbox function, the BlueField-2 ConnectX
host port for `packet`), selected by the frame's `mailbox` transport
(already measured, and the reason it is in the frame). hull-init scans
for the table's IDs and refuses zero or several matches, as it refuses
an ambiguous `mailbox` line today. A new mailbox device is a code
change, as a new mailbox transport already is.

On the boot function and boot disk paths the frame and profile arrive
in the partition, so the table only has to agree with what the profile
would have said; the `mailbox` line is gone from profiles everywhere.

The table (`hull/host_setup.hpp`, `find_mailbox`):

| Transport | Function | Driven by |
|---|---|---|
| bar0 | `1de5:a010`, helm's emulated mailbox | vfio-pci, BAR0 |
| ethernet | virtio-net (`1af4:1041` or `1af4:1000`) whose MAC is the mailbox MAC | vfio-pci, hull's virtio-net driver |
| ethernet, none with that MAC | BlueField-2 host port `15b3:a2d6`, function 0 | kernel NIC driver, AF_PACKET |

**Telling the mailbox from guest NICs (chosen 2026-12-28).** On a
BlueField-2 the emulated mailbox function and the emulated guest NIC
functions share their IDs, so the IDs alone are ambiguous. helm gives
the mailbox function a reserved MAC, `02:41:4b:4d:42:01` ("AKMB" then 1;
`proto::mailbox_function_mac`), with `virtnet modify -p PF device -m`
at start (helm config `mailbox-virtnet PF`); hull-init reads each
virtio-net candidate's MAC without bringing it up
(`VirtioNetDriver::probe_mac`) and takes the one with that MAC. Zero or
several matches stop the boot; a candidate whose MAC cannot be read
stops it too, rather than falling back past what may be the mailbox.
No guest NIC may carry the MAC: oar-net refuses it in `prepare_function`,
and kythira's MAC allocator must never hand it out. Other ways
considered: a dedicated vendor ID (not something the card's virtio-net
emulation is documented to allow, and the host's virtio-net driver
keys on the standard IDs), and the PCI position of the
function (differs by server model, which is what the table must not
depend on). To change the choice, change `mailbox_function_mac` and
`find_mailbox`.

The `mailbox` line stays accepted in a baked `hull.conf` (harbor and
the AK_BAKED_HOST_CONFIG fallback), and wins over the table there. A
baked file with no `mailbox` line has no frame read before discovery
unless it boots over the mailbox (server-id mailbox: Ethernet row), so
hull-init refuses it.

## HTTP Boot

UEFI HTTP Boot loads one file, the UKI, so there is no partition. The
frame already comes over the mailbox (`server-id mailbox`), in a 64-byte
provision answer that cannot hold a v3 frame's layout. This spec adds a
chunked transfer, PROVISION_CHUNK, in STANDING_CHUNK's layout and rules,
which carries the whole partition content (frame v4 + profile) after the
short answer, and hull-init measures and checks it exactly as it would
the partition. That also lets HTTP-booted hosts have service VMs (the
gap `proto/provisioning.hpp` records today).

### As built (task 7)

The chunked transfer is the one hull-host-agent task 13 specifies for
cardless hosts (AK #366), built here so both use one mechanism; it
lives in `helm/mailbox_frame.hpp` rather than as a new frame kind:

- The header's chunk/chunks words, zero/one on every other kind, carry
  the chunk asked for (provision_request, which asks for one chunk) and
  the chunk answered with the count (provision).
- A provision body is 64 bytes: length u16, status u16 (the old reserved
  word), then the bytes. Status 0 is the old answer: the whole content
  when it fits, or empty for "not chosen yet", always chunk 0 of 1, so
  a host from before chunks still reads it. Status 1 is one chunk of a
  longer content: every chunk but the last is full. Status 2 is
  "unprovisioned" (empty, 0 of 1); helm never sends it yet, the agent's
  use of it is hull task 13c.
- Content is at most 1 MiB (16384 chunks). helm answers a request from
  the content it holds now (`provision_answer`) and does not answer a
  chunk past the end. hull-init asks for chunk 0, then each next one in
  turn (`ProvisionAssembly`): a repeat or an answer to a chunk it did not
  ask for is ignored; a change in the count means helm's content
  changed under the transfer, so it begins again from chunk 0.
- What hull-init assembles is measured exactly as the partition is:
  split into frame and profile, PCR 15 extended with the frame only, the
  profile checked against the frame's digest.
- helm keeps the chosen profile with the host's boot (HostBoot.profile,
  read back from the image cache after a restart), and both HTTP Boot
  writers serve frame + profile, so an HTTP-booted host can now take a
  v3 or v4 frame of any length.

## kvm hosts

hull runs the helm guests itself. Today each guest's image bakes its
`helm.conf`; with profiles, hull passes the profile's helm section to
every helm guest as an initrd file (`/etc/ak/helm.conf.d/model.conf`,
merged after the image's generic `helm.conf`), the way it passes a
service VM its frame, so the guest image is one image. hull has already
checked the section (it is part of the profile the frame names), so the
guest gets nothing hull's own measurement does not cover.

### As built (task 6)

- The helm section is `slot` lines only (`helm::check_helm_model_section`,
  run by `ak-model-profile` and `ak-image-sign`): a model's sidebands to
  its boards and service VMs. The fleet's and the host's directives
  (server-id, controller, keys, certificates) stay in the image's
  `helm.conf`, so a profile cannot point a guest at another controller.
  A helm section is refused unless the hull section is `profile kvm`.
- hull-init writes the section to `<run-dir>/helm-model.conf` and passes
  it to the agent (`--helm-model`), which makes `<run-dir>/helm-guest-
  initrd` (`etc/ak/helm.conf.d/model.conf`, 0444) and gives it every
  helm guest as Cloud Hypervisor's initramfs beside the image's kernel.
  The kernel unpacks it over the image's built-in root.
- ak-helm reads `<config dir>/helm.conf.d/model.conf` when it exists and
  parses it after `helm.conf` (`parse_helm_config(text, model)`); a slot
  in both is refused, and the merged file is checked whole.
- Only the partition path carries a profile on kvm. A host that takes
  its frame from the helm guest (hull task 13c) has no profile: hull.conf
  is read before that frame, as before.

## Card

`ak-card-init` reads `/etc/ak-card/init.conf` from the card image, with
per-machine `link` / `address` lines appended at build time. Those move
to the profile's card section, which the card's installer writes into
the card's own `ak-provisioning` partition, and `ak-card-init` reads
and checks like hull-init. The card section is optional: a card model
whose ports are fixed needs none.

### As built (task 8)

- The card's eMMC gains a 1 MiB `ak-provisioning` partition after
  `ak-state` (card/gpt.hpp), so a reinstall that keeps the sealed store
  finds `ak-store` and `ak-state` where a card from before profiles had
  them; the cache shrinks by 1 MiB. The installer clears it on every
  install and, when its payload has `model-profile.raw`
  (`card/build-installer.sh --profile`), writes that profile from byte
  0 after checking it decodes and its card section is one init takes.
- The card has no Provisioning frame (its helm renders frames), so the
  partition holds the profile alone and nothing names which profile to
  expect. ak-card-init checks it with the compiled image keys
  (AK_HELM_IMAGE_KEYS), signature and section digests, before reading a
  line; any failure, or a profile in an image with no keys, stops init
  before anything starts. A partition of zeros, or none, is a card
  without a profile and runs the image's init.conf as before.
- A card section may hold only `link`, `address` and `roles` lines: what
  differs between machines. Cgroups and programs stay in the image's
  dm-verity root. A section's roles line for a part replaces the
  image's, as `--init-extra` did; `ak-model-profile` checks the section
  the same way (the roles names against the image only at boot).
- "Measured the same way" cannot hold literally: the BlueField-2 has no
  TPM, and its software secure element keeps no PCRs. init logs the
  profile's model, release and SHA-256 and keeps them in
  `/run/ak-card/model-profile`. helm reporting that digest in
  card_status, so the controller can check the card runs its model's
  profile, is left open: until then an attacker able to write the eMMC
  could give a card another image-key-signed card section (interface
  names, the out-of-band address, roles), but nothing else.
- The installer is built per card model (it carries that model's
  profile); the card image is one. `--init-extra` stays for harbor.

## Build and release

- `hull/build-image.sh --hull-conf` becomes optional; without it the
  image has no `hull.conf` and requires a profile. A
  `AK_BAKED_HOST_CONFIG` option (off by default, on for harbor and
  development builds) keeps the old behaviour.
- `ak-model-profile` (new tool, beside `ak-image-pack`): builds
  `model-profile.raw.unsigned` from a model directory
  (`models/<name>/hull.conf`, `helm.conf`, `card-init.conf`), and
  checks each section with the real parsers so a release never signs a
  profile hull would refuse.
- `ak-image-sign`: `--signed-bytes profile`, `--sig-profile`, and a
  verify that decodes, checks the signature, digests and parsers.
- antikythera keeps the model directories (`models/`), reviewed like
  code; the fleet profile in kythira names which models a fleet has.

### As built (task 9)

- `AK_BAKED_HOST_CONFIG` stays ON by default (harbor, CI and
  development all bake a `hull.conf` until task 10) rather than off as
  planned; the release build is held to it instead. `hull/build-image.sh
  --release`, which the release pipeline passes, refuses a tree whose
  `CMakeCache.txt` does not show the option OFF (or has no cache), and
  refuses `--hull-conf`, `--provisioning`, `--guest-kernel`,
  `--unsigned`, `--vmm-stderr` and a `hull.server_id=` in
  `--cmdline-extra`. A release hull-init therefore never reads a baked
  file and stops without a profile.
- Without `--hull-conf` the image has no `/etc/hull/hull.conf` and always
  stages `ak-storage-relay`, since a profile may name storage VMs.
- Outside `--release`, a `--hull-conf` for a tree built with the option
  OFF is refused: that hull-init would ignore the file.

## Huge pages and guest cores (Requirement 7, task 12)

A release hull's command line is fixed (`intel_iommu=on iommu.strict=1
pci=noats hugepagesz=1G` and nothing per machine: the stub ignores the
loader's under Secure Boot), so what `hugepages=N` and `isolcpus=` did
moves into two hull section lines that hull-init applies at runtime,
right after it has verified the profile and before anything starts a
VM (`src/hull/host_reserve.hpp`):

```
hugepages <n>               exactly n 1 GiB pages, split evenly over the
                            NUMA nodes with memory (lowest nodes take the
                            remainder); fewer on any node stops the boot
hugepages keep <GiB>        each node's free memory in whole GiB (plus
                            pages already reserved) less <GiB>; what the
                            kernel gives is the answer
guest-cpus <cpulist>        the guest pool; every other online CPU is
                            the host's
```

- Pages are reserved per node (`devices/system/node/node<N>/hugepages/
  hugepages-1048576kB/nr_hugepages`), not through the global pool, so
  the split is ours and the socket split's per-node page check
  (hull-host-agent task 12d) sees what the profile meant. A kernel
  without NUMA nodes uses the global pool and `/proc/meminfo`.
- They are reserved first, while memory is least fragmented. 1 GiB
  pages after boot need the kernel's contiguous allocator
  (`CONFIG_CONTIG_ALLOC`); the hull kernel gets it from `COMPACTION` and
  `CMA` (the option that selects `MEMORY_ISOLATION`; no CMA area is
  reserved), and `check-config.py` requires it.
- A count is a promise the model makes to the controller, so a host
  that cannot meet it fails closed (a hardware or firmware fault to
  surface, not a smaller host to hide). `keep` is for models whose
  memory varies between hosts; it never fails for a shortfall.
- `guest-cpus` replaces `isolcpus=` by confinement rather than
  isolation: hull-init makes a `host` cgroup (cpuset = the host CPUs)
  and moves itself into it, so the agent and each VMM (until it is
  cloned into its VM's cgroup, whose cpuset is its guest CPUs) inherit
  it; it writes the host CPUs' mask to the unbound workqueue cpumask and
  `/proc/irq/default_smp_affinity`. The agent gets the list as
  `--guest-cpus` and uses it where it read `devices/system/cpu/
  isolated`. What this does not do that `isolcpus=` with `nohz_full=`
  would: per-CPU kernel threads and the scheduler tick still run on
  guest CPUs, and interrupts requested before hull-init (none of
  hull's own; the kernel's timers and IPIs) keep their affinity. With
  `isolcpus=domain` (the default flag) that was already so, apart from
  load balancing, which no longer matters since every task on a guest
  CPU is pinned there by its cgroup.
- If the command line does isolate CPUs (development images), they must
  be exactly the line's, or the boot stops: two sources for one pool
  would disagree about which is the agent's.
- The parser checks that every helm seat's, board's and storage VM's
  CPU is a guest CPU; service VMs' CPUs come from the frame's layout
  and the agent checks them against its pool as before.
- `hull/build-image.sh --release` refuses `hugepages=` and `isolcpus=`
  in `--cmdline-extra`. harbor's BlueField-2 hull-boot (the release-
  style image) drops them from its command line and its two profiles
  say `hugepages 2` and `guest-cpus 2-3` instead, so harbor tests the
  runtime path; the kvm cases keep their baked `hull.conf` and command
  line until they move to profiles.
- Open: a kvm host that takes its frame from the helm guest (hull task
  13c) reads `hull.conf` before that frame, so its profile, when kvm
  moves to profiles, cannot size the pages its own helm guests need;
  the baked path today has no such problem. That move (with task 11's
  helm identity) decides whether the helm seats' pages come from a
  first, image-wide reservation.

## What kythira needs (its own spec changes)

- Release pipeline: one profile per listed model per release, signed in
  the sign stage, published at `v1/profiles/<digest>`, in the ledger.
- metal: a model per host (set at registration or by an operator), the
  profile digest per (release, model), `boot_image` naming both, and
  frame v4 rendering; the expected PCR 15 follows from the frame.
  `boot_image` version 2 is 0x100 bytes, signed over [0, 0xC0) (above).
- EC2 (or whatever allocates guest NIC MACs): never allocate
  `02:41:4b:4d:42:01`, the BlueField-2 mailbox function's MAC (the card
  refuses a NIC with it).

## Testing

- `model_profile_test`: codec round trip, every refusal (magic,
  version, key ID 0, model name characters, lengths, digests, trailing
  bytes, non-text sections), signature check with the RFC 8032 keys.
- `fuzz_model_profile`.
- hull-init tests against a fake sysfs and partition: frame v4 with a
  matching profile boots; a profile with another digest, a bad
  signature or a section that does not parse stops init before any
  device is bound; the mailbox table finds exactly one function.
- PROVISION_CHUNK codec and transfer tests (chunk order, totals,
  abort), and a harbor case that HTTP-boots a host with a profile.
- harbor: every existing case moves to profiles (test key), plus one
  case that boots two different models from one hull image.

### harbor (task 10)

- BlueField-2 `hull-boot` is the HTTP Boot case with a profile. Its
  image is built like a release (AK_BAKED_HOST_CONFIG=OFF, no
  `--hull-conf`) on the strict `hull` kernel, with harbor's Ed25519
  key compiled in as image key. `models/harbor-bf2` and
  `models/harbor-bf2-one` are built and signed with that key by
  `harbor/bf2/build.sh`; ak-test-controller's `boot-image` takes the
  profile file and sends `boot_image` v2; the boot layer serves it under
  `v1/profiles/<sha256>`.
- The host's mailbox becomes a virtio-net function with the reserved
  MAC, so hull finds it by the table's Ethernet row and drives it with
  its own VFIO driver, as a BlueField-2 with virtio-net emulation. The
  e1000e stand-in for the AF_PACKET fallback stays in `vm.sh` for manual
  runs, but no CI case boots it any more: QEMU cannot present a
  15b3:a2d6 function, which is what the table's packet row matches.
- Two models, one image: after its first boot, the controller assigns
  the same image (same image version) with harbor-bf2-one's profile
  and sends `host_power cycle`; the host must come back with the same
  PCR 11, the other model and one guest NIC function.
- The kvm cases stay on a baked `hull.conf` (Requirement 6.2's
  fallback). A kvm host has no card to write an ak-provisioning
  partition and no helm before hull to send one, so its profile can
  only come from the helm guest over the vsock mailbox, which is hull
  task 13's carrier. They move to profiles with that task.

## Open questions

1. Is the helm guest's `helm.conf` truly per model, or partly per
   fleet? The split between the image's generic `helm.conf` and the
   profile's section is decided when task 6 reads the current lines.
2. Should a profile be per model per release (re-signed every release,
   simplest) or carried over between releases while its text does not
   change? Per release is the default here: signing is cheap and it
   keeps "this release" one set of signatures in the ledger.
3. Models whose service VM layout is per host already put it in the
   frame (v3); nothing per host moves into the profile.
