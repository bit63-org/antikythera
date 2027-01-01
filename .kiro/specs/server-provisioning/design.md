# Design Document — Server provisioning and decommissioning

## Overview

```
 kythira metal (data, boot)          kythira EC2 (fleet)
   │ HTTPS enrollment, images          │ mTLS link: host_power (21),
   │                                   │ decommission (22); reports 25, 26
   ▼                                   ▼
 helm ── secure element (EK, AK, TLS key, master key)
   │ PERST#/power        │ boot function (read-only UKI + provisioning file)
   ▼                     ▼
 host UEFI ── Secure Boot ──► hull UKI ── init measures provisioning file
                                         ──► hull-agent --server-id
```

helm states:

| State | Holds | Accepts |
|---|---|---|
| `unenrolled` | nothing | discovery and enrollment only; host in reset |
| `enrolling` | AK, TLS key | enrollment replies |
| `enrolled` | server ID, certificate, master key | everything it accepts today, plus 21 and 22 |
| `decommissioning` | a decommission in progress (persisted) | nothing but the decommission's own steps |

## Key design decisions

### helm enrolls, not hull

hull has no network stack and is trusted only to verify signed commands
(product steering). helm already has the management port, the secure
element and the host's reset line, so it is the server's BMC and its
identity. hull's server ID comes from helm through the measured
provisioning file, which hull already supports (hull design
"SignatureVerifier"), so hull needs no change beyond reading the file
from the boot function.

### The boot function

The host has no NIC: every network function belongs to a guest. A
read-only block function on the control slot (an NVMe namespace or a
virtio-blk function from the same virtio core oar-blk uses) holds a FAT
EFI system partition with the UKI and a second small partition with the
provisioning file. helm fills it before releasing the host from reset.
The host's firmware boots it under Secure Boot; hull-init reads the
provisioning file, extends a PCR with its digest, and execs the agent.
After start-up the agent releases the function, which never enters the
device pool. In harbor, OVMF HTTP Boot from the metal boot layer stands
in, with the provisioning file passed as an extra initrd.

### Releasing the boot function

Requirement 4.2 is met by an explicit hand-off, so "the agent is up" and
"the host is done with the boot disk" stay two separate, audited facts:

1. hull-init reads and measures the provisioning frame, finds the PCI
   function under the partition, pins its `driver_override` to `none`
   and unbinds it from its driver, then passes its address to the agent
   (`--boot-function`). A function that cannot be unbound stops the
   boot, like every other init failure.
2. The agent sends `HOST_FAULT agent_restarted` and then
   `BOOT_RELEASED` (mailbox event 0x0204, body: the frame's boot epoch,
   never 0). A restarted agent sends it again; helm takes a repeat as a
   no-op.
3. helm audits the event (`boot_released`, count = epoch) and, if the
   epoch is the one it filled the function with and the host is still
   released, hides the function through `BootFunctionControl`. A release
   for another epoch is counted as stale and changes nothing.
4. helm shows the function before every release it orders (each goes
   through filling it first), and also whenever the function has seen a
   host reset since helm last looked: a host that panics or reboots on
   its own is back in its firmware, which must find the function again.
   On a board the control slot's function sees the host's link reset or
   PERST#, which is where the count comes from; helm polls it every loop
   pass, well inside a host's firmware start-up time.

harbor attaches the boot disk to L1 as a plain read-only file, so ak-helm
has no `BootFunctionControl` there: it records the release and hides
nothing. The bytes on the function are not secret (the UKI and a frame
the TPM quote already covers), so hiding is about a clean hand-off and an
audit trail rather than confidentiality.

### Records

Numbers taken elsewhere: link types 17-18 (khold), 19 (`security_policy`,
vpc-security-groups) and 20 (`edge_mapping`, vpc-internet-gateways
draft); report kinds 21 (`security_usage`) and 22-24 (internet gateways
draft). This spec takes link types 21-22 and 25 and report kinds 25-26.

| Record | Direction | Body | Signed |
|---|---|---|---|
| `host_power` (21) | controller → helm | `magic 'AKHP' \| version u16 \| key_id u16 \| server_id u64 \| seq u64 \| action u8 (on, off, cycle, hold) \| force u8 \| rsvd [6] \| sig [64]` | yes, Ed25519 by the controller key, like an envelope |
| `decommission` (22) | controller → helm | `magic 'AKDC' \| version u16 \| key_id u16 \| server_id u64 \| seq u64 \| rsvd [8] \| sig [64]` | yes |
| `boot_image` (25) | controller → helm | `magic 'AKBI' \| version u16 \| key_id u16 \| server_id u64 \| assignment_version u64 \| rsvd [8] \| HostImage descriptor [0x80] \| sig [64]` | yes, and the descriptor by an image key |

| Report | Kind | Body |
|---|---|---|
| `hardware_identity` | 25 | endorsement key hash, board serial, per-slot serials and firmware, per-drive serial and size, Secure Boot and IOMMU flags, hardware profile (dpu-profiles Requirement 1.3) |
| `decommission_progress` | 26 | step (`keys_destroyed`, `media`, `identity_cleared`), per-drive result (`sanitized_crypto`, `sanitized_block`, `failed`), drive serial |

The magic and version lead each frame, as on every other frame the
controller key signs, so the signed bytes of one kind of frame never
parse as another (`src/proto/host_lifecycle.hpp`). The reports' exact
layouts are in `src/proto/report.hpp`.

Both records use the same per-server sequence space as envelopes so a
replayed power or decommission record is refused like a replayed
command. helm verifies their signatures itself (unlike a MapUpdate,
which it forwards unchecked), because helm is the one that acts.

### Host images

Every host image travels with a signed `HostImage` descriptor
(`src/proto/host_image.hpp`, fixed 0x80 bytes: key ID, release number,
size, kind, SHA-256): signed by an image signing key, not the controller
key, so a compromised controller still cannot put an image of its own on
a server. helm's image keys are compiled in (`AK_HELM_IMAGE_KEYS`) in a
production build, or configured (`image-keys`) in harbor. The boot layer
serves an image and its descriptor at `v1/images/<hex digest>/data` and
`/descriptor`, so an image is fetched by what it is.

helm keeps up to three images in its sealed store (`src/helm/
image_cache.hpp`): `staged` (assigned and fetched, not yet trusted),
`lkg` and `previous`, as 1 MiB chunks named by digest so releases share
what they have in common. Each is checked when stored and again, from
the chunks read back, before it is booted.

The controller assigns an image with a `boot_image` record
(`src/proto/boot_image.hpp`), which neither this spec nor cold-start
named before: it carries the image's descriptor under the controller's
signature, so helm boots only an image both the release pipeline and
the controller chose, and an `assignment_version` that only grows, so a
captured assignment cannot roll a server back. helm keeps the newest in
its sealed store (dropped, like the power policy, if the store opens
rolled back). Before every host boot (`src/helm/host_boot.hpp`) it
boots the assigned image from its cache, or fetches it by digest from
the boot layer within 30 s and stages it; failing that, the LKG; failing
that, the previous image. An image that just failed to start is
skipped. A staged image with no assignment naming it is never booted.

### Identity from outside the image

A release builds one helm guest image and one card image per fleet
(kythira image-release-pipeline), so nothing host-specific may be baked
into either. helm's settings fall into three kinds:

| Kind | Examples | Where it comes from |
|---|---|---|
| Fleet | `controller`, `controller-name`, `ca`, `enroll`, `enroll-name`, `enroll-ca`, `controller-keys`, `image-keys`, file paths | the image's `helm.conf`, from the fleet profile |
| Server ID | `server-id` | learned at enrollment (Requirement 2.5) |
| Card's own | `bmc-redfish` / `bmc-ipmi`, `bmc-pin`, `bmc-system`, `http-boot-mac`, `board-serial`, `board-firmware`, `vtep` | the host section, `/var/lib/ak/host.conf` on `ak-state` (Requirement 2.6) |

In the release's helm.conf the certificate and key are fixed names on the
state partition (`/var/lib/ak/helm.pem`, `/var/lib/ak/helm.key`), the same on every
host, because enrollment writes them there.

**The server ID at enrollment.** helm.conf may leave out `server-id`
when it has `enroll`. helm then begins with `"host_id": 0`; the metal
module finds the one antikythera host registered with that endorsement
key and answers the challenge with `"host_id": N`. helm finishes as N,
makes its CSR for `kythira-metal-host-N`, and accepts the certificate
only if it names `urn:antikythera:server:N` and carries its TLS key, as
for a configured ID. Credential activation proves helm holds the EK, so
the ID cannot be claimed by a machine that is not that host. A helm
configured with an ID that hears another back refuses before finishing.

Everything in ak-helm keyed by the server ID (the router, the keepers of
signed records, the frame it gives hull) is set up before enrollment
runs. So a helm that learned its ID starts again (`execv` of itself, or
init's restart if that fails), and every start of an enrolled helm with
no configured ID reads the ID from the sealed enrollment record before
anything else is loaded. The software attestation's PCRs live in the
process, so the new one measures its image afresh. The one thing
carried across the restart is that this boot enrolled (an environment
variable naming the ID), because only that boot may take a host
firmware apply (bluefield2-control-card Requirement 3.2).

**The host section.** `ak-helm --host PATH` names a file of host lines,
parsed after the image's helm.conf (and a kvm guest's model section)
with the same parser, so a host line the image already gives is a
duplicate and refused. Only the eight directives above are host lines;
none is a trust anchor helm checks its controller or images with, so a
host section can neither move helm to another controller nor give it
another identity. The card image's init starts helm with `--host
/var/lib/ak/host.conf`; a missing file is no host section, and a card
that needs a BMC then refuses to start, naming the directive it lacks.
A kvm host's helm guest needs no host section: its BMC is metal's to
drive.

The metal module does not hold these card values yet. How the file
reaches `ak-state` on a real card is open, as it already is for
`bmc-credentials`: the card has no shell and its installer image is
shared too. The end state is that metal records them with the host and
sends them in a signed record after enrollment, which retires the host
section (open question 2).

**The roles' identity.** On a card, ak-card-init starts oar-net and
oar-blk beside helm from the same image, and they need the server ID
too (oar-net also its VTEP). helm.conf's `identity-file PATH` has helm
write `server-id N` and, when the host section gives one, `vtep ADDR`
to PATH (`/run/ak/identity`, a tmpfs) as soon as it knows its ID: at
start for a configured or recorded ID, after its restart for a learned
one. The file is replaced whole (written beside, then renamed), so a
role never reads half of it, and an unenrolled helm writes none. A role
given `--identity PATH` waits for the file, then takes from it the
`--server-id` (and `--vtep`) its command line lacks; a command-line
value that disagrees is refused, so a stale line cannot run a role as
another server than the one helm enrolled as. The format and the
argument merge are one header (`src/common/identity_file.hpp`) that
helm and the roles share. A file rather than a mailbox message, because
init, not helm, starts the roles and restarts them, and a restarted
role finds the file still there. The data card of a split placement
runs no helm, so its oar-net-data keeps a command-line ID until the
control card's helm sends one over the card sideband.

### Decommission order

Keys first: once the master key is gone every volume is unreadable, so
an interrupted decommission still leaves no readable data. Then media
sanitize through each storage role over its sideband (a new
`sanitize` MCTP request), then helm's own identity. The decommission is
persisted before the first step and resumed at the next boot.

## Testing strategy

- Codecs: vectors and fuzz targets for records 21 and 22 and reports 25
  and 26.
- helm state machine: exhaustive illegal-transition tests; decommission
  interrupted at every step and resumed.
- Harbor: a full lifecycle with the metal module, OVMF HTTP Boot in place
  of the boot function, `swtpm` as helm's secure element, emulated NVMe
  for sanitize.

## Open questions

1. Boot function as NVMe namespace or virtio-blk? virtio-blk reuses
   `oar/virtio`; NVMe is what most server firmware boots best.
2. How a card's host section reaches its state partition, until metal
   holds those values: an installer prompt on the card's console, or
   metal recording the BMC address, pin and host port MAC with the host
   and sending them as a signed record after enrollment (preferred, and
   a kythira metal-host-lifecycle change). The same path should carry
   `bmc-credentials`.

Settled: helm boots from its own flash (antikythera
`.kiro/specs/cold-start/`, draft #140), since helm must run before
anything else on the server can.
