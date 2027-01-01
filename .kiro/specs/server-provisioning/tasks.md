# Implementation Plan

Pairs with kythira `.kiro/specs/metal-host-lifecycle/` (tasks 8, 12
and 16 there). Each task is one PR unless noted.

- [x] 1. Records and reports
  - `host_power` (21) and `decommission` (22) in `src/proto/link.hpp`;
    `hardware_identity` (25) and `decommission_progress` (26) in
    `src/proto/report.hpp`; vectors and fuzz targets
  - _Requirements: 3.1, 5.1, 5.4, 6.1, 7.1_

- [x] 2. helm enrollment states
  - `unenrolled`, `enrolling`, `enrolled`, `decommissioning`; host held
    in reset until enrolled; AK and TLS key in the secure element;
    certificate renewal; exhaustive transition tests
  - _Requirements: 1.1-1.4, 2.1-2.4, 7.2_
  - Built (2a): the state machine and its sealed record
    (`src/helm/enrollment.hpp`, object `helm.enrollment`), tested from
    every state with every event and reloaded after each. The daemon
    holds the host and drops every envelope, frame and key record until
    helm is enrolled under the server ID its router is configured with;
    an enrolled helm configured for another server raises
    `server_id_mismatch` (fault 7) once and stays held. A decommission
    moves helm to `decommissioning` before its first step and back to
    `unenrolled` at the end, and a boot that finds `decommissioning`
    resumes from the keys step even when the record was lost. ak-helm
    adopts its configured identity (begin, complete) while unenrolled,
    so today's hand-configured helms keep working.
    Built (2b-1): the secure element's TPM half in kythira metal's
    formats (kythira PR #1033): `src/helm/tpm2.hpp` (TPMT_PUBLIC,
    names, KDFa/KDFe, ActivateCredential and MakeCredential for P-256
    EKs, quote and certify TPMS_ATTEST, ECDSA TPMT_SIGNATURE) and
    `src/helm/attestation.hpp` (`AttestationElement`;
    `SoftwareAttestation` derives the EK from a 0600 endorsement seed,
    keeps the AK scalar beside it and writes the TLS key where helm's
    TLS configuration loads it). A credential kythira made activates,
    and kythira's `finish_tpm_enrollment` accepted the quote, certify
    and CSR (and a renewal, and refused a changed PCR 11) when this was
    built; `fuzz_tpm2_credential` covers the untrusted blobs.
    Built (2b-2): the endpoint's JSON (`src/helm/enrollment_wire.hpp`:
    strict RFC 8259 replies at most 64 KiB, canonical base64, unknown
    fields skipped), `EnrollmentClient` (enroll and renew; a
    certificate that does not name `urn:antikythera:server:<id>` or
    carry helm's TLS key is refused) and `https_post` over ak::tls,
    whose client may now go without a certificate. kythira's JSON
    codec, verifier and a stand-in CA issued through it end to end,
    renewed, refused a changed PCR 11 and had a wrong SAN refused by
    helm when this was built; `fuzz_enrollment_wire` covers the replies.
    Built (2b-3): ak-helm's `enroll HOST:PORT` (with `attestation DIR`
    and a sealed store) measures `/proc/self/exe` into PCR 11 and runs
    `ensure_enrolled()` (`src/helm/enrollment_flow.hpp`) before anything
    else starts, retrying from 5 s to 5 min: an interrupted `enrolling`
    is aborted and begun again with fresh keys, a failure aborts to
    `unenrolled`, and the certificate and chain are kept at `cert`. The
    master key is created only after that (2.2). The hardware identity
    reports the EK hash. A renewer thread renews over mTLS a third of
    the lifetime before expiry (retrying from a minute to an hour) and
    `ControllerLink::reload()` reconnects with the new certificate; the
    link stays closed while the certificate has expired (2.3). A
    finished decommission stops the renewer and calls `forget_keys()`.
    Without `enroll`, hand-provisioned helms adopt their configuration
    as before.

- [x] 3. Host power records
  - Verify, sequence and apply `host_power`; refusal with running VMs
  - _Requirements: 3.1-3.3_
  - Built: helm verifies the record under the controller keys, claims
    its number in the envelope space (`CommandRouter::claim_sequence`,
    recorded for hull's next floor) and reports a `CommandOutcome` with
    command `0x8000 | 21`. `off`, `cycle` and `hold` are refused
    (`conflict`) while a VM runs unless forced; a forced one forgets
    every VM as a volume-keeping DESTROY_VM would, reports it exited
    and sends its functions to cleaning (`host_reset`). `on` ends the
    power-on wait, or releases a held host onto a freshly filled boot
    function; `hold` keeps the slots up; `off` powers the slots down
    too, so the next `on` sequences them first; `cycle` is a new boot
    with a fresh epoch and its own fallback.

- [x] 4. Boot function and provisioning file
  - Fetch and verify the UKI; build the ESP and provisioning partition;
    hull-init measures and reads the file, then the agent releases the
    function; last-known-good UKI in helm's sealed store, fetched only
    to change images; harbor stand-in with OVMF HTTP Boot
  - _Requirements: 4.1-4.5_
  - Built: the signed `HostImage` descriptor and image cache, the
    `boot_image` assignment (link type 25), image choice and fetch
    (`src/helm/host_boot.hpp`), the GPT/FAT32 boot disk
    (`src/helm/boot_function.hpp`), hull-init's PCR 15 measurement of
    the provisioning partition (`server-id partition`), and ak-helm's
    `boot-function` / `boot-layer` directives. The harbor stand-in is the
    boot disk attached read-only (`harbor/l1/run.sh --boot-function`)
    rather than OVMF HTTP Boot, so harbor boots the same bytes a board
    would. The release (design "Releasing the boot function"): hull-init
    unbinds the function and the agent sends `BOOT_RELEASED` (mailbox
    event 0x0204) with the boot epoch; helm audits it, hides the function
    through `BootFunctionControl` for its own epoch, and shows it again
    before each release and after a host reset (`measured_boot_test`,
    `mailbox_bodies_test`, `helm_daemon_test`). Left: booting the UKI
    under OVMF (task 7).

- [x] 5. Decommission
  - Key destruction, `sanitize` MCTP request to storage roles, identity
    clearing, persisted resume
  - _Requirements: 5.1-5.5_
  - Built (helm): the signed `decommission` record is refused while a
    VM, a network volume attachment or a replica (hold config or khold
    layout naming this server) remains; otherwise it is kept in the
    sealed store (`helm.decommission`, `src/helm/decommission.hpp`) and
    run in order. First every VM key and the secure element's master key
    are destroyed (`KeyStore::destroy_all`,
    `SecureElement::destroy_master_key`). Then each hold and khold role
    is asked to sanitize over the sideband (`sanitize`, oar vendor type
    0x21, start then query). A role that refuses, or does not answer
    within `sanitize_timeout` (12 h), has its known drives reported
    failed. Last comes identity_cleared, after which ak-helm removes its
    TLS key, certificate and master key file, erases the sealed store
    and stops. The host is held from the first step to the end. A power
    loss resumes at the step it reached, before the power-on wait.
  - Built (roles): ak-hold and ak-khold take `--drive-device
    SERIAL:PATH` and answer `sanitize` through `MediaSanitizer`
    (`src/helm/media_sanitize.hpp`), with one worker per drive. Each
    drive gets NVMe Sanitize: crypto erase if SANICAP has it, else (or
    when it fails) block erase, then the Sanitize Status log is polled
    until the operation ends. A drive named with `--drive-serial` but
    given no device is reported failed.
  - Left: helm's server ID stays in its configuration file until
    enrollment states (task 2) give helm an unenrolled state of its own.
    The harbor run with emulated NVMe is task 7.

- [x] 6. Hardware identity report
  - _Requirements: 6.1-6.2_
  - Built: `HardwareIdentityTracker` (`src/helm/hardware_identity.hpp`)
    and the sideband `role_identity` request (oar vendor type 0x20).
    Each role process takes `--serial`, `--firmware` and (storage roles)
    `--drive-serial SERIAL:BYTES` and answers with them; one without
    answers `unsupported` and is left out of the report. ak-helm's
    `board-serial` / `board-firmware` directives turn the report on.
    helm sends `hardware_identity` when the identity changes (first at
    start) and a `hardware_changed` host fault (fault code 6) when it
    differs from the baseline. The baseline is the first report taken
    once every slot has answered, kept in the sealed store as
    `helm.identity-baseline` and dropped by a rolled-back or degraded
    store. Host facts from hull complete the baseline rather than change
    it. Until then the report says they are absent, and only the rest is
    compared.
  - Left: hull reporting Secure Boot, IOMMU, memory and CPUs to helm
    (`HardwareIdentityTracker::set_host`; hull has no mailbox event for
    them yet); the EK hash is the secure element's transport key until
    task 2 brings the TPM's; enrollment and decommission
    (`clear_baseline`) resetting the baseline are tasks 2 and 5.

- [ ] 7. Harbor lifecycle run (Clark's go, on tikhov)
  - _Requirements: 7.3_

- [x] 8. Identity from outside the image
  - helm learns its server ID at enrollment when helm.conf names none,
    and a card's own values come from a host section, so one release
    image serves a fleet (design "Identity from outside the image")
  - _Requirements: 2.5, 2.6_
  - Built: helm.conf's `server-id` is optional with `enroll`;
    `EnrollmentClient::enroll(0)` begins as server 0, takes the
    challenge's `host_id` (kythira metal-host-lifecycle task 22), and
    refuses a challenge naming no server, or another than a configured
    one; `Issued::server_id` carries the ID the certificate was checked
    for and `ensure_enrolled` records it. ak-helm reads an enrolled
    helm's ID from the sealed enrollment record before anything keyed by
    it, and restarts itself once after learning it, keeping the host
    firmware apply open for that boot. `ak-helm --host PATH` and
    `parse_helm_config(text, model, host)` take the host section (BMC,
    `http-boot-mac`, board identity only; a duplicate of the image's is
    refused), and `card/init.conf` passes `/var/lib/ak/host.conf`.
    harbor's enroll stand-in answers a begin as server 0 the same way,
    and harbor/kvm.sh's case 13e helm.conf names no server, so that case
    runs the learn-and-restart path.
  - Left: writing the host section onto a real card (design open question 2);
    the roles beside helm taking the same ID (task 8a);
    the release's helm.conf files dropping `server-id` and per-host
    paths (host-model-profiles task 11, antikythera PR 393's
    `release/test-fleet/`), and the fleet profile gaining the controller
    address and enroll endpoint (kythira `releases/fleet_profile.py`)

- [x] 8a. The roles take helm's identity
  - helm writes the server ID it runs as, and the host section's VTEP,
    to an identity file the card's oar-net and oar-blk read (design
    "Identity from outside the image", "The roles' identity")
  - _Requirements: 2.6, 2.7_
  - Built: `src/common/identity_file.hpp` (parse, format, atomic write,
    `identity_argv` merging `--identity FILE` into a role's argv, unit
    test and fuzz target); helm.conf `identity-file PATH` and `vtep
    ADDR` (a host line); ak-oar-net `--identity` for `--server-id` and
    `--vtep`, ak-oar-blk for `--server-id`. harbor/bf2's combined card
    runs oar-net with `--identity /run/ak/identity` and no ID of its
    own, and role-faults checks both lines.
  - Left: the data card of a split placement (no helm of its own; the
    control card's helm would send the ID over the sideband); the
    release card image's roles lines (host-model-profiles task 15b,
    antikythera PR 397's `release/test-fleet/card-roles.conf`).
