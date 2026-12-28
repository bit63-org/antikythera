# Implementation Plan — BlueField-2 as the control-plane card

Each task is one PR unless noted. Tasks 1-12 run in the cloud and in
harbor. Tasks 13-15 need the bench R640 and Clark's typed go; task 15
also needs a second card. This spec builds on `dpu-profiles` tasks 1-5
(profiles, mailbox transport split, Ethernet mailbox, Redfish power,
HTTP boot), and task 13 should run before tasks 3-6 are finished,
because its answers decide details in them.

- [x] 1. Numbers and formats
  - re-check the reservations in the design against `main`;
    `HostImageKind::card = 5`; `card_status` report (kind 40) and
    `card_placement` record (link 26; 40 was taken) codecs with vectors and fuzz
    targets; card fields in `hardware_identity` (model, PSID, serial,
    firmware versions, image digest and slot, emulation version, DPU
    mode, restriction state); `use_redfish_driver` refusal reason
  - _Requirements: 1.3, 4.5, 6.5, 7.6_

- [x] 2. Card checks and host restriction (interface `HostRestrictionControl`; `HostRestriction` is the report enum)
  - `CardChecks` (DPU mode, Arm crypto extensions) and a
    `HostRestriction` interface with a `bluefield2` implementation
    (apply and read back through `mlxprivhost` / `mlxconfig`) and a
    harbor implementation backed by a test-controlled file; helm keeps
    the host parked and raises a host fault when either fails; oar-blk
    refused without crypto extensions; re-check on every card boot
  - _Requirements: 1.1, 1.2, 1.4, 2.1, 2.2_

- [x] 3. Parked host and host firmware policy (link 28, report 42, fault 11; wired into ak-helm with the bluefield2 profile: `host-firmware-http`/`-boot`)
  - Redfish `Bios` reads and pending-job writes in `RedfishPower`'s
    client; `HostFirmwarePolicy` (expected attributes per BMC model,
    R640 first) checked at enrollment and every card boot; differences
    reported by attribute name; signed apply at enrollment only; parked
    host replaces hold-in-reset on `bluefield2`
  - _Requirements: 3.1, 3.2_

- [x] 4. `host_power` and cold start on `bluefield2` (`bmc_delay` is a cold_start flag; wired into ak-helm with the bluefield2 profile)
  - `on` refused with `use_redfish_driver`; `hold` parks; `cycle` and
    `off` (report, flush store, then BMC); `power_policy` written into
    the BMC's AC recovery policy and delay, remainder waited with the
    host parked; `bmc_delay` boot source in `cold_start`; AC-loss
    detection from the BMC's power-on reason
  - _Requirements: 3.3-3.6_

- [x] 5. Card image build
  - aarch64 kernel config, minimal init (cgroups, host restriction
    unit before helm, role start-up), erofs root with dm-verity, signed
    UKI; native-architecture variant for harbor's per-change job; debug
    variant marked in the image header; vendored NVIDIA virtio-net
    controller with digests and `DEPENDENCIES.md` entry; built in the
    arm64 CI job
  - _Requirements: 2.3-2.5, 4.1-4.3_

- [x] 6. eMMC layout, slots and updates
  - partitioning, ESP entries, A/B slots with boot counter and fallback;
    card images assigned by `boot_image` kind `card`, written to the
    inactive slot, applied at the next host power cycle only, promoted
    on `keep_image`; no card reboot while the host runs except by
    watchdog
  - _Requirements: 4.4-4.7_

- [x] 7. Factory installer and recovery
  - installer image served by kythira metal's boot layer over the
    card's out-of-band HTTP Boot; writes layout and slots, sets DPU mode
    and restriction; operator runbook for Secure Boot key enrollment
    (`docs/`); Secure Boot state reported and enforced by enrollment;
    reinstall only when marked; harbor case boots the card VM from the
    installer
  - _Requirements: 5.1-5.5_

- [x] 8. Sharing the card
  - cgroup v2 CPU sets, weights and memory limits per role from helm's
    configuration (default budget from the design); per-role restart
    and report; SBSA watchdog petted from helm's main loop;
    `card_status` reporting; card capacity in the capacity report;
    harbor load test showing mailbox round trip and controller link
    within their timeouts while the data roles are saturated (moved to
    task 11: it needs task 10's card VM)
  - _Requirements: 6.1-6.7_

- [x] 9. Split placement
  - `EthernetSidebandBinding` (frame codec with vectors and fuzz
    target, AES-GCM tag keyed from role enrollment, sequence numbers,
    gap closes the sideband); data-card init that starts only data
    roles; `card_placement` applied at the next card boot; unit tests
    over a veth pair
  - follow-up: the data card's host restriction without helm (a oneshot
    from helm's card checks), with the data roles' card modes
  - _Requirements: 7.1-7.6_

- [x] 10. harbor `bluefield2` mode
  - card VM (native KVM and aarch64 TCG), eMMC image, OOB on `br-dc`,
    host port, mailbox function and guest functions as socket-backed
    NIC pairs with QMP hot-plug on both VMs; `ak-bmc-sim` (Redfish
    subset, BIOS attributes, AC recovery, coupled power,
    `--warm-reset=keep|reset`); per-change job on the nested-KVM runner
    (harbor task 9), scheduled aarch64 job
  - the jobs wait for a `harbor` runner and `AK_HARBOR_RUNNER=true`;
    the card's helm runs the harbor profile until dpu-profiles 3-5
  - _Requirements: 9.1-9.4_

- [ ] 11. harbor scenarios and faults
  - full life in both placements: install, enrollment window, parked
    host, HTTP boot, guests with NICs and volumes, image update, cold
    start by simulated AC loss, decommission; faults: card reboot under
    a running host, helm crash, data role killed for memory, BMC
    unreachable, host firmware policy drift, both slots bad, sideband
    cable pulled; the load test of task 8 (mailbox round trip and
    controller link within their timeouts while the data roles are
    saturated)
  - _Requirements: 9.5, 3.1-3.6, 4.6, 4.7, 6.7_
  - Done: `harbor/bluefield2.sh faults` on the combined card: a card
    reset under a running host, the BMC unreachable and host firmware
    drift (both keep the host parked), cold start by AC loss, and both
    slots refused (OOB fallback, reinstall). `hull-boot`: the host's
    HTTP boot of the signed hull from helm, assigned by a test
    controller. `role-faults`: helm crashes, and the data role (oar-net,
    run by ak-card-init; helm's bluefield2 slot with no ARGV only opens
    its sideband) is killed and runs out of its cgroup's memory, through
    harbor's fault agent (`ak-harbor-card-agent`, harbor's image only);
    each restarts alone and the host keeps running. `hull-boot --load`
    (x86_64): the load test of task 8, with hull's agent up. The test
    controller times vm-status commands, which helm relays to hull over
    the mailbox, first idle and then with every CPU of the oar-net and
    oar-blk cgroups spinning. Each must come back before helm's command
    timeout, the controller link must stay up, helm must not restart and
    the card must not reset. Locally under single-threaded TCG the
    median went from 57 ms idle to 507 ms loaded (max 831 ms). There all
    of the card's vCPUs share one host thread, so only the KVM run on a
    harbor host says anything about the cpuset isolation itself. On the
    bit63 harbor runner under KVM (2026-12-27) it went from 182 ms to 212
    ms (max 468 ms). `card-update`: the controller assigns a second card
    image (bf2/build.sh's OUT/image-update), helm writes slot B with
    nothing restarted, a host power cycle boots it on trial, keep_image
    makes it the primary (the next power cycle boots it again), and a
    decommission clears helm's keys, media and identity. `hull-boot
    --guests` (x86_64, KVM host): two tenants on hull, one guest NIC
    function each (a kernel payload, ak-harbor-tenant), which ping
    each other through the card's oar-net; both VMs are then destroyed.
    Passed on the bit63 harbor runner 2026-12-27. Open: the enrollment
    window, guests with volumes, and the split placement's sideband
    cable.

- [ ] 12. Migration paths
  - harbor tests combined to split and split to combined, with guests
    whose disks and addresses are checked before and after; drain
    refuses while a guest runs; helm restart in place with guests
    running in both placements, with no interruption of guest traffic
  - _Requirements: 8.1-8.5_
  - Built 2026-12-28 in AK #350. Its harbor run 9 on the bit63 harbor
    runner (KVM) passed `split` and `hull-boot --guests --migrate --load`:
    the same guests in the combined placement, the split one and
    combined again, each with the drain and a helm crash under them.
    The task stays open for the items under Open below.
    - helm restarted in place keeps running guests: a data
      role reports the functions that still serve a VM (OarLink
      `held_functions`, vendor type 0x2A; oar-net answers, block roles
      do not yet, so theirs are still cleaned), helm adopts them as
      assigned and confirms their VMs with hull's `vm_census` (mailbox
      0x0064, helm-originated and unsigned). A VM the census does not
      list is cleaned as on a host reset. `hull-boot --guests` checks
      the drain (a power-off refused while the guests run), crashes helm
      under them, and checks that no ping waited more than 3 s.
    - the split placement: helm.conf `split-sideband IFACE` and
      `sideband-key PATH`. When AkPlacement says control, every slot
      init would run opens its sideband on that port instead, as an
      `EthernetSideband`. The data role's key is pinned in the sealed
      store as `helm.sideband-pin.N` at its first session and forgotten
      with every new card_placement. ak-oar-net takes `--sideband
      ether:IFNAME` with `--sideband-slot`, `--sideband-key` and
      `--sideband-pin` (a file: the first key is pinned). harbor's data
      card is a second card VM on a copy of the installed eMMC, whose
      variables say AkPlacement=data; the guest NICs move to it, with a
      direct cable (a socket pair) to the card's p1. `bluefield2.sh
      split` runs both directions with no guests (passed locally under
      TCG). `hull-boot --guests --migrate` runs the guests in each
      placement: same MACs and addresses, drain, and a helm restart over
      the cable.
    - Found by harbor run 8: a restarted helm ran its boot path again,
      spending a new boot epoch and restarting its mailbox numbering, so
      the running hull's answers were dropped (destroy-vm timed out).
      helm now keeps the boot it prepared in `/run/ak-helm/host-boot`
      and resumes it after a restart in place (design.md, "Restart in
      place").
    - Found while building it: helm could create AkPlacement but not
      rewrite it on efivarfs, because an immutable variable does not open
      for writing. The flag now comes off through a read-only descriptor
      first, and helm logs when the next boot's part could not be set.
    - Open: guests' disks (no harbor guest has a volume yet); restart
      detection for a data role over the cable (a restarted oar-net on
      the data card re-keys the session, and helm does not yet see that
      it lost its state, the same as for a role restarted between two
      checks in the combined placement); the data card's host
      restriction without helm (task 9's follow-up); harbor's data card
      runs the same image as the card, its part set by harbor rather than
      by a card_placement it received while combined.

- [ ] 13. Bench run 1: hardware facts (needs Clark's typed go)
  - on the R640 with the card on NVIDIA's stock BlueField OS: card power
    in host S5, card across a host warm reboot, host restriction
    persistence, virtio-net emulation version and controller licence,
    Arm crypto extensions, iDRAC9 AC recovery delay range and BIOS
    attribute names, host BAR listing; results written into this design
  - _Requirements: 10.1, 10.4_
  - Clark's go 2026-12-25. Built: `bench/bf2/run1.py` (README beside
    it), tested against ak-bmc-sim with a fake ssh. Open: the run on the
    R640, then its results into the design.

- [ ] 14. Bench run 2: the card image, end to end (needs Clark's typed go)
  - install the card image; `dpu-profiles` task 10 lifecycle plus
    host-side isolation checks (no rshim device, mlxconfig and flint
    writes refused), card reboot handling, cold start by AC loss (a
    switched PDU or a pulled cord), control-plane latency and data-plane
    budgets under full load; the measured budget replaces the design's
    starting table
  - _Requirements: 2.3, 10.2, 10.4, 6.6, 6.7_

- [ ] 15. Bench run 3: split placement (needs a second card and Clark's typed go)
  - two cards and a DAC cable in the R640; migration both ways with a
    guest
  - _Requirements: 10.3, 10.4, 8.3_
