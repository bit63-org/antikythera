# Implementation Plan — hold: the fault-tolerant block volume service

## Status: 17/24 tasks complete

Tasks are in priority order: take the first open one whose prerequisites
are done. "cloud" tasks build and test in a cloud container; "tikhov"
tasks need nested KVM (harbor); "kythira" tasks land in the kythira
repository. Prerequisites outside this spec: oar-blk task 14
(asynchronous completion) is folded into task 3 here.

## Tasks

### Phase A: contracts

- [x] 1. Protocol codecs in `src/proto/`: `ReplicaConfig`, `VolumeOp`,
  `VolumeKey`, and the report additions (`replica_status`,
  `volume_fault`, `attachment_status`, `demotion_confirmed`,
  `op_outcome`, `snapshot_progress`); signing test vectors under the
  RFC 8032 keys like `MapUpdate`; fuzz targets. helm verification of
  `ReplicaConfig` reuses the `MapUpdate` path. _Requirements: 6.1-6.2,
  12.2, 13.4_ (cloud)
- [x] 2. hold wire protocol codec (`src/proto/hold_wire.*`): header,
  every opcode's payload, status codes, CRC32C helpers (portable table,
  SSE4.2 when available, no new dependency); `fuzz/fuzz_hold_wire.cpp`. _Requirements:
  13.4, 5.4_ (cloud)
- [x] 3. Asynchronous `BlockBackend`: submit/complete interface,
  `VirtioBlkFunction` parks requests and completes them from backend
  callbacks (subsumes oar-blk task 14); the existing file, image and
  overlay backends adapted; fuzzing of the function kept. _Requirements:
  1.1, 2.2_ (cloud)
- [x] 4. Controller reference model `src/hold/master/` (`ak_hold_master`):
  volume records, placement across failure domains, epoch, lease and
  attachment-generation rules, failure handling, rebuild queue, moves,
  snapshot coordination and GC, over an abstract transport; unit tests
  per rule. _Requirements: 5.2, 6, 7.1, 7.5, 8_ (cloud)

### Phase B: one replica, end to end

- [x] 5. `ReplicaStore`: replica directory, `meta` header codec (fuzzed),
  data file with reflink detection, per-block CRC32C, chunk state,
  changed-chunk bitmap, intent ring, group commit, crash-injection tests
  over an in-memory file layer. _Requirements: 1.5, 5.4_ (cloud)
- [x] 6. hold server, single replica: TLS 1.3 sessions with
  `server_id`-bound certificates, `HELLO` authorization against the
  ReplicaConfig, epoch and generation fencing, READ/WRITE/FLUSH, `ro`
  enforcement, per-volume QoS and fair queueing; `ak-hold` binary with a
  helm sideband stub. _Requirements: 1.5, 4.3, 6.2, 6.4, 10.2, 13_ (cloud)
- [x] 7. `NetworkVolumeBackend` in oar-blk: session to the primary,
  CRC32C on writes and reads, QoS token buckets, request queue with
  deadlines, retry and `REDIRECT` handling across epochs, `await_route`
  beside `await_key`; tests against an in-process hold. _Requirements:
  1.1-1.3, 2.2, 6.6, 10.2_ (cloud)

### Phase C: fault tolerance

- [x] 8. Replication: `seq` ordering, `REPL_WRITE`/`REPL_ACK` to every
  in-sync member, overlap ordering, `commit_seq`, intent trimming, read
  hold-back behind unacknowledged overlapping writes, checksum repair
  from a peer. _Requirements: 1.5-1.6, 4.2, 5.1, 5.4_ (cloud)
- [x] 9. Deterministic simulation harness (`tests/hold_sim_test.cpp`):
  simulated clock, network and crashing disks around the real hold,
  initiator and master; per-block linearizability checker; seeded runs
  in ctest and a long nightly variant. _Requirements: 15.1_ (cloud)
- [x] 10. Failover: config application in hold, leases through helm's
  report path, demotion, member-loss and primary-loss handling, intent
  reconcile on promotion, `io_suspended` and `EnableVolumeIO`; all
  exercised by the simulation. _Requirements: 6_ (cloud)
- [x] 11. Resync and rebuild: dirty-region bitmaps, partial resync with
  returning members' intent extents, full sparse rebuild with `joining`
  members and region locks, pacing and priorities. _Requirements: 7_
  (cloud)

### Phase D: integration

- [x] 12. helm integration: forward `ReplicaConfig`/`VolumeOp` to hold
  and oar-blk, relay reports, lease acknowledgement path, `VolumeKey`
  opened with HPKE in the secure element (software SE first), network
  volume attach in the CommandRouter, enrollment of the SE public key
  and role certificates. _Requirements: 9.3, 12.2-12.3, 13.1_ (cloud)
- [x] 13. Cooperative detach for every volume kind: vendor virtio
  capability with `eject_requested`, release detection in
  `VirtioBlkFunction`, mailbox `DetachPolicy::wait`, `busy` reporting,
  forced detach after fencing; hull Requirement 7.2 amendment; the
  `guest/ak-guest-eject` helper with a udev rule and shellcheck.
  _Requirements: 3.3-3.6_ (cloud)
  Done since: `WITHDRAW_DETACH` withdraws a busy request (design
  "Detach blocked while mounted"); hull's `vm.remove-device` path landed
  with hull task 9.
  Not yet: the harbor run with a real guest (task 15).
- [x] 14. controller-interface and backplane spec updates: a
  management-fabric port on storage-capable data-plane slots, the storage
  VLAN and traffic classes (backplane), and EC2 mapping of
  Requirement 14 (`CreateVolume` types, `ModifyVolume`, snapshots,
  `CopyVolumes`, `EnableFastSnapshotRestores`, `EnableVolumeIO`, status
  checks, `busy`), replacing controller Requirement 6.2's server-local
  rule for network volumes. _Requirements: 13.5-13.6, 14_ (cloud, docs)
  Done: backplane Requirement 4.4-4.5 (per-slot storage port, 25 GbE
  floor) and Requirement 7 (control and storage VLANs, ACLs, DSCP/802.1p
  classes CS6, AF41, AF11, re-marking), design "Management fabric",
  task 6; controller-interface Requirement 2.4, 6.2 rewritten (network
  volumes do not pin an instance; local volumes do), Requirement 9 and
  design "Network volumes in EC2" (parameters, volume and attachment
  states, status checks, operations).
- [ ] 15. harbor: storage topology (two compute, three storage servers,
  storage VLAN on the management bridge, refused from helm
  addresses), `ak-volctl` test controller on `ak_hold_master`; boot
  a VM from a network volume, hot-plug several volumes into one VM, a
  mounted volume's detach stays `busy`, forced detach is fenced, stop and
  start on the other compute server. _Requirements: 2, 3, 9, 15.3_
  (tikhov)
- [ ] 16. harbor fault injection: kill the primary and a secondary under
  a write-verify workload, partition a compute server, rebuild, and
  check no acknowledged write is lost and only ciphertext is on every
  hold's media. _Requirements: 5, 6, 7, 15.3_ (tikhov)

### Phase E: movement and elasticity

- [ ] 17. Live moves: secondary move, planned primary handover with
  `demotion_confirmed`, drain of a storage server; simulation and harbor
  cases. _Requirements: 8.1-8.5_ (cloud, then tikhov)
  - [x] 17.1 Cloud half: holds run `delete_replica` (the controller
    resends it until the source has applied its removal); simulation
    cases for a primary handover, a secondary move, a two-server drain
    and a move while unattached, checking three replicas in sync
    throughout, no guest error, no operation as long as a second, and
    every left replica deleted. Fixes found on the way: a new primary
    asks for its lease at once (reads paused about 1 s after every
    handover), a never-written volume can be copied (its joining member
    never got in sync), and a primary that joined by copy alone numbers
    its writes above what the members hold (they acknowledged them
    unwritten, so replicas diverged).
  - [ ] 17.2 harbor cases (tikhov): waits for task 15.
- [ ] 18. Multi-attach: several attachments per config, `rw`/`ro` mix,
  per-server `VolumeKey`, harbor test with VMs on two servers writing
  disjoint and overlapping ranges. _Requirements: 4_ (cloud, then tikhov)
  - [x] 18.1 Cloud half: the master sends each attachment's key to its
    own server (`Transport::send_volume_key`, `key_allowed()`); a
    simulation of two read-write guests and one read-only guest on three
    compute servers, linearizable per block across guests, with the
    read-only guest's writes failing and one guest cut off from the
    controller and detached (its I/O then fails, the others see no
    error), alone and under crashes, cuts and a primary move.
  - [ ] 18.2 harbor test with VMs on two servers (tikhov): waits for
    task 15.
- [x] 19. Elastic volumes: online grow with virtio-blk config-change
  interrupt and parser bound update, QoS and class changes, replica-count
  changes. _Requirements: 10.3-10.4_ (cloud) As built: crash-safe
  `ReplicaStore::grow` (meta rebuilt aside and renamed in), hold grows on
  the resize epoch, `InitiatorCore` and `VirtioBlkFunction::grow`,
  `Master::set_class`; simulation cases under load and crashes.

### Phase F: snapshots and restore

- [x] 20. Image manifest version 2 (chunked, lineage, parent) in the
  manifest codec; extract `Fetcher`, `ChunkCache`, `S3ObjectStore` into a
  shared library; S3 `PUT`/`HEAD` with payload-hash SigV4.
  _Requirements: 11.3_ (cloud) — the manifest codec, `ObjectStore`,
  `Fetcher`, `ChunkCache` and the S3 client moved to `src/objstore/`
  (namespace `ak::objstore`, libraries `ak_objstore` and
  `ak_objstore_s3`, neither linking the virtio data path). Version 2 adds
  a 40-byte header tail (lineage ID, parent manifest name) and flag bit 1
  `chunked`; the flag is set exactly in version 2, which must be
  encrypted with a non-zero lineage (`ManifestError::bad_lineage`).
  `lineage_chunks_prefix`, `chunk_key` and `snapshot_manifest_key` spell
  the object keys, the lineage ID as 16 hex digits. A chunked image's
  `CachedImage` data key is its chunks prefix and the `Fetcher` reads
  each chunk as its own object, so restores (task 22) can reuse it as
  is. `ObjectStore` gains `head()` and `put()` (read-only stores answer
  `denied`); `S3ObjectStore` signs each PUT over its body's SHA-256
  (checked against AWS's documented PUT Object example) and holds HEAD
  and PUT answers to strict rules. oar-blk refuses a chunked manifest as
  an image volume.
- [x] 21. (Superseded: not built on hold. Clark decided on November 26,
  2026 that snapshots are built once, on khold: kythira
  `khold-block-service` tasks 27-28.) Snapshots: single-volume cut, multi-volume prepare/commit cut,
  `FICLONE` freeze, incremental upload, deletion with lineage
  mark-and-sweep GC; tests against the loopback S3 emulator and
  SeaweedFS. _Requirements: 11.1-11.3, 11.8-11.9_ (cloud)
- [x] 22. (Superseded: not built on hold, as task 21; kythira
  `khold-block-service` task 28 builds restores and clones.) Same-lineage restore and clones: hold-side on-demand and
  background hydration at a set rate, fast restore, `FICLONE` clones.
  _Requirements: 2.3, 11.4-11.6_ (cloud)
- [x] 23. Foreign-key restore: `HydratingBackend` in oar-blk for public
  images and re-keyed restores, `not_hydrated` and the `HYDRATE` write
  flag; local ↔ network conversion as a keyed copy. _Requirements: 8.6,
  11.7, 12.5_ (cloud)
  - [x] 23.1 Foreign-key restore. As built: hold sequences, logs and
    replicates a `WRITE` with the hydrate flag like any write (a
    `REPL_WRITE` keeps the flag), storing only blocks still unhydrated in
    its turn, so every replica orders it with the guest's writes; the
    intent ring flags hydrate writes so recovery re-marks a block that
    lost its checksum unhydrated (never one an ordinary write in the ring
    covers); a read-only attachment may hydrate. `InitiatorCore` sends
    hydrate writes and reports `not_hydrated` as
    `BackendError::not_hydrated`. `HydratingBackend` (oar-blk) hydrates
    the regions (image chunks) a read touches, under K_vol after K_img,
    and walks the volume from block 0 at the source's
    `hydrate_mib_per_s`, skipping regions a read finds whole (a later
    attachment resumes from the hold's bits alone); `BlkRole` puts it in
    front of the network backend when the config's source is an image.
  - [x] 23.2 Local ↔ network conversion as a keyed copy, and
    `hydrated_bytes` in `replica_status`. As built: every replica
    reports `total_bytes` and `hydrated_bytes` (the capacity less the
    blocks still unhydrated, counted at open and kept as bits change).
    Conversion copies between two existing detached volumes on the local
    volume's server: oar-blk's `VolumeCopier` (generic over
    `BlockBackend`, so khold can reuse it) rewraps each written block
    from the source's key to the target's and skips never-written ones,
    behind the `copy_volume` sideband op; mailbox `CONVERT_VOLUME`
    starts it once hull has checked the signature (helm unwraps the
    local key and opens the utility attachment's key), and helm reports
    `conversion_progress` until it ends. A restored network source is
    converted only once fully hydrated.
- [x] 24. Scrubbing: periodic full read and checksum verification per
  replica within 14 days, repair from peers, reporting.
  _Requirements: 5.5_ (cloud) As built: `scrub` VolumeOp run by
  `HoldServer::start_scrub` (paced walk; the primary repairs from a
  member, a secondary asks its primary), `Master` schedules every
  in-sync replica each 7 days; repair now works with leases on and
  mends bad blocks one by one; simulation case with latent errors.

## Outside this repository

- kythira EC2 module: volume catalog and the ported master; kythira KMS
  per-lineage keys and HPKE rewrap to helm public keys (Requirement 12).

## Deferred

- Integrity tags and rollback detection (design "Integrity").
- Reads from secondaries; NVMe/TCP front; SPDK `ReplicaStore`; io_uring
  group commit.
- SCSI/NVMe persistent reservations for multi-attach clusters.
- VM live migration handover (needs hull live migration).
- HDD-backed throughput classes (st1/sc1), snapshot archive tier, recycle
  bin, cross-region snapshot copy.
