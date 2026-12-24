# Implementation Plan — Network control at fleet scale

## Status: 11/18 tasks complete

Tasks are in priority order: take the first open one whose prerequisites
are done. "cloud" tasks build and test in a cloud container; "tikhov"
tasks need nested KVM (harbor); "kythira" tasks land in the kythira
repository, where `ec2-controller-scale` holds the controller half. Each
task updates the owning spec's text (controller-interface, oar-net,
helm-control-plane, vpc-security-groups, vpc-internet-gateways) and
`docs/vpc-gap-analysis.md` for what it changes.

Prerequisites: vpc-subnets-routing (done) before task 5; the
vpc-security-groups codec (its task 2) before task 5's SG records; the
vpc-internet-gateways edge role (its tasks up to the edge table) before
tasks 14-15. Phases A, B and C can run in parallel.

## Tasks

### Phase A: stable keys and certified peers

- [x] 1. Stable VTEP keys: `TunnelKeyring` derives each VTEP key from
  the secure element (`server_id`, slot, `key_epoch`), `key_epoch` kept
  in helm's state file, `rotate_vtep_key` link record (35) with a
  10-minute two-key grace in the role; tests that a helm restart keeps
  the key and a rotation keeps sessions until the grace ends.
  _Requirements: 1.1-1.4_ (cloud)
- [x] 2. `VtepCredential` and `CredentialRevocations` codecs
  (`src/proto/`), link records 30 and 31, vendor types 0x31 and 0x32,
  report kind 31 `credential_request`, signing vectors, fuzz targets,
  `ak-test-controller` issuing credentials and revocations.
  _Requirements: 2.1-2.4, 10.1_ (cloud)
- [x] 3. Certified handshake in `Tunnel`: the `credential` message (type
  0x10), `CredentialCache`, verification order, per-source and role rate
  limits, cookie handling after the exchange, idle peer reclaim, expiry
  and revocation teardown; a reference model test and
  `fuzz_tunnel_credential`; Linux interop unchanged for list peers.
  _Requirements: 3.1-3.4, 3.6, 3.7, 10.2_ (cloud)
- [x] 4. Coexistence: inventory `certified` flag (`tunnel_flags` bit 0),
  list peers looked up first, refusal counters; a network-namespace test
  (`tests/certified_netns.sh`) moving a live three-role VPC from
  `TunnelPeers` to certified peers and back.
  _Requirements: 3.5, 10.3_ (cloud)

### Phase B: VPC streams

- [x] 5. `VpcStream` codec: header, the 16 record types, strict
  ordering and size rules, link record 32, vendor type 0x30, vectors,
  `fuzz_vpc_stream` with re-encode. As built: helm forwards record 32 to
  every network role as vendor type 0x30 without keeping it; roles
  answered `unsupported` until task 6. Signing vector 92. _Requirements: 4.1, 5.1,
  5.3, 10.1_ (cloud)
- [x] 6. `StreamApplier` and persistent `VniState` tables: sequence,
  holds and gaps, `need_snapshot`, whole-delta validation and refusal,
  atomic publish to the data-plane thread; VSwitch, router, ARP/ND proxy
  and security groups read from `VniState`; `fuzz_stream_applier`
  against a naive full-rebuild applier. As built: CHAMP `PersistentMap`,
  reference counts so a delta is checked in its own size, derived
  VpcConfig and SG policy rebuilt only for touched record types (whole
  VNI, not per subnet), neighbour lookups straight from `VniState`, and
  a VNI fixed to its first mode (lifted by task 8). Role tests carry traffic and enforce groups over
  a stream VPC. _Requirements: 4.2, 5.2, 5.4_ (cloud)
- [x] 7. Reused VNIs and MACs: incarnation handling (wipe on newer,
  refuse older), MAC uniqueness per VNI including the gateway MAC;
  controller-interface Requirement 4 rewritten (VNI and MAC as reusable
  handles, VPC ID separate). As built: the first frame of a newer
  incarnation, delta or snapshot part, wipes the VNI (`Hooks::wipe`;
  the role clears its mapping, VpcConfig, security and group state) and
  the VNI waits for that incarnation's snapshot; older frames are
  `stale_incarnation`. `gateway_mac` refuses a NIC on the gateway MAC
  and settings moving the gateway onto a NIC's MAC. Per-VPC frames keep
  relying on the controller's VNI quarantine. _Requirements: 4.3-4.6_
  (cloud)
- [x] 8. Frames and streams side by side: per-VNI `frames`/`stream`
  mode, both switches, and a network-namespace test moving a live VPC
  each way. As built: the move to stream is one mapping snapshot (frame
  entries emptied, version kept); any per-VPC frame kind newer than its
  kept version moves the VNI back; after a move back only a stream
  snapshot past where it was left takes the VNI again.
  `tests/stream_netns.sh` (kernel-interop) moves three roles each way
  under ping. _Requirements: 5.6, 10.3_ (cloud)
- [x] 9. Budgets and `stream_status`: role-wide budgets replacing the
  per-frame caps for stream VNIs, refusals counted, report kind 30 and
  vendor type 0x34, helm polling and coalescing; inventory budget
  fields. As built: `NetRoleConfig::budgets` (1,048,576 NIC entries
  across frames and streams, 4,096 held deltas across VNIs) refuse a
  stream change or `MapUpdate` that would pass them, counted apart;
  OarLink 0x34 pages the role's reading like `nat_usage` (164 VNIs a
  page, every page repeats the role block); helm's
  `StreamStatusReporter` reads each network role every second and
  reports a reading only when it changed, paged at 4,096 VNIs; the
  inventory's VTEP entry carries `nic_budget` in the bytes after the
  tunnel flags. Lookup cache use stays 0 until task 13.
  _Requirements: 5.5, 9.1-9.3_ (cloud)

### Phase C: bulk frames over Ethernet

- [x] 10. Network role certificates: role kind `net` in `cert_request`,
  the role's control address as an IP SAN, `tls::RoleIdentity` reused.
  _Requirements: 6.1_ (cloud)
- [x] 11. `FrameNotice` codec (link record 33, vendor type 0x33) and
  OarLink scheduling classes in helm (control, status, bulk; one bulk
  chunk per turn); a test that a lease renewal never waits behind a
  131 KiB transfer. _Requirements: 6.2, 6.4_ (cloud)
- [x] 12. `BulkFetcher` (TLS 1.3 client, digest then signature, retries
  over endpoints, fallback to OarLink chunks) and a frame store in
  `ak-test-controller`. As built: `BulkWorker` off the data-plane
  thread, `NetRole` wiring and `--frame-store`, harbor's `FrameStore`
  with fault injection and `fuzz_frame_request`, and loopback mutual
  TLS tests (a transfer cut midway and retried, a corrupted body moved
  to the next store, wrong statuses and an untrusted store falling back,
  a verify refusal dropped). The namespace test moved to 12a, since no
  frame kind has a consumer and helm cannot resend a fallback until
  `stream_status` exists. _Requirements: 6.1, 6.2, 6.5_ (cloud)
- [x] 12a. Bulk fallback end to end: the role reports fallback notices
  and its bulk counters in `stream_status`, helm resends those frames
  in OarLink chunks, frames of 16 KiB or less always go by chunks; a
  network-namespace test moving from SMBus-only to the bulk channel and
  back, with the channel cut mid-transfer. Needs tasks 6 and 9.
  As built: helm never holds a noticed frame's bytes (link record 33
  carries only the notice), so the resend is the controller's, inline
  through helm's OarLink chunks as any frame: the role counts its
  channel down at the first fallback and reports it, with pending
  notices, bulk bytes, time and failed attempts, in `stream_status`;
  the controller then sends every frame inline and resends what the
  role's sequences show missing. A down channel takes no notices but
  a probe (the last fallen-back notice, every `probe_interval`, 60 s),
  and the notices still needed go to it once a probe succeeds. A
  vpc_stream notice is let go when its stream reaches its sequence by
  any path. `proto::max_inline_frame_size` (16 KiB) names the
  inline rule. `tests/bulk_netns.sh` (kernel-interop) runs one role
  with a frame store through SMBus only, bulk, a mid-transfer cut, a
  probe, and a store link cut, under ping.
  _Requirements: 6.3, 6.6, 10.3_ (cloud)

### Phase D: lookups

- [x] 13. Lookup VNIs: `MapEntry` codec and fuzz target, the lookup
  cache with delta invalidation, bounded per-destination queues,
  receiver-side lookups before `check_ingress`; tests with a frame store
  that delays, refuses and answers negatively. _Requirements: 7.1-7.4_
  (cloud)
  As built: the `LookupEntry` codec, vector 93 and fuzz target, the
  frame store's lookup paths and the role's `LookupWorker`; then
  `LookupCache` (`src/oar/net/lookup_cache.*`), the VSwitch's lookup
  miss hooks and the role's wiring (design "Lookups for very large
  VPCs").

### Phase E: edge groups

- [x] 14. `EdgeGroup` frame (link record 34, vendor type 0x35), hosts
  choosing edge roles from it, `edge_group_id` in `EdgeMapping`,
  per-group table slices; vpc-internet-gateways design updated (its
  "Edge groups" and "Sharding by public prefix" items).
  _Requirements: 8.1-8.3, 8.5_ (cloud)
- [x] 15. Forward and re-home modes between edge groups (`forward` edge
  entries, the `transit` Geneve option), and moving hosts and prefixes
  between groups; a network-namespace test from one edge group to two
  and back with flows running. _Requirements: 8.4, 8.6, 10.3_ (cloud)
  Gap found here, closed by task 20: a NAT gateway address shared by
  hosts in two groups. Its replies arrive at the group the pool is
  routed to, whose edges the other group's hosts refuse, and a `forward`
  entry covers a whole address rather than one host's port block.

### Phase F: scale and end to end

- [x] 16. Scale benchmarks: `stream_scale_bench` (1,048,576 NIC
  entries), `certified_peer_bench` (50,000 peers), an edge slice of 1 M
  entries over the bulk channel; results recorded in design
  "Benchmarks". _Requirements: 10.4_ (cloud)
  - As built: the edge slice is `edge_bench --bulk on` (it reuses the
    regional table); the bench drives the fetcher, decode, check and
    table directly (design "Benchmarks"). The edge role had no bulk
    channel then; task 19 added it.
- [ ] 17. Harbor: every migration of Requirement 10.3 on nested boards
  with traffic flowing. _Requirements: 10.5_ (tikhov, Clark's go)
- [ ] 18. Controller side: `ec2-controller-scale` produces credentials,
  revocations, streams, notices, lookups and edge groups; this task is
  done when that spec's matching tasks are. _Requirements: 2.1, 4.3,
  5.1, 7.1, 8.1_ (kythira)

### Follow-ups found while building

- [x] 19. The edge role's bulk channel: the channel's state moved from
  `NetRole` into a shared `BulkChannel`; `EdgeRole` takes
  `edge_mapping` notices (other kinds unsupported), enrolls as role
  kind edge (reported as `StorageRole::net`), answers `stream_status`
  with the role block, and applies fetched frames as inline ones; helm
  sends `edge_mapping` notices to edge roles only, polls their
  `stream_status`, and drops its edge replay once a frame goes by
  notice; ak-oar-net `--edge` takes the identity and `--frame-store`
  options. Tests in edge_role_test (fetch, checks, fall back and come
  back), edge_feed_test, helm_daemon_test and oar_protocol_test
  (design "Bulk channel", task 19). _Requirements: 6.1-6.6, 8.3_ (cloud)
- [x] 20. NAT gateways across edge groups: `forward_block` edge entries
  (kind 7: one NAT port block of an address, `id` the group serving its
  owner), `EdgeState::forward_block`, and the forwarder sending a reply
  for such a block to that group whole (transit option, never
  fragmented); codec, table model, fuzz targets and forwarder tests, and
  tests/edge_groups_netns.sh checking the moved host's NAT path in step
  2. The controller keeps a NAT gateway's hosts in one group only while
  an edge role is older than this task (design "Edge groups", task 20).
  _Requirements: 8.3, 8.4, 10.3_ (cloud)
