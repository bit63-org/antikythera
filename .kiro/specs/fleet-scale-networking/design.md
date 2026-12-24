# Design Document — Network control at fleet scale

## Overview

```
                     kythira EC2 controller (ec2-controller-scale)
       signs once per VPC change ──► VpcStream deltas / snapshots ──► frame store
       signs once per VTEP/day   ──► VtepCredential, revocation list      (fleet tier,
                                                                          content-addressed)
             │ controller link: credentials, notices, small frames          ▲
             ▼                                                              │ HTTPS GET by digest
           helm ── OarLink (SMBus): keys, commands, notices, small frames   │ (mTLS, dial-out only)
             │                                                              │
             ▼                                                              │
       network role ────────────── bulk channel (control address on the ───┘
         StreamApplier → per-VNI persistent tables → VSwitch, router, SGs
         Tunnel: list peers + certified peers (credential exchange, cache)
         lookups for `lookup` VNIs
```

Three ideas carry the spec:

1. **Prove identity in the handshake instead of distributing peer lists.**
   A VTEP's key is certified once a day by the controller; peers exchange
   credentials on first contact. Peer lists, and their 2,048 cap, become
   optional.
2. **Describe a VPC once, as a stream.** One signature per change, one
   small delta per change, applied atomically; snapshots only to start or
   recover.
3. **Move bytes on Ethernet, decisions on SMBus.** helm keeps the
   sideband for keys, commands and notices; the role pulls signed bulk
   frames itself.

## Decisions

- **Keep WireGuard's handshake and add a credential message beside it**,
  rather than replacing it with IKEv2 or a new Noise pattern. WireGuard's
  initiator must know the responder's static key before it can send an
  initiation, and the responder learns the initiator's key only from the
  initiation, so both sides need each other's key first. A credential
  exchange gives them that, signed, and leaves the four WireGuard message
  types and the Linux interop test untouched. The cost is one extra round
  trip on first contact with a peer, after which credentials are cached
  for their lifetime.
- **Credentials are compact controller-signed records, not X.509.** They
  are verified with the same Ed25519 controller keys as every other
  frame, fit in one packet (160 bytes), and need no ASN.1 parser in the
  data path. A cell scope in the record lets `fleet-cells` delegate
  signing per cell without a format change.
- **Authorization stays in the mapping.** A certified peer is only "a
  VTEP of this fleet". Whether it may send a frame for VNI V from NIC N
  is still `check_ingress` against the signed mapping's `owner_vtep`, so
  certification adds no authority. This is why a peer list is not needed
  for safety: it never was the authorization.
- **Streams reuse the edge table's container.** `vpc-internet-gateways`
  already defined snapshot parts, ordered deltas, holds and gaps for the
  edge table; VPC streams use the same rules with typed records, so the
  sequence logic is written and fuzzed once.
- **Persistent tables, not copies.** Applying a delta must look atomic
  to forwarding, but copying a 1 M-entry table per delta is too slow. Each
  VNI's tables are persistent (structure-sharing) maps; a delta builds a
  new root and the data-plane thread swaps one pointer between packet
  batches, as `MappingTable` swaps snapshots today.
- **Reused VNIs carry an incarnation.** Reuse is safe only if a role can
  never merge state from the VNI's previous VPC. The incarnation is in
  the signed bytes of every stream frame; a newer incarnation wipes the
  VNI's state first.

## Stable VTEP keys

`TunnelKeyring` derives each VTEP's private key instead of generating it:

```
seed = SE.derive("antikythera vtep key v1" | server_id u64 | slot u8 | key_epoch u32)
priv = X25519 clamp(seed[0..32])
```

The secure element (or software secure element) does the derivation from
its master key, as it already derives the transport key. `key_epoch`
starts at 1 and is raised only by a controller `rotate_vtep_key` op (a
small link record, below); helm keeps the epoch in its state file
(`key-epochs`, one `vtep-key-epoch SLOT EPOCH` line per rotated slot). An
epoch is 1 to 65,535 so it fits the credential's 16-bit field. During
a rotation the role holds both keys: new handshakes use the new key once
its credential is installed, sessions on the old key run until their
WireGuard rekey or the grace period (10 minutes) ends, whichever is
first. A re-provisioned server has a new master key and therefore new
keys at every epoch.

Built in task 1: `SecureElement::derive_vtep_key`, `KeyEpochs` and
`TunnelKeyring::rotate` in helm; the `rotate_vtep_key` record (35:
`server_id u64 | slot u8 | rsvd [3] | key_epoch u32`, unsigned like
`self_test`, since it carries no key and only moves an epoch forward);
the 40-byte `set_tunnel_key` (`private_key [32] | grace_s u32 | rsvd
u32`) rather than a new vendor type, so a role that predates it answers
`bad_request` and helm falls back to the plain key; and
`Tunnel::rotate_private_key` in the role. The role abandons its own
in-flight initiations at a rotation (their responses would be keyed to
the old static key) and answers initiations whose mac1 names the old key
until the grace ends, when every session made under the old key is
dropped (`retired_sessions`). Until task 3 installs credentials, new
handshakes use the new key at once.

## VTEP credentials

```
VtepCredential {              // controller -> helm -> network role, signed;
                              // src/proto/vtep_credential.hpp, 160 bytes LE
  0x00 magic 'AKVC' u32, 0x04 version u16 (1), 0x06 key_id u16,
  0x08 server_id u64, 0x10 cell_id u32 (0: no cells), 0x14 modes u8
  (bit 0 WireGuard, bit 1 PSP), 0x15 slot u8, 0x16 key_epoch u16,
  0x18 vtep [16], 0x28 public_key [32],
  0x48 not_before u64, 0x50 not_after u64 (Unix seconds),
  0x58 serial u64,            // per cell, increasing; revocations name it
  0x60 signature [64]         // Ed25519 over bytes 0x00-0x5F
}
CredentialRevocations {       // per cell, signed, full list (it is small)
  0x00 magic 'AKCR', version (1), key_id, 0x08 cell_id u32, rsvd u32,
  0x10 list_version u64 (from 1), 0x18 count u32 (<= 16,384), rsvd u32,
  0x20 entries x count { serial u64 | not_after u64 }, serials non-zero
  and strictly ascending,
  signature [64]              // Ed25519 over every byte before it
}
```

Both decoders are strict (truncation, trailing bytes, reserved bytes,
zero ids, unknown mode bits, an empty validity window and an
out-of-order list are refused) and verify nothing: the network role
verifies the signature under `key_id`. The list's cap is 16,384 entries,
not the first estimate of 65,536, so that a full list (262 KiB) fits one
controller link record; with 24-hour credentials that is 16,384
revocations a day per cell.

helm asks for a credential with a `credential_request` report (kind 31,
56 bytes: `slot u8 | rsvd [3] | key_epoch u32 (1-65535) | vtep [16] |
public_key [32]`). The VTEP is carried because the inventory maps VTEPs
to public keys but not slots to VTEPs, and the controller signs it into
the credential. helm asks when the role holds no credential for its
current public key (after its first keying, a helm restart, or a
rotation), when the held one has less than a third of its life left, and
again after `identity_retry` (10 minutes) if no answer came. The
controller answers with link record 30 (`vtep_credential`) and keeps the
cell's revocation list current with link record 31
(`credential_revocations`). helm keeps the newest credential per VTEP
(later `not_after`, then higher serial; one for another key replaces it)
and the highest `list_version` per cell, and forwards both unmodified to
the role (vendor types 0x31, exactly 160 bytes, and 0x32, chunked like a
map update); a role whose sideband reopens gets them again after its key.

The role's `CredentialStore` (`src/oar/net/credentials.hpp`) takes its
own credential only if it names this server and VTEP, carries the role's
current public key and verifies; it presents it only inside its
validity window (with the skew allowance), and stops presenting it once
the key rotates. It keeps each cell's newest list, and an entry revokes
its serial until the entry's `not_after` plus the skew. Task 3's
handshake verifies peers' credentials through the same store. An entry
leaves the list once its `not_after` has passed, so with 24-hour
credentials the list holds at most a day of revocations.

`ak-test-controller` issues both: the script verb `issue-credential
[LIFETIME_S [CELL]]` waits for helm's `credential_request`, signs a
credential for it with the controller key and sends record 30, and
`credential-revocations CELL VERSION [SERIAL,NOT_AFTER...]` signs and
sends record 31. Signing vectors 90 and 91 in `src/proto/test_vectors.hpp`
pin both encodings for kythira's controller.

## Certified handshake

Tunnel messages keep WireGuard's framing (`type u8 | reserved [3]`). One
type is added in the range WireGuard leaves unused:

```
credential (type 0x10): reserved [3] | flags u8 (bit 0: send me yours)
                        | reserved [3] | VtepCredential [160]   (168 bytes)
```

(`src/oar/net/wireguard.hpp`; the reserved bytes and the other flag bits
must be zero.)

```
initiator I                                   responder R
  no credential of R cached:
  credential{flags=1, cred_I}  ─────────────►  verify cred_I (rate limit,
                                               cache), names the outer source?
                               ◄─────────────  credential{flags=0, cred_R}
  verify cred_R, names R's address?
  handshake initiation (WireGuard) ─────────►  decrypt static key; cached
                                               credential for that key, valid,
                                               not revoked, address matches?
                               ◄─────────────  handshake response
  transport data ...
```

- **Verification** checks magic, version, key ID among the controller
  keys, signature, the validity window against the role's clock with a
  configured skew allowance (default 5 minutes), the revocation list, and
  that `vtep` equals the outer source address the message came from.
  Results go into a `CredentialCache` keyed by public key (65,536
  entries, LRU), so a credential is verified once per cache lifetime.
- **Cost bounds.** Unknown-credential verifies are rate limited per
  source address (default 16/s) and per role (default 2,000/s, about a
  tenth of a core); past the role limit, credentials from sources with no
  existing session are dropped and counted (`credential_rate_limited`). At
  most `max_sources` (4,096) sources are tracked; a flood of new sources
  finds the table full. Replies are one per source per
  `initiation_interval`, so a credential cannot be reflected faster than
  the role answers handshakes. Handshake initiations keep mac1, which now
  applies after the credential exchange since the initiator knows R's key.
  The Tunnel never implemented WireGuard's cookie replies (oar-net design
  "Tunnel"); certification does not change that.
- **Peer state** (`Tunnel` peer record, sessions, counters) is created at
  the first accepted handshake (on the initiator, when R's credential
  verifies) and reclaimed 5 minutes after its last session expires, so
  memory follows active peers; the cached credential outlives it, so a
  reclaimed peer comes back without a new exchange.
- **Recovery.** The Tunnel keeps Linux's new-handshake timer: sending for
  `keepalive_timeout + rekey_timeout` (15 s) with nothing authenticated
  back starts a handshake, and a certified peer's handshake retry
  re-sends the credential with "send me yours". An end that dropped the
  peer (revocation, expiry, reclaim, restart) is so recovered from as
  soon as the peer is certifiable again.
- **Rotation.** Once a role holds a credential for a new key of its own,
  its next tick sends it to every certified peer with a session; they
  replace the key and handshake again (a peer record holds one key, so
  the old sessions go there, while the rotating role keeps answering
  under its old key for the grace).
- **Coexistence.** `TunnelPeerSet` and `set_tunnel_peer` peers are looked
  up first; a key found there is accepted without a credential, as today.
  A key with neither a list entry nor a valid credential is refused
  (`handshake_drop_uncertified`). The inventory VTEP entry gains a
  `tunnel_flags` byte at offset 17, the first of its former reserved
  bytes, with bit 0 `certified` (`tunnel_flag_certified`). It is a flag
  rather than a third mode bit because it says what helm holds, not what
  the data plane can speak. helm sets it while the role has accepted a
  credential for the VTEP's current public key that has not expired; a
  rotation clears it until the new key's credential arrives. The decoder
  refuses unknown flag bits and `certified` without a public key. The
  controller moves a VNI's VTEPs off `TunnelPeers` only when all of them
  set it, and back by sending `TunnelPeers` again: an empty list leaves
  every peer to credentials, and a list naming a certified peer turns it
  into a list peer with its sessions kept, so moving back loses nothing.
  `tests/certified_netns.sh` moves a live three-role VPC across, one
  VTEP at a time under ping, and back.
- **Expiry and revocation.** On credential expiry or revocation the role
  drops the peer's sessions and cache entry (checked on every tick, at
  least once a second); the peer must present a new credential. Within
  `credential_refresh` (1 hour) of a peer's expiry a role with a session
  asks it for its current credential; a renewal with the same key keeps
  sessions.

PSP, when it comes, uses the same credential: the receiver derives a
per-SPI key from a device key, and the credential exchange is where the
sender learns the SPI and derived key over the authenticated session.

## VPC streams

```
VpcStream {                   // controller -> frame store / helm -> role, signed;
                              // src/proto/vpc_stream.hpp, LE
  0x00 magic 'AKVS' u32, 0x04 version u16 (1), 0x06 key_id u16,
  0x08 vpc_id u64, 0x10 vni u32, 0x14 incarnation u32,
  0x18 cell_scope u32 (0: every cell), 0x1C kind u8 (1 snapshot part, 2 delta),
  0x1D flags u8 (bit 0: lookup VNI), 0x1E part u16, 0x20 part_count u16,
  0x22 reserved [6], 0x28 snapshot_id u64, 0x30 from_sequence u64,
  0x38 to_sequence u64, 0x40 record_count u32, 0x44 records_len u32,
  0x48 records: { type u8 | op u8 (1 put, 2 remove) | len u16 | body [len] }
  signature [64]              // Ed25519 over every byte before it
}
```

Sequence rules are the edge table's: a snapshot is `part_count` parts
with one non-zero `snapshot_id`, consistent at `to_sequence`; a delta
covers `from_sequence ..= to_sequence`. A part is at most 491,624 bytes
(`proto::max_record_payload`), so a 4,096-part snapshot holds well over a
million NICs.

| Type | Record | Key | Body (bytes) |
|---|---|---|---|
| 1 | NIC binding | nic_id | nic_id, mac, flags, subnet_id, owner_vtep (40) |
| 2 | IPv4 address | address | address, nic_id (12) |
| 3 | IPv6 address | address | address, nic_id (24) |
| 4 | VPC settings | — | gateway MAC, blocks, DNS, domain, lease (VpcConfig v3 header fields) |
| 5 | subnet | subnet_id | as VpcConfig v3 subnet |
| 6 | route table | table_id | table header |
| 7 | route | table, prefix | as VpcConfig v3 route (incl. `igw`/`eigw`/NAT kinds) |
| 8 | gateway | gateway_id | as VpcConfig v3 gateway |
| 9 | NAT port block | gateway, server_id, port | owner server and first port |
| 10 | security group | group_id | group header |
| 11 | SG rule | group, direction, rule bytes | as SecurityPolicy rule |
| 12 | membership | nic_id | up to 16 group IDs |
| 13 | tracking setting | nic_id | as SecurityPolicy tracking entry |
| 14 | group policy | subnet_id | as GroupPolicy v2 entry |
| 15 | group member list | family, group | VTEP list |
| 16 | lookup interest | nic_id | marks a NIC the role must hold in a `lookup` VNI |

Records in a snapshot part are in ascending (type, key) order; records in
a delta are in change order. A remove carries only the key.

As built (task 5, `src/proto/vpc_stream.hpp`, whose header comment gives
every body byte by byte):
- **Keys are prefixes.** Each body starts with its key, so a remove is the
  put body's first `stream_key_size(type)` bytes, and snapshots sort by
  that key with integers compared as values and addresses as bytes. A
  route therefore carries its table (`table u16 | family | length |
  prefix [16] | kind | target`), a membership its count after the NIC,
  and a group member list its VTEP count after the group. An SG rule's
  key is the whole 48-byte record, so a changed rule is a remove and a
  put.
- **Bodies follow the frames they replace, by spec rather than by codec.**
  VpcConfig version 3 and SecurityPolicy are not built yet, so types 4
  to 13 are checked against their specs' field rules here (gateway and
  NAT kinds, the 0..62 port blocks, the SG rule's protocol, port and
  ICMP rules, tracking ranges); when those codecs land they should share
  these checks rather than restate them. A gateway record holds its NAT
  addresses but not its blocks: each block is a type 9 record keyed by
  gateway, address index and block, with the owning server as its value,
  so a block moves between servers as one put.
- **Type 4 is never removed**, and is not keyed: a VPC always has one set
  of settings.
- **Size.** The largest frame is the largest MapUpdate, 491,624 bytes
  (`proto::max_record_payload`), not 295,032 as first written above: the
  guest-address lists grew MapUpdate after this design was drafted. The
  link limit does not grow.
- **The codec checks each record alone.** Cross-record rules (an address
  naming a missing NIC, MAC uniqueness, a route to an unknown table, a
  NAT block naming an address index the gateway lacks, budgets) belong
  to the StreamApplier (task 6).
- **Transport.** Link record 32 names no server: the controller signs a
  frame once per VPC change and every server hosting the VPC gets the
  same bytes. helm forwards each frame unmodified to every network role
  as OarLink vendor type 0x30 (chunked, in arrival order behind earlier
  frames of the type) and keeps none: a role that misses one finds the
  gap and asks for a snapshot through `stream_status` (task 9). Until
  task 6 a role answers `unsupported`, which helm counts
  (`vpc_streams_refused`).
- Signing vector 92 in `src/proto/test_vectors.hpp` is a four-record
  delta for kythira's controller; `fuzz_vpc_stream` checks that anything
  accepted re-encodes to its input.

`StreamApplier` (`src/oar/net/stream_applier.*`) owns, per VNI, the
incarnation, the applied sequence, at most 64 held deltas and a timer.
On a gap held for 5 s it raises `need_snapshot` in `stream_status`; the
controller (or helm, holding the newest snapshot) re-sends one. Applying
a delta validates every record against the post-delta state (an address
naming a missing NIC, two NICs with one MAC, a route to an unknown table,
a budget exceeded) and refuses the whole delta if any fails, leaving the
VNI at its old sequence with `stream_refused` counted: the controller has
a bug, and half-applying would be worse.

### Persistent tables

`VniState` holds HAMT-style persistent maps (32-way, path copying) for
NIC bindings, addresses and memberships, and compiles route tables and
rules per subnet as today. A delta of k records copies O(k log n) nodes;
the new `VniState` root is published to the data-plane thread through the
existing snapshot pointer. Route tries and rule buckets are rebuilt only
for the subnets a delta touches.

As built (task 6):
- **`PersistentMap`** (`src/oar/net/persistent_map.hpp`) is a CHAMP
  trie: 32-way nodes with separate data and child bitmaps, path copying
  on every `set` and `erase`, collision nodes once the 64 hash bits run
  out, and `erase` pulling a lone entry back up so equal contents have
  equal shapes. Copying a map copies one pointer.
- **`VniState`** (`src/oar/net/vni_state.*`) keeps NIC bindings, a MAC
  index, IPv4 and IPv6 owners, each NIC's own addresses, memberships and
  per-VTEP NIC counts in their own maps, every other record type as
  bytes keyed by its key, and a reference count per referent (NIC,
  subnet, route table, gateway, group). `apply` changes the maps and
  records what it touched; `check` then validates only the touched keys
  (what they name exists; nothing removed is still named; one NIC per
  MAC; settings present; the VpcConfig the
  records describe passes `check_vpc_config`), so a delta costs its own
  size, not the VNI's. Refusals have reasons (`StreamRefusal`) and each
  is counted.
- **The applier works on a copy.** A delta is applied to a copy of the
  current `VniState`, checked, offered to the role's own checks (a NIC
  bound in another VNI; memberships naming groups the SecurityEngine
  lacks), and only then published; a refused delta leaves the old state
  and sequence. Sequence rules mirror the edge table: replays are
  dropped, out-of-order deltas held (at most 64, oldest dropped), deltas
  before the first snapshot held, other incarnations dropped (task 7
  made newer ones wipe, below), and a gap held 5 s marks the VNI
  `need_snapshot` for `stream_status` (task 9).
- **Derived frames are rebuilt only for the types a delta touches.**
  The VSwitch's per-VNI `VpcConfig` (subnets, route tables, gateways,
  this server's NAT blocks) is rebuilt from `VniState` only when types 4
  to 9 change, and the `SecurityPolicy`, group policies and member lists
  only when theirs do. The rebuild is of the whole VNI's config, not per
  subnet: a route trie per subnet is a later optimisation if task 16's
  benchmark shows config deltas dominate.
- **Neighbour lookups read `VniState` directly.** `MappingTable`
  snapshots hold stream VNIs beside frame VNIs (NIC bindings in one
  fleet-wide persistent map so a NIC ID stays unique across VNIs); ARP,
  ND, DHCP and owner lookups for a stream VNI ask the `VniState`, and
  check subnet containment at lookup time, so an address change never
  rebuilds anything. The SecurityEngine takes memberships from a
  `MemberSource`, which a stream VNI's `VniState` is.
- As first built a VNI kept its first mode; task 8 made it switch
  (below).
- `over_budget` is reserved for task 9.
- `fuzz_stream_applier` drives scripts over a small key space and
  compares every accept, refuse, record and lookup with a naive applier
  that checks the whole state from scratch after each delta.

### Snapshot frames and streams side by side

A VNI is in one of two modes in the role: `frames` (today's
`MapUpdate`, `VpcConfig`, `SecurityPolicy`, `GroupPolicy`,
`GroupMembers`) or `stream`. The first complete stream snapshot moves it
to `stream` and discards frame state; a snapshot frame whose version is
higher than the last applied frame version moves it back. The controller
chooses per VNI, so a fleet moves VPC by VPC and can move back.

As built (task 8):
- **To stream.** Stream frames are accepted for a frame VNI. The first
  published state (a complete snapshot that passes every check) moves
  the VNI: `MappingTable::publish_stream` empties the VNI's MapUpdate
  entries in the same mapping snapshot that adds the stream's NICs
  (keeping the MapUpdate version), so no packet sees both or neither;
  the whole change then replaces the VpcConfig, security policy and
  members, and group policies and lists in the VSwitch, and the frames'
  neighbour tables are dropped. Counted as `vnis_to_stream`.
- **Back to frames.** Every frame kind's applied version is kept while
  the VNI is a stream. A MapUpdate, VpcConfig, SecurityPolicy,
  GroupPolicy or GroupMembers for a stream VNI with a version above its
  kind's wipes and forgets the stream state, then applies as on a frame
  VNI (`vnis_to_frames`); the controller re-sends every kind at higher
  versions, and the VNI serves only what has arrived until it has. A
  frame at or below its kind's version is refused
  (`frame_for_stream_vni`), so a late frame cannot flip the VNI.
- **No flapping on late stream frames.** The role remembers where it
  left the stream (incarnation, sequence). Until a stream snapshot past
  that point (or a newer incarnation) arrives, older snapshots and every
  delta are refused (`stream_stale_for_frames`): deltas could not apply
  before a snapshot anyway, and held ones would raise `need_snapshot`
  for a VNI the controller now serves with frames.
- `tests/stream_netns.sh` runs three roles with guests, moves the VPC
  to its stream one role at a time under ping (so for a while roles
  disagree on the mode), back to frames, and to the stream again, with
  no loss beyond noise. `vpc_netns_role` gained `stream`, `frames` and
  `mode` control verbs; kernel-interop runs it.

### Reused VNIs and MACs

- VPC ID and VNI are separate fields everywhere a stream frame names a
  VPC. `InstanceMetadata` already carries `vpc_id` as a string; nothing
  else changes.
- A stream frame with incarnation greater than the held one wipes the
  VNI (NICs detached from it are already gone: the controller frees a VNI
  only after every server reported not holding it) and starts over.
- MACs are checked unique per VNI in `StreamApplier`. `VSwitch` was
  already per VNI, so nothing in forwarding assumed region-wide MACs. The
  gateway MAC is a VPC settings field and must differ from every NIC MAC
  in the VNI.

As built (task 7):
- The applier keeps the highest incarnation it has seen per VNI. The
  first frame of a newer one, a delta as much as a snapshot part, wipes
  the VNI: its published state goes through `Hooks::wipe` (the role
  removes the VNI's stream NICs from the mapping snapshot and clears
  its VpcConfig, security members and policy, group policies and member
  lists), and any snapshot being collected and every held delta go
  with it. The VNI then serves nothing until that incarnation's
  snapshot, which is what the controller's quarantine already promises.
  A frame of an older incarnation is refused as `stale_incarnation`
  and changes nothing. Counters: `wipes`, `stale_incarnations`, and the
  role's `stream_wipes`.
- `VniState::check` refuses `gateway_mac` both ways: a NIC binding on
  the settings' gateway MAC, and settings whose gateway MAC a NIC
  holds. A delta may free the MAC and move the gateway onto it at once.
- Per-VPC frames (MapUpdate and the rest) carry no incarnation; they
  rely on the quarantine as before. controller-interface Requirement 4
  now says so, with VPC IDs never reused and VNIs and MACs reusable.

## Bulk channel

```
FrameNotice {                 // controller link record 33 / vendor type 0x33
  kind u8 (1 vpc_stream, 2 edge_mapping, 3 security_policy, ...)
  rsvd [3] | vni_or_scope u32 | sequence_or_version u64
  size u32 | rsvd u32 | sha256 [32]
}
```

- **Address.** The network role gets a control address on its underlay
  port (from the role's configuration, like the VTEP address) and
  marks bulk traffic CS6. It dials only frame-store addresses helm passes
  it with the notice batch; it listens on nothing for this.
- **Identity.** The role enrolls for a role certificate with the existing
  `cert_request` flow: `StorageRole::net` = 4 in the report, `Role::net`
  in the OarLink answer (`oar::enrolls()` now covers it), naming its
  server (URI SAN) and control address (IP SAN), common name `oar-net`.
  `tls::RoleIdentity` and `helm::RoleEnrollment` are reused unchanged,
  as a TLS client. ak-oar-net takes `--control-addr` with
  `--role-ca/--role-cert/--role-key`, all or none; without them it
  answers `cert_request` unsupported and stays on OarLink chunks. The
  controller signs the control address from the server's configuration,
  as it does the VTEP, never from the request alone.
- **Fetch.** `BulkFetcher` (`src/oar/net/bulk_fetch.*`) runs HTTP/1.1 over
  TLS 1.3 (`ak::tls`), `GET /v1/frames/<sha256-hex>`, response body
  exactly `size` bytes, digest checked before decode, then the frame's
  own decoder and signature check. Retries with backoff across the
  listed endpoints; after a configured failure count it asks helm to
  fall back to OarLink chunks for that notice.
  As built (task 12): `BulkFetcher` takes the frame stores, the attempt
  count before fallback (4), a per-attempt deadline (10 s) and backoff
  (100 ms doubling to 2 s); each attempt goes to the next store in turn,
  and each notice starts on the store after the last one tried. An
  attempt fails on no connection, a refused handshake, a deadline, a
  store that hangs up mid-body, a status other than 200, a head the S3
  client's strict parser (`objstore/http_response.hpp`, now its own
  `ak_http_response` library) refuses, a Content-Length other than the
  notice's size, or a body whose digest is not the notice's; each
  reason is counted. A frame whose digest matches but which the per-kind
  `verify` refuses is dropped at once and counted, since every store
  would serve the same bytes. `BulkWorker` runs the fetcher on its own
  thread and signals finished results on an eventfd the role's poll
  loop watches, so the data plane never waits on the network; a backoff
  wait ends at once when the role stops. `NetRole` starts the channel
  once it has both the configuration (ak-oar-net `--frame-store
  HOST:PORT`, repeatable, which needs the identity options) and a role
  certificate, gives a renewed certificate to the next connection, hands
  notices to the worker (and any that waited for the channel), keeps
  fetched frames (up to 1,024) for the stream applier, and keeps
  notices the fetcher gave up on with those that arrived while the
  channel was down, for OarLink delivery. Reporting those to helm, and
  helm's chunked resend, come with `stream_status` (task 12a); until
  then the role holds them. No frame kind has a decoder yet, so
  `verify` is empty and tasks 5, 15 and the security-group spec fill it
  in per kind.
  As built (task 12a): helm has only the notice, never the frame, so a
  fallback is answered by the controller: the role counts its channel
  down at the first notice that falls back, `stream_status` says so
  (bulk flag clear, `pending_notices`, and `bulk_bytes`,
  `bulk_fetch_ms` and `bulk_failures` beside the fallback count), and
  the controller sends every frame inline from then on and resends what
  the role's per-VNI sequences show missing; those reach the role in
  OarLink chunks like any frame. A down channel is handed no notices
  except a probe: the last notice that fell back, fetched again every
  `BulkFetchConfig::probe_interval` (60 s). When a fetch succeeds the
  channel counts up again and the notices still pending go to it. A
  pending vpc_stream notice is let go once its VNI's stream reaches the
  notice's sequence by any path (`notices_superseded`); other kinds wait
  for their consumers. Frames up to `proto::max_inline_frame_size` (16
  KiB) always go inline: that is the controller's rule, and the tests'
  controllers follow it. harbor's `FrameStore` (`src/harbor/frame_store.*`,
  `fuzz_frame_request`) is the test store: `ak-test-controller
  --frame-store HOST:PORT [--store-ca PEM]` serves it, and a script's
  `frame-notice KIND SCOPE SEQUENCE FILE` puts the file there and
  announces it; faults cut a body, flip a byte, answer another status
  or drop a connection for the next N requests.
  As built (task 19): the edge role has the same channel. The channel's
  state (configuration, certificate, worker, pending notices, up or
  down, probes, unconsumed frames) moved out of `NetRole` into
  `BulkChannel` (`src/oar/net/bulk_channel.*`), which both roles hold;
  its counters are a base of each role's counters, so they keep their
  names. The owner gives it three hooks: deliver a fetched frame (the
  host role applies `vpc_stream` frames and keeps the rest for
  `take_fetched()`; the edge role takes every `edge_mapping` frame
  through `edge_mapping()`, exactly as one sent inline, signature and
  group checks included), say whether a pending notice arrived another
  way (the edge role: its table has accepted the notice's sequence,
  which for `edge_mapping` is the frame's `to_sequence`), and run when a
  worker it made starts (the host role's lookup worker). The edge role's
  default `verify`, on the worker's thread, only decodes the frame and
  checks it names this server. ak-oar-net `--edge` takes the identity
  and `--frame-store` options as a host role does, and the edge role
  enrolls as role kind edge, which helm reports to the controller as
  `StorageRole::net` (the same `oar-net` certificate profile, so the
  controller needs no new role). It answers `stream_status` with the
  role block only (no VNIs: it holds no VPC streams): bulk flag, pending
  notices, fallbacks, bytes, fetch time and failures, certified peers
  and credentials, and the edge_mapping frames it refused. helm polls
  and reports it for edge slots as for network ones, sends
  `edge_mapping` notices to its edge roles only and every other kind to
  its network roles only, and refuses a notice of another kind at the
  edge role (`unsupported`). A noticed edge frame never passes through
  helm, so `EdgeFeed::on_notice` drops the snapshot and deltas helm kept
  for restarted roles and keeps no delta until an inline snapshot at or
  past the notice's sequence arrives; a role restarted meanwhile gets no
  replay, reports its new epoch with no snapshot in `edge_applied`, and
  the controller sends it a snapshot. `need_snapshot` is cleared too,
  since it asks for a snapshot helm could keep. The controller rules
  for edge frames are the host role's: a frame over
  `proto::max_inline_frame_size` goes by notice while the role's
  `stream_status` shows the channel up, and inline otherwise.
- **Notice format.** `src/proto/frame_notice.hpp`. Kinds 1 `vpc_stream`
  (the scope is a VNI, 1 to 2^24-1), 2 `edge_mapping`, 3
  `security_policy` (the scope is the kind's own). The sequence or
  version is never 0, and the size is 1 byte to `max_notice_frame_size`
  (64 MiB, room for a full stream snapshot). The decoder is strict:
  reserved bytes, unknown kinds, a zero or oversized size, and trailing
  bytes are all refused. Link record 33 puts `server_id u64` ahead of
  the 56-byte notice. The struct above has no server ID, but every
  other per-server record names its server, so a record routed to the
  wrong session is refused the same way. helm strips it and sends the
  notice to every network role as one OarLink message, not kept for
  replay: a role that missed one asks for a snapshot through
  `stream_status`. The role keeps up to 1,024 pending notices (the
  oldest goes first) for the fetcher in task 12. Frame-store addresses
  are the fetcher's configuration (task 12), not part of the notice.
- **OarLink scheduling.** helm's per-link queue gets three classes:
  control (keys, commands, credentials, revocations, lease traffic,
  notices), status polls, and bulk chunks. A bulk transfer sends one
  chunk per turn and always lets a waiting control message go first, so
  one 128 KiB frame never holds a lease renewal for seconds. Frames above
  16 KiB go by notice whenever the role reports the bulk channel up.
  As built (task 11): the classes are the order of a `run_once` pass
  rather than three queues. The inbox is control and goes out first;
  status polls come next; then `OarLink::pump_bulk` sends one chunk per
  link. A frame is bulk when it takes more than one chunk. A
  single-chunk frame goes at once, except behind a queued transfer of
  its own type, so a role sees each type in order. The role's endpoint
  keeps a multi-chunk transfer across single-chunk frames of any type.
  Replays to a reopened sideband stay synchronous, so a restarted role
  holds its VPC configs, metadata, layouts and revocation lists before
  the router prepares a NIC on it.

## Lookups for very large VPCs

A VNI flagged `lookup` holds its local NICs, the NICs named by
`lookup interest` records (the controller's choice: same subnet, SG
peers, recent talkers), and the VPC settings, subnets, routes and SG
rules (small). For any other destination the role asks the frame store:

```
GET /v1/lookup/<vni>/<incarnation>/<ipv4|ipv6|mac>/<address>
MapEntry {                    // signed record, src/proto/map_entry.hpp
  magic 'AKME', version (1), key_id, vni u32, incarnation u32,
  sequence u64,               // stream sequence it is current at
  not_after u64,              // cache bound (default now + 60 s)
  binding (record type 1 body) | addresses (types 2, 3) | membership (type 12)
  signature [64]
}
```

A negative answer is a signed `MapEntry` with no binding. Cached entries
are dropped when a delta removes or changes their NIC (deltas still
carry every NIC change of the VNI, which costs one small record per
change, so invalidation is exact). Unknown destinations queue up to 4
packets per destination and 1,024 per role for at most 100 ms, then drop
(`lookup_queue_drop`). The receiving VTEP looks up the source NIC the
same way before `check_ingress` and `rx_drop_route_mismatch` checks, so
receive never trusts what it cannot verify.

As built (task 13, first part): the record is `proto::LookupEntry` in
`src/proto/lookup_entry.hpp`, renamed because `proto::MapEntry` is
already MapUpdate's entry; its magic stays 'AKME'. The header adds the
query (`query_kind` 1 ipv4, 2 ipv6, 3 mac, 4 nic and a 16-byte
address) so a negative answer says what it is negative for, and a nic
kind, which the receiving VTEP needs: it knows the source NIC's ID from
the Geneve option before it knows anything else. Records reuse the
VpcStream record encoding, puts only: one NIC binding first, then its
IPv4 and IPv6 addresses (each strictly ascending, at most 32 a family),
then at most one membership, every one naming the NIC, and the answer
must answer the query. Signing vector 93 pins it. The path spells the
VNI and incarnation in decimal, the kind by name and the address in
lowercase hex (the wire bytes; a NIC ID as its 16-digit value), one
spelling per question (`proto::lookup_path`, `parse_lookup_path`).
harbor's `FrameStore` answers lookup paths with entries a test puts
(`put_lookup`), 404 otherwise, and gains a `delay` fault;
`fuzz_frame_request` covers both request kinds and `fuzz_lookup_entry`
the record. The role side's `LookupWorker`
(`src/oar/net/lookup_client.*`) runs on its own thread, apart from the
bulk worker so a lookup never waits behind a large transfer, asks the
next store in turn up to `attempts` (2) stores with a 500 ms deadline
each, queues a request once however often it is asked, and hands back
the raw answer for the role to decode and verify.

As built (task 13, second part): the role checks an answer's signature
with the controller's keys, and that it answers the question asked (its
VNI, incarnation and query), before `LookupCache`
(`src/oar/net/lookup_cache.*`) takes it. A lookup VNI with cached
answers is published as its stream state with each answer's records
applied on top, so the VSwitch's owner, MAC and neighbour lookups and
the security engine's member groups read one `VniState`, as for any
stream VNI. The view is kept incrementally: an answer is applied to a
copy of the published view, an expired or invalidated one removed from
a copy, and a stream delta's records (which `StreamChange` now carries)
applied to a copy too, so a delta costs what it touches rather than the
cache's size; only a view that then fails its checks (a delta gave a
stream NIC a cached NIC's MAC, say) is rebuilt from the stream state,
dropping each answer that no longer fits. The stream is the authority:
an answer for a NIC the stream holds is not cached, and one whose
addresses or MAC another NIC of the view holds is refused.

Freshness is exact by key. An answer at the role's sequence or later is
taken; an older one only if no delta applied since touched any of its
keys (its NIC's binding, addresses or membership), which a log of the
last 256 deltas' keys answers, and past that log it is stale. A delta
touching a cached key drops that answer, a snapshot drops every answer
of its VNI, and an answer lives until its `not_after` or 60 s, whichever
is first (`not_after` is Unix milliseconds: `NetRoleConfig::wall_ms`).
A negative answer is kept for 5 s at most and dropped by any delta to
bindings, addresses or memberships, which says nothing more precise
about what a negative answer depends on. The cache's budget (65,536
answers, `NetRoleConfig::lookups`, reported as the lookup cache in
`stream_status`) is apart from the NIC budget; past it the answer
closest to expiry goes.

The VSwitch hands a lookup VNI's misses to the role instead of their
drops: a unicast MAC no NIC holds (asked as mac), an ARP or NS for an
address inside the sender's subnet that no NIC owns (ipv4, ipv6), a
routed destination no NIC owns (ipv4, ipv6) and a NIC route's target it
does not map (nic), and on receive a source NIC it does not map (nic),
before `check_ingress`, so receive judges only mappings it verified. The
role holds the packet (4 per destination, 1,024 per role, 100 ms,
`lookup_queue_drop` past any), asks the `LookupWorker` once per
destination, and once the answer is in puts the waiting packets back
through the VSwitch; a packet that still misses then, or meets a cached
negative answer, ends at the drop its miss would have reached. Nothing
is flooded. `start_bulk` makes the lookup worker on the bulk channel's
stores and certificate, on its own connection. The role counts each
outcome (`RoleCounters::lookups_*`, the cache's counters and the
VSwitch's `tx_lookup_held` and `rx_lookup_held`).

## Edge groups

```
EdgeGroup {                   // controller link record 34, per cell, signed
  magic 'AKEG', version (1), key_id, cell_id u32, group_id u32,
  group_version u64, role_count u16 (<= 1024), prefix_count u16 (<= 4096),
  roles: role_count x { vtep [16] | flags u8 | rsvd [7] }
  prefixes: prefix_count x { family u8 | length u8 | rsvd [6] | prefix [16] }
  signature [64]
}
```

- Hosts receive their group's `EdgeGroup` and pick an edge role per flow
  by rendezvous hashing among the listed roles their tunnel reports up,
  replacing the `edge` flag in `TunnelPeers` v2.
- `EdgeMapping` (vpc-internet-gateways) gains `edge_group_id` in its
  signed header's reserved bytes, and the controller builds one table
  slice per group: addresses and gateways in the group's prefixes, NAT
  blocks of the group's hosts, and `forward` entries (kind 6: public
  address → owning group) for addresses whose instance is served
  elsewhere, and `forward_block` entries (kind 7, task 20: a NAT
  gateway address's port block → the group serving its owner) for the
  blocks of a shared NAT address held by another group's hosts.
- **Forward mode**: an edge role receiving inbound traffic for a
  `forward` address wraps the packet (VNI 0, a Geneve option `transit`
  carrying the public destination) to an edge role of the owning group,
  chosen by rendezvous; that role translates and delivers. Outbound
  traffic from the instance leaves through its own group, so the path is
  asymmetric, which a stateless edge allows.
- **Re-home mode** (routed pools with an upstream that takes host routes):
  the controller moves the address's slice entry to the new group and
  the operator's routing announces the /32 there. Static routing gets
  forward mode only.
- Moving hosts or prefixes between groups is an edge-table change like
  any other: put in the new group, wait for `edge_applied`, update the
  hosts' `EdgeGroup`, then remove from the old group.

As built (task 14): the frame is `proto::EdgeGroup` in
`src/proto/edge_group.hpp` (signing vector 94). Roles are strictly
ascending by VTEP with `flags` zero; prefixes strictly ascending by
(family, prefix, length) with no host bits; a group with no roles is
valid (its hosts have no edge peers). The controller sends each server
its group as link record 34, and helm keeps the newest (a frame for the
same group no newer than the kept one is dropped as stale; another group
replaces it at any version) and sends it on vendor type 0x35 to every
network and edge role, and again to a role that restarts, right after
its tunnel is provisioned. Roles built before task 14 answer
`unsupported`, which helm does not count as a refusal. A network role
checks the signature, then takes the group's roles as its edge set and
its Vtep's keepalive peers, in place of `TunnelPeers`' edge flag, which
it ignores from then on; rendezvous over the healthy ones is unchanged.
An edge role checks the signature and is in the group when its own VTEP
is listed; `EdgeMapping`'s former reserved u32 at 0x34 is now
`edge_group_id` (0: the whole regional table), and an edge role takes
only frames for its group or group 0, so one group per region (every
frame 0) stays valid (8.6). Edge roles built before task 14 still read
the field as reserved and refuse a nonzero one, so the controller sends
grouped slices only once its edge roles are upgraded. Announcing a
group's prefixes upstream (8.2) stays with the operator's routing, as
the internet-gateway design already leaves it; the prefixes in the frame
are what the controller slices the table by.

As built (task 15): a forwarding role must know the owning group's
roles, so the controller also sends an edge server every other group of
its cell, flagged `peer` (bit 0 of the EdgeGroup's former reserved u32 at
0x1C). helm keeps the own group and up to 256 peer groups (newest version
of each) and replays all of them to a restarted role; network roles
ignore peer frames; an edge role keeps them as forward targets and gives
their roles keepalives, so only live ones are picked. The `forward` entry
is kind 6, keyed like an address, `id` the owning group; an address entry
for the same key wins, which is how a re-home or a move back overlaps
safely. The transit frame is VNI 0 with a critical Geneve option (class
0xFF41, type 0x82, 20 bytes: family, three reserved bytes, the public
destination) in place of the NIC pair, its inner frame the packet as it
arrived outside. The option is four bytes longer than the NIC pair, so
the forwarding role fragments (IPv4 without DF) or answers with an MTU
four bytes under the inner MTU. The receiving role takes transit frames
only from a role of a group it knows, checks the option names the
packet's destination, and runs the packet inbound from the table lookup;
a forward entry there is counted as a loop and dropped, never sent on.
Re-home needs nothing new in the roles: the controller moves the address
entry and the operator's routing takes the host route.
tests/edge_groups_netns.sh goes from one group to two (forward mode,
then a re-home) and back with downloads running (10.3).

As built (task 20): a NAT gateway's address is shared by every host
holding one of its port blocks, so when those hosts span groups a
`forward` entry (a whole address) cannot say where a reply goes. The
replies of the hosts in another group arrive at the group the address's
pool is routed to, and those hosts take no frames from its edges. The
fix forwards by port block: entry kind 7 `forward_block`, keyed like a
`nat_block` (IPv4 address and the block's first port), `id` the group
serving the block's owner, VNI, private address and owner zero. The
address's group holds the address entry, a `nat_block` for each block
its own hosts own and a `forward_block` for each block another group's
host owns; that group's slice holds the address entry and its own
hosts' `nat_block`s, as for any NAT gateway. An inbound packet for the
address whose port is in no `nat_block` but in a `forward_block` goes
to that group exactly as a `forward` address does (VNI 0, the transit
option naming the address), and the receiving role runs it inbound
from the table lookup, finding its own `nat_block`. A `nat_block` for
the same key wins, so a host moving back overlaps safely; a
`forward_block` at the receiving role is a loop. A forwarded NAT reply
is never fragmented by the forwarding role, since the receiving role
could not place later fragments (they carry no port): over the transit
limit it is answered (DF set) or dropped (DF clear), counted as too big.
Moving a host between groups moves its blocks with the same order as
any edge-table change: the `nat_block` in the new group first, then the
`forward_block` in the address's group, then the host's `EdgeGroup`.
Edge roles built before task 20 refuse a frame holding kind 7 as an
unknown value, so the controller sends `forward_block` entries only to
upgraded edge roles; until then it keeps a NAT gateway's hosts in one
group, as task 15 recorded. tests/edge_groups_netns.sh now checks the
NAT path of the host that moved, forwarded by block, in step 2.

## Observability

`stream_status` (report kind 30, paged like `group_usage`): per network
role `slot`, budgets and use (NIC entries, certified peers, cached
credentials, lookup cache entries, held deltas), bulk channel state and
counters; then per VNI `vni u32 | incarnation u32 | sequence u64 | flags
(gap, need_snapshot, lookup, mode) | oldest_hold_ms u32`. helm polls it
every second and reports changes, coalesced to at most one report per
second per role.

As built (task 9): the report is `slot u8 | flags u8 | count u16 | page
u16 | pages u16` (flag bit 0: bulk channel up), then the role block (use
and budget pairs for NIC entries, held deltas, certified peers, cached
credentials and lookup cache; pending frame notices; refused,
over-budget, dropped-delta and bulk-fallback counters; from task 12a the
bulk channel's bytes, fetch time and failed attempts), then 24-byte VNI
entries sorted by VNI, at most 4,096 a report; a larger role is several
pages that repeat the role block. Flags are `gap`, `need_snapshot`,
`lookup` and `serving` (the mapping serves the VNI from its stream).
OarLink vendor type 0x34 reads the same block in pages of 164 entries
from one snapshot taken at cursor 0, and helm refuses a read whose pages
disagree on the total or the role block. Roles built before task 9
answer `unsupported` and are skipped. helm also copies each role's NIC
budget into its VTEP's inventory entry (`tunnel_flags u8 | rsvd u16 |
nic_budget u32`), so the controller can place VPCs without reading the
reports. Budgets are role-wide: `MapUpdate` and stream changes both
count against the NIC budget, the VNI's own entries giving way to the
change's, and deltas held past the budget are dropped like those past
the per-VNI hold.

## Number reservations

Checked against `main` and the open drafts on 2026-11-27, leaving gaps
for numbers the drafts are still settling (security groups claim link
19; internet gateways link 20, vendor 0x21-0x24, report kinds 22-24;
server provisioning 21-22 and 25-26; AZ cold start link 23-24 and
report kinds 27-28):

| Space | Numbers |
|---|---|
| Link records | 30 `vtep_credential`, 31 `credential_revocations`, 32 `vpc_stream`, 33 `frame_notice`, 34 `edge_group`, 35 `rotate_vtep_key` |
| Report kinds | 30 `stream_status`, 31 `credential_request` |
| OarLink vendor types | 0x30 `vpc_stream`, 0x31 `vtep_credential`, 0x32 `credential_revocations`, 0x33 `frame_notice`, 0x34 `stream_status`, 0x35 `edge_group` |
| Tunnel message types | 0x10 `credential` |
| Geneve options (class 0xFF41) | 0x82 `transit` (task 15) |
| EdgeMapping entry kinds | 6 `forward` (task 15), 7 `forward_block` (task 20) |

The first task to land re-checks them against `main`.

## Testing strategy

- Codecs: pinned vectors under the RFC 8032 keys, strict decoders, a fuzz
  target each with re-encode round trips; `fuzz_stream_applier` against a
  naive applier that rebuilds full state from the record list after every
  delta and must agree with the persistent tables on every lookup.
- Tunnel: certified handshake against a reference model (credential
  states, expiry, revocation, rate limits); WireGuard interop unchanged
  for list peers; a fuzz target for the credential message.
- Network namespaces (`vpc_netns.sh` style): each migration in
  Requirement 10.3 on a live three-role VPC with traffic and counters
  checked before, during and after.
- Scale: `tests/stream_scale_bench` (1,048,576 NIC entries, deltas per
  second and memory), `tests/certified_peer_bench` (50,000 peers,
  handshakes per second, memory), an edge slice of 1 M entries over the
  bulk channel (`edge_bench --bulk on`); results go in this section, as
  the router benchmark does in vpc-subnets-routing.
- Harbor (tikhov, Clark's go): the migrations on nested boards.

## Benchmarks

Task 16, Requirement 10.4. Release build (GCC 14, `-O3`), one thread,
in a cloud sandbox on an "Intel Xeon Processor @ 2.30GHz" (4 vCPUs).
That CPU is slow at public-key work: OpenSSL takes about 145 us for one
Ed25519 verify there, two to three times a current server core, so the
signature-bound figures below are a floor. ctest runs each bench small
to keep it building and passing; the figures come from the defaults.

### A role holding 1,048,576 NIC entries (`stream_scale_bench`)

A real `NetRole` takes signed `VpcStream` frames through `vpc_stream()`,
the entry point both OarLink frames and the bulk channel use, so every
figure includes decode, the Ed25519 check, the applier's checks, and
publishing into the mapping snapshot and the VSwitch. 16 VPCs of 65,536
NICs (a VPC's largest IPv4 block is a /16), each NIC with one IPv4
address, over 2,047 VTEPs, at the role's default NIC budget. Each VPC
arrives as one snapshot of 8,192-record parts.

| Measure | 16 VPCs x 65,536 | 1,024 VPCs x 1,024 |
| --- | --- | --- |
| Snapshots, every VPC (2,097,152 records) | 16.8 s (8.0 us/record) | 9.7 s (4.6 us/record) |
| Slowest single VPC snapshot | 1.29 s | 0.02 s |
| Resident memory for the streams | 747 MiB (747 B/NIC) | 750 MiB (750 B/NIC) |
| One-record delta (move a NIC to another VTEP) | 7,514/s; p50 120 us, p99 231 us | 7,202/s; p50 122 us, p99 241 us |
| Same, less the signature check | 34,105/s; p50 27 us, p99 72 us | 32,669/s; p50 27 us, p99 82 us |
| Two-record delta (remove a NIC and its address, or add them back) | 7,107/s; p50 127 us, p99 269 us | 8,364/s; p50 120 us, p99 201 us |
| Same, less the signature check | 35,365/s; p50 30 us, p99 89 us | 45,196/s; p50 25 us, p99 61 us |
| Newer snapshot of one VPC, replacing its state | 1.72 s, peak +63 MiB | 0.01 s, peak +1.2 MiB |

- The signature check is about four fifths of a small delta's cost
  (deltas are signed one by one, Requirement 4.1). Without it the
  applier and publishing take about 30 us per delta, so a role keeps up
  with tens of thousands of deltas a second on one core; with it, about
  7,000 on this CPU.
- The worst delta took 3.3 ms (100,000 deltas): a persistent-map
  rebuild of a large node or an allocator pause, not a pattern.
- Snapshot time per record grows with the role's total size (0.8 s for
  the first 65,536-NIC VPC, 1.29 s for the slowest): the persistent
  maps get deeper and colder. The figure that matters for recovery is
  the single VPC's: a role that asks for a snapshot after a gap has its
  VPC back in 1.7 s at the largest VPC size, with the old state still
  serving until the new one is published.
- Memory, about 750 bytes per NIC with one address, is the stream state
  (bindings, the MAC and address indexes) plus the published mapping
  snapshot's global NIC map, sharing nodes where they can.

### 50,000 certified peers on one edge role (`certified_peer_bench`)

The edge's `Tunnel` with a `CredentialStore` and hull's Ed25519
verifier, no peer lists. Each peer is a fresh initiator with its own
key, address and controller credential; it sends its credential, gets
the edge's, runs WireGuard's handshake and sends one payload, which
must arrive. New peers arrive 1 ms apart on the bench's clock. The
edge's verify limits are raised so the figures show the CPU.

| Measure | Result |
| --- | --- |
| Edge busy time per new certified peer (credential verify, answer, handshake response, first payload) | 680 us |
| New certified handshakes per second, one edge core | 1,471 |
| Whole exchange with both ends on one thread | 792/s |
| Resident memory, 50,000 peers with sessions | 210 MiB (4,398 B/peer) |
| One `tick()` with 50,000 live peers | 14.9 ms (298 ns/peer) |

- On this CPU one core verifies fewer new credentials a second (1,471)
  than the default `role_verify_rate` admits (2,000), so a burst of new
  peers is CPU-bound here; on a current server core the policy limit
  binds first, as designed.
- The edge tracks at most `max_sources` (4,096) sources seen in the
  last second for its per-source limit and refuses new sources past
  that, so it admits at most 4,096 new peers a second however fast the
  CPU. The bench paces arrivals at 1,000 a second, under both limits.
- 50,000 peers is a cold start of 34 seconds of one core at this rate;
  an edge restart that brings every host back at once is paced by the
  role limit and the hosts' handshake retries, not refused.

### A 1 M entry edge slice over the bulk channel (`edge_bench --bulk on`)

`edge_bench`'s regional table (1,048,576 entries, the vpc-internet-
gateways Requirement 11.1 floor) as a snapshot of 256 parts, each
encoded and signed like the controller does, held by a harbor
`FrameStore` on 127.0.0.1 behind TLS and announced by a `FrameNotice`.
Each notice goes through a `BulkFetcher` over `TlsFrameSource` (one TLS
connection per frame, the digest checked against the notice), then the
edge role's decode and Ed25519 check, then `EdgeTable::submit`; the
table is installed at the end.

| Measure | Result |
| --- | --- |
| Frames and bytes | 256 frames, 72.0 MiB |
| Fetch (TLS connect, GET, digest) | 0.79 s; 91 MiB/s, 3.1 ms per frame |
| Decode, signature checks, submit and install | 1.89 s |
| First notice to installed table | 2.68 s |
| Table memory | 183 MiB resident |

- Fetching is under a third of the load: the channel moves a full
  regional slice in under a second, where OarLink chunks over SMBus
  would take well over an hour (Requirement 6's reason for the channel).
- The bench drives the fetcher, decode, check and table directly. Since
  task 19 the edge role runs the same path through its own bulk
  channel (`EdgeRole::frame_notice`), adding only its poll loop's
  hand-off, so the figures stand for it.
