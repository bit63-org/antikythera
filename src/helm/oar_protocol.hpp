// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Message bodies of the helm <-> oar sideband protocol (OarLink,
// .kiro/specs/helm-control-plane/ Requirements 5 and 7, design "OarLink").
//
// Each operation is one ak vendor-defined MCTP message (helm/mctp.hpp,
// VendorType) sent by helm as a request and answered by the data-plane role
// with a response of the same VendorType and the response flag set. This
// header defines only the bodies, which follow the 7-byte vendor header.
// Integers are little-endian, like the mailbox and src/proto/.
//
// Requests (helm -> oar):
//
//   function_inventory  (empty)
//   prepare_function    0  fn u16 | 2  type u8 | 3  reserved u8 | 4  reserved u32
//                       8  vm_id u64 | 16 per-type config:
//                         nic_vf: nic_id u64 | vni u32 | mac [6] | reserved u16  (20 bytes)
//                         blk_fn: volume_id u64 | attachment_id u64 | generation u32
//                                 | interface u8 | reserved [3]                (24 bytes)
//                                 (attachment_id and generation zero for a local or
//                                 image volume; both non-zero for a network volume,
//                                 whose ReplicaConfig the role already has;
//                                 interface is the GuestBlockInterface the guest sees,
//                                 storage-vm-nvme Requirement 6.2, or 0 for none named,
//                                 as from a helm that predates it: virtio_blk)
//                         gpu_whole, gpu_vf: nothing
//   clean_function      0  fn u16 | 2  action u8 (CleaningAction) | 3  reserved u8
//   deliver_key         0  fn u16 | 2  reserved u16 | 4  reserved u32 | 8  volume_id u64
//                       16 key [64] (AES-256-XTS volume key, oar-blk Requirement 2)
//                       80 image_key [64], only for an encrypted image volume
//   drop_key            0  fn u16 | 2  reserved u16 | 4  reserved u32 | 8  volume_id u64
//   map_update          0  total u32 | 4  offset u32 | 8  chunk (1..max_map_chunk bytes)
//   health              (empty)
//   group_policy        0  total u32 | 4  offset u32 | 8  chunk (as map_update): one
//                          controller proto::GroupPolicy (signed; version 1 is
//                          group_policy_frame_size bytes, version 2
//                          min_group_policy_v2_frame to max_group_policy_frame)
//   group_usage         0  cursor u16 | 2  reserved u16
//   security_usage      0  cursor u16 | 2  reserved u16 (as group_usage)
//   create_volume       0  volume_id u64 | 8  owner_vm u64 | 16 capacity_sectors u64
//                       24 block_size u32 | 28 key_len u16 | 30 image_store u16
//                       32 image_name [32], only when image_store != 0
//                       wrapped_key [key_len]
//   delete_volume       0  volume_id u64
//   rewrap_volume       0  volume_id u64 | 8  owner_vm u64 | 16 key_len u16
//                       18 reserved u16 | 20 reserved u32 | 24 wrapped_key [key_len]
//   set_tunnel_key      0  private_key [32]
//                       32 grace_s u32 | 36 reserved u32, only for a rotation
//   set_tunnel_peer     0  vtep [16] | 16 public_key [32] | 48 psk [32]
//   remove_tunnel_peer  0  vtep [16]
//   tunnel_peers        0  total u32 | 4  offset u32 | 8  chunk (as map_update)
//   replica_config      0  frame (proto::ReplicaConfig, signed; min_replica_config_frame
//                          to max_replica_config_frame bytes)
//   volume_op           0  frame [volume_op_frame_size] (proto::VolumeOp, signed)
//   lease_grant         0  volume_id u64 | 8  epoch u64
//   hold_reports        0  ack u64 | 8  offset u32 | 12 reserved u32
//   cert_request        (empty)
//   role_certificate    0  total u32 | 4  offset u32 | 8  chunk (as map_update)
//   eject               0  fn u16 | 2  op u8 (EjectOp) | 3  reserved u8
//   vpc_config          0  total u32 | 4  offset u32 | 8  chunk (as map_update): one
//                          controller proto::VpcConfigFrame (signed;
//                          min_vpc_config_frame to max_vpc_config_frame bytes)
//   group_members       0  total u32 | 4  offset u32 | 8  chunk (as map_update)
//   instance_metadata   0  total u32 | 4  offset u32 | 8  chunk (as map_update)
//   volume_layout       0  total u32 | 4  offset u32 | 8  chunk (as map_update): one
//                          controller proto::VolumeLayout (signed; at most
//                          max_volume_layout_frame bytes), for a blk role
//                          attaching khold volumes (kythira khold-block-service
//                          Requirement 11.5) or a khold role serving them
//   self_test           (empty)
//   role_identity       (empty)
//   sanitize            0  op u8 (SanitizeOp) | 1  reserved [7]
//   storage_access      0  fn u16 | 2  ports u8 (StoragePort bits) | 3  reserved u8:
//                          the storage target ports a net role's NIC function
//                          may reach (dpu-profiles task 8; 0 closes them)
//   held_functions      0  from_fn u16 | 2  reserved u16: the functions a role
//                          has prepared for a VM and not cleaned since, from
//                          from_fn on (bluefield2-control-card task 12: helm
//                          restarted in place adopts them instead of cleaning)
//   target_access       0  fn u16 | 2  interface u8 | 3  reserved u8
//                       4  name_len u8 | 5  user_len u8 | 6  secret_len u8
//                       7  peer_user_len u8 | 8  peer_secret_len u8 | 9  reserved [7]
//                       16 name | user | secret | peer_user | peer_secret:
//                          who may log in to a blk role's target function
//                          (TargetAccess below; storage-vm-nvme task 17)
//   storage_login       0  fn u16 | 2  reserved u16 | 4  reserved u32
//                       8  volume_id u64
//                       16 a target_access body, or nothing to remove the
//                          login: one of a guest's attachment logins, for
//                          its net role NIC function `fn` to serve through
//                          instance metadata (StorageLogin below)
//   instance_secrets    0  total u32 | 4  offset u32 | 8  chunk (as map_update): one
//                          InstanceSecrets frame (below), for the net role
//   image_stores        0  total u32 | 4  offset u32 | 8  chunk (as map_update): one
//                          ImageStores frame (below), for a blk role
//   security_policy     0  total u32 | 4  offset u32 | 8  chunk (as map_update): one
//                          controller proto::SecurityPolicy (signed; at most
//                          max_security_policy_frame bytes), for the net role
//   vtep_credential     0  total u32 | 4  offset u32 | 8  chunk (as map_update): one
//                          controller proto::VtepCredential (signed,
//                          vtep_credential_frame bytes) for this role's VTEP
//   credential_revocations 0  total u32 | 4  offset u32 | 8  chunk (as map_update):
//                          one controller proto::CredentialRevocations (signed;
//                          at most max_credential_revocations_frame bytes)
//   cell_key            0  total u32 | 4  offset u32 | 8  chunk (as map_update):
//                          one controller proto::CellKeyCertificate or
//                          CellKeyRevocations (root-signed; at most
//                          max_cell_key_frame bytes), told apart by magic
//   edge_mapping        0  total u32 | 4  offset u32 | 8  chunk (as map_update): one
//                          controller proto::EdgeMapping part or delta (signed;
//                          at most max_edge_mapping_frame bytes), for an edge role
//   edge_status         (empty)
//   edge_usage          0  cursor u32 | 4  reserved u32
//   nat_usage           0  cursor u32 | 4  reserved u32
//   stream_status       0  cursor u32 | 4  reserved u32
//   frame_notice        0  one proto::FrameNotice (frame_notice_body bytes, unsigned):
//                          a frame to fetch over the bulk channel
//                          (fleet-scale-networking task 11); a single
//                          message, never chunked, so it is control traffic
//   group_membership    0  cursor u16 | 2  flags u16 (bit 0: `since` is set)
//                       4  since u32 (the generation helm last read whole)
//   copy_volume         0  op u8 (CopyOp) | 1  direction u8 (CopyDirection) | 2  reserved u16
//                       4  mib_per_s u32 (0: unpaced) | 8  local_volume_id u64
//                       16 network_volume_id u64 | 24 attachment_id u64 | 32 generation u32
//                       36 reserved u32
//                       40 local_key [64] | 104 network_key [64], only for start
//
// The tunnel requests deliver the network role's WireGuard keys (oar-net
// Requirement 5.2): its own static X25519 private key, and for each peer
// VTEP that peer's public key and the pre-shared key for the pair (all
// zero for none, as in WireGuard). A 40-byte set_tunnel_key is a key
// rotation (fleet-scale-networking Requirement 1.3): the role keeps its old
// key for grace_s seconds (1 or more) for the sessions made under it and
// for handshakes still addressed to it; the 32-byte form replaces the key
// at once and drops every session. set_tunnel_peer adds the peer or
// replaces its keys. Private and public keys and VTEP addresses are never
// all zero. Only the network role implements them. The bodies carry
// secrets, so both ends wipe every buffer that held one, as for
// deliver_key.
//
// The volume requests are the storage role's half of CREATE_VOLUME,
// DELETE_VOLUME and REWRAP_VOLUME (oar-blk Requirement 3): the role keeps
// the wrapped volume key with the volume's metadata on the media and
// releases the space on delete. The wrapped key is helm's KeyStore blob,
// opaque to the role (helm authenticates it on unwrap); key_len is 1 to
// max_wrapped_volume_key. capacity_sectors counts 512-byte sectors, is
// non-zero and a whole number of logical blocks; block_size is 512 or 4096.
// A non-zero image_store makes it an image volume (oar-blk Requirement 8,
// task 13): the image named image_name (the SHA-256 of its manifest, never
// all zero) in the object store the role knows by that ID, under a
// throwaway overlay. Such a volume needs no volume key; key_len is 0 for a
// plain image, or carries the wrapped image key of an encrypted one. Its
// attachment key is the ephemeral one helm delivers with deliver_key.
//
// map_update forwards one controller MapUpdate frame (src/proto/map_update.hpp)
// unmodified, signature included, so the role can check it itself. A full
// frame (up to 131 KiB) is larger than an MCTP message may be here
// (mctp::max_message_size), so it travels as consecutive chunks: offset 0
// starts a transfer, each later chunk continues exactly where the last one
// ended, and the chunk that reaches `total` completes it. Every chunk is
// acknowledged; the last acknowledgement carries the result of applying it.
//
// group_policy forwards one controller GroupPolicy frame
// (src/proto/group_policy.hpp) unmodified, in map_update's chunks: a
// version 2 frame, one entry per opted-in subnet, is up to 8,096 bytes
// (.kiro/specs/vpc-subnets-routing/ task 12). group_usage reads the role's per-NIC group meters
// (oar-net Requirement 10.6) a page at a time: cursor 0 takes a new snapshot, later cursors page
// through it. A snapshot's final readings of detached NICs are carried into the next snapshot until
// a read reaches its last page, so an interrupted read loses nothing (UsagePager).
//
// vpc_config forwards one controller VpcConfig frame
// (src/proto/vpc_config.hpp: a VPC's blocks, subnets, route tables, gateway
// and DHCP settings) unmodified, in map_update's chunks: a version 2 frame
// is up to 136 KiB (.kiro/specs/vpc-subnets-routing/ task 3). Only the
// network role implements it (oar-net task 20).
//
// security_policy forwards one controller SecurityPolicy frame
// (src/proto/security_policy.hpp: a VPC's security group rules, every
// NIC's membership and the local NICs' tracking settings) unmodified, in
// map_update's chunks: up to 360 KiB (.kiro/specs/vpc-security-groups/
// task 6). Only the network role implements it.
//
// The edge requests go to an edge role (.kiro/specs/vpc-internet-gateways/
// design "helm on an edge server"). edge_mapping forwards one controller
// EdgeMapping frame (a snapshot part or a delta, src/proto/edge_mapping.hpp)
// unmodified, in map_update's chunks; the role verifies it and orders it
// against what it holds. edge_status reports the role's table: the epoch
// (fresh each time the role starts), the snapshot it runs on, the last
// delta sequence applied, entries in use against capacity, and whether a
// delta was held or dropped (gap) or the table is full (overflow).
// edge_usage reads the role's per-public-address meters a page at a time,
// like group_usage: cursor 0 takes a new snapshot of the cumulative
// meters, later cursors page through it.
//
// nat_usage goes to a host network role (vpc-internet-gateways design
// "NatEngine notes"): the per-gateway NAT meters, paged the same way. Each
// page carries the role's epoch (fresh each time the role starts), since
// drop counters are cumulative since then and helm must tell a restart
// from a reset. A snapshot clears the gateways' pressure marks, so helm
// reads every page of it.
//
// stream_status goes to a host network role (fleet-scale-networking
// design "Observability", task 9): its budgets and use, stream counters
// and each stream VNI's incarnation, sequence and gap state, paged like
// nat_usage with cursor 0 taking a fresh snapshot.
//
// tunnel_peers forwards one controller TunnelPeers frame
// (src/proto/tunnel_peers.hpp: the signed public keys of one VTEP's
// WireGuard peers) the same way, in the same chunk format, up to
// max_tunnel_peers_frame. The role verifies it and replaces its
// controller-managed peers with the frame's (oar-net Requirement 5.2). A
// transfer of one type is abandoned by a chunk of the other.
//
// The block volume requests go to the hold role only
// (.kiro/specs/block-volume-service/ task 12). replica_config and
// volume_op forward one controller frame unmodified, like group_policy;
// the role verifies it. lease_grant passes down the controller's
// acknowledgement of the role's lease request as primary of the volume at
// that epoch (non-zero both). hold_reports takes what the role reports
// (proto::Report frames, numbered by the role from a random start so a
// restarted role's numbers do not repeat its predecessor's): the role
// answers with a chunk of the oldest report it still holds, from `offset`.
// `ack` names the last report helm read whole: the role first drops its
// oldest report if that is the one, so a lost response costs a resend,
// never a report. A role with nothing to report answers total 0.
//
// The khold requests (kythira khold-block-service task 17) go to the
// khold role: volume_layout as above, hold_reports as for a hold role
// (group_status, capacity, group_fault and volume_fault reports), and
// self_test, which starts the role's storage self-test (drive capacity,
// random 4 KiB IOPS, sequential throughput, link speed) and answers at
// once; the measurements arrive as the role's next capacity report. A
// self_test while one runs answers ok and starts nothing.
//
// Enrollment (block-volume-service task 12), to a storage role (blk,
// hold or khold) or a network role (fleet-scale-networking task 10):
// cert_request asks the role whether it wants a certificate, and
// the role answers with its PKCS#10 request (DER), or csr_len 0 while the
// certificate it holds is good. helm reports a request to the controller
// (proto::CertRequest) and passes the controller's answer down with
// role_certificate: the DER chain, leaf first, in map_update's chunk
// format, up to max_cert_chain bytes. The role checks the chain against
// its storage CA, its server ID and its own key before it uses or keeps
// it, so neither body needs more than its framing checked here.
//
// Cooperative detach (block-volume-service task 13), to the storage role
// (blk): eject asks the guest to release a function (request), withdraws
// that (cancel) or only looks (query), and every answer says where the
// function stands: no request, requested, or released (the driver reset
// the device and left it alone long enough, with no request still in the
// backend). request and cancel are idempotent.
//
// Local <-> network conversion (block-volume-service Requirement 8.6,
// task 23.2), to the storage role (blk): copy_volume copies one detached
// volume into another on this server, decrypting with the source's key
// and encrypting with the target's (oar/blk/volume_copier.hpp). The pair
// is a local volume (the role's volume file) and a network volume, opened
// through `attachment_id` at `generation`, an attachment for this server
// in the volume's newest ReplicaConfig (a utility attachment: no VM).
// to_network copies the local volume into the network one, to_local the
// other way; the target must be new. start carries both keys (helm's
// unwrapped local key and the network volume's attachment key) and
// begins the copy; query reports it; release stops it if it is still
// running and forgets it. A copy stays queryable until released, so helm
// reads its outcome however late it polls. Every answer is the copy's
// state and progress; query and release of a pair with no copy answer
// state none. The body carries secrets on start, so both ends wipe it,
// as for deliver_key.
//
// instance_secrets (cold-start Requirement 5.4) gives the network role a
// standing instance's secrets for one NIC, to serve to that NIC's guest
// through instance metadata only. Unlike the frames above it is helm's,
// not the controller's: helm opened each secret in its secure element,
// so the frame is unsigned and its values are plaintext. Both ends wipe
// every buffer that held it, as for deliver_key. The frame:
//
//   0  nic_id u64 | 8  vm_id u64 | 16 count u8 | 17 reserved [7]
//   24 count x { name_size u8 | reserved u8 | value_size u16 | name | value }
//
// with at most proto::max_instance_secrets entries, names strictly
// ascending and valid secret names (proto::detail::valid_secret_name),
// and values of 1 to proto::max_secret_size bytes. A frame with no
// entries removes the NIC's secrets. The role keeps them until it cleans
// the NIC.
//
// image_stores (storage-vm-nvme task 6d) gives a blk role the object
// stores its image volumes name: create_volume's image_store is one of
// these IDs. Like instance_secrets it is helm's, unsigned, and may hold a
// store's secret key, so both ends wipe it. helm reads each store from an
// image store file (objstore/image_store_config.hpp) that its helm.conf
// names, and sends the file's text as it is, with the certificates of the
// CA file it names, since the storage VM has no file to name. The frame:
//
//   0  count u8 | 1  reserved [7]
//   8  count x { id u16 | text_size u16 | ca_size u16 | reserved u16 | text | ca }
//
// with at most max_image_stores entries, IDs non-zero and strictly
// ascending, text 1 to max_image_store_text bytes and ca 0 to
// max_image_store_ca (0: the text names no CA file). The table replaces
// the role's whole table; volumes opened from a store the new table drops
// or changes keep theirs until they close. helm sends it each time the
// role's sideband comes up, before any attachment, and the role keeps it
// only in memory.
//
// Responses (oar -> helm) start with a 2-byte head:
//
//   0  status u8 (Status) | 1  reserved u8
//
// A response with any status other than ok ends there. An ok response to
// function_inventory or health carries a body after the head:
//
//   function_inventory  2  role u8 (Role) | 3  reserved u8 | 4  count u16
//                       6  vtep [16] (IPv6; the role's VTEP for net, zero otherwise)
//                       22 count x { fn u16 | type u8 (FunctionType) | reserved u8 }
//   health              2  state u8 (HealthState) | 3  reserved u8 | 4  fault_code u16
//                       6  uptime_seconds u32
//   hold_reports        2  report_seq u64 | 10 total u32 | 14 offset u32 | 18 chunk
//                       (total 0: nothing to report, and the rest zero and empty)
//   cert_request        2  role u8 (Role: blk, hold, khold or net) | 3  reserved u8
//                       4  csr_len u16
//                       6  csr [csr_len] (0..max_csr bytes)
//   eject               2  state u8 (EjectState) | 3  reserved u8
//   role_identity       2  reserved u16 | 4  count u16 | 6  reserved u16
//                       8  serial [32] | 40 firmware [32] (proto::IdentityText:
//                          printable ASCII, zero-padded; serial non-empty)
//                       72 count x { serial [32] (non-empty) | size_bytes u64 (non-zero) },
//                          at most max_role_drives, strictly increasing serial
//   sanitize            2  state u8 (SanitizeState) | 3  reserved u8 | 4  count u16
//                       6  reserved u16 | 8  count x { serial [32] (non-empty) |
//                          result u8 (proto::SanitizeResult) | reserved [7] },
//                          at most max_role_drives, strictly increasing serial;
//                          count is 0 while running
//   copy_volume         2  state u8 (CopyVolumeState) | 3  failure u8 (CopyVolumeFailure)
//                       4  reserved [6] | 10 total_bytes u64 | 18 done_bytes u64
//                       26 written_bytes u64 (done, written <= total)
//   held_functions      2  count u16 | 4  more u8 (0 or 1) | 5  reserved [5]
//                       10 count x { fn u16 | type u8 (FunctionType) | reserved u8 |
//                          reserved u32 | vm_id u64 (non-zero) }, at most
//                          max_held_functions, strictly increasing fn, each at
//                          or above the request's from_fn; more 1: ask again
//                          from the last fn + 1
//   group_usage         2  total u16 | 4  count u16 | 6  reserved u32
//                       10 count x 96 (the proto group_usage report entry, slot 0):
//                          nic_id u64 | vni u32 | flags u8 | reserved [3] | attachment u64
//                          frames, bytes, replicas_remote, replica_bytes_remote,
//                          replicas_local, replica_bytes_local, drop_policy,
//                          drop_rate, drop_fanout: u64 each
//                       entries [cursor, cursor + count) of the snapshot, which
//                       is in strictly increasing (nic_id, attachment) order
//   security_usage      2  total u16 | 4  count u16 | 6  reserved u32
//                       10 count x 104 (the proto security_usage report entry,
//                          slot 0): nic_id u64 | vni u32 | flags u8 |
//                          reserved [3] | attachment u64 | allowed_out,
//                          allowed_in, drop_out_rule, drop_in_rule,
//                          drop_no_group, drop_fragment, drop_flow_limit,
//                          drop_flow_budget, flows_evicted: u64 each |
//                          flows_in_use u32 | reserved u32
//                       paged like group_usage (vpc-security-groups
//                       Requirement 4.5)
//   edge_status         2  snapshot_id u64 | 10 applied_sequence u64 | 18 entries u32
//                       22 capacity u32 (non-zero; entries <= capacity)
//                       26 flags u8 (bit 0: gap, bit 1: overflow) | 27 reserved [7]
//                       34 epoch u64 (non-zero)
//   edge_usage          2  total u32 | 6  count u16 | 8  reserved u16
//                       10 count x 88 (the proto edge_usage report entry)
//                       entries [cursor, cursor + count) of the snapshot, which
//                       is in strictly increasing (family, address) order
//   nat_usage           2  total u32 | 6  count u16 | 8  reserved u16
//                       10 epoch u64 (non-zero)
//                       18 count x 40 (the proto nat_usage report entry)
//                       entries [cursor, cursor + count) of the snapshot, which
//                       is in strictly increasing gateway_id order
//   stream_status       2  total u32 | 6  count u16 | 8  flags u8 (bit 0: bulk
//                       channel up) | 9  reserved u8
//                       10 the proto stream_status report's budgets, pending
//                       notices, reserved u32 and counters (104 bytes)
//                       114 count x 24 (the proto stream_status entry)
//                       entries [cursor, cursor + count) of the snapshot, which
//                       is in strictly increasing VNI order; every page
//                       repeats the snapshot's head
//   group_membership    2  generation u32 | 6  total u16 | 8  count u16
//                       10 flags u8 (bit 0: unchanged) | 11 reserved [3]
//                       14 count x 32 (the proto group_membership report entry):
//                          nic_id u64 | vni u32 | family u8 (4, 6) | reserved [3]
//                          | group [16] (IPv4 in the first four bytes)
//                       entries [cursor, cursor + count) of the snapshot, in
//                       strictly increasing (nic_id, family, group) order;
//                       an unchanged answer has total and count zero
//
// Every decoder here is strict (exact length, zero reserved bytes, known
// enum values, non-zero identifiers) and every encoder enforces the same
// rules, so neither side can emit a body the other would refuse. The
// sideband is unauthenticated in the first release (Requirement 5.3), so
// helm parses responses with the same suspicion as the oar parses requests.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "helm/device_pool.hpp"
#include "helm/mctp.hpp"
#include "helm/scoped_key.hpp"
#include "helm/secure_element.hpp"
#include "proto/report.hpp"
#include "proto/standing_set.hpp"

namespace ak::helm::oar {

// A function's number within its slot (helm-control-plane design, data
// models: FunctionId { slot, fn }).
using FunctionNumber = std::uint16_t;
using NicId = std::uint64_t;

inline constexpr std::size_t mac_size = 6;
inline constexpr std::size_t vtep_size = 16;
using Mac = std::array<std::byte, mac_size>;
using Vtep = std::array<std::byte, vtep_size>;

inline constexpr std::uint32_t max_vni = 0x00FF'FFFF;  // 24-bit Geneve VNI

// Largest body a message can carry (mctp::max_message_size less the vendor header).
inline constexpr std::size_t max_body_size = mctp::max_message_size - mctp::vendor_header_size;

inline constexpr std::size_t prepare_head_size = 16;
inline constexpr std::size_t nic_config_size = 20;
inline constexpr std::size_t blk_config_size = 24;
inline constexpr std::size_t clean_function_size = 4;
inline constexpr std::size_t deliver_key_size = 16 + volume_key_size;
inline constexpr std::size_t deliver_keys_size = deliver_key_size + volume_key_size;
inline constexpr std::size_t drop_key_size = 16;
inline constexpr std::size_t map_chunk_head_size = 8;
inline constexpr std::size_t create_volume_head_size = 32;
inline constexpr std::size_t delete_volume_size = 8;
inline constexpr std::size_t rewrap_volume_head_size = 24;
inline constexpr std::size_t tunnel_key_size = 32;  // X25519 keys and the WireGuard PSK
inline constexpr std::size_t set_tunnel_key_size = tunnel_key_size;
inline constexpr std::size_t rotate_tunnel_key_size = tunnel_key_size + 8;
inline constexpr std::size_t set_tunnel_peer_size = vtep_size + (2 * tunnel_key_size);
inline constexpr std::size_t remove_tunnel_peer_size = vtep_size;
// Room for a later wrapped-key format; helm's format 1 is 95 bytes. Equal
// to oar-blk's max_wrapped_key_size (the field in its volume header).
inline constexpr std::size_t max_wrapped_volume_key = 256;
inline constexpr std::size_t image_name_size = 32;  // SHA-256 of an image manifest
using ImageName = std::array<std::byte, image_name_size>;
inline constexpr std::uint32_t sector_size = 512;
// Largest volume a request may describe: its byte size still fits an off_t
// with room for the role's metadata.
inline constexpr std::uint64_t max_capacity_sectors = std::uint64_t{1} << 53U;
inline constexpr std::size_t max_map_chunk = max_body_size - map_chunk_head_size;
// Largest MapUpdate frame (proto::max_map_update_size, format v4: 40-byte
// header, 4096 entries of 40 bytes, 8192 guest IPv4 addresses of 16 bytes
// and 8192 IPv6 of 24, 64-byte signature). Mirrored so this header does not
// depend on ak::proto; tests/oar_protocol_test.cpp pins the two.
inline constexpr std::size_t max_map_frame =
    0x28 + (4096 * 0x28) + (8192 * 0x10) + (8192 * 0x18) + 64;
// Largest TunnelPeers frame (proto::max_tunnel_peers_size: 48-byte header,
// 2048 peers of 56 bytes, 64-byte signature), pinned the same way.
inline constexpr std::size_t max_tunnel_peers_frame = 0x30 + (2048 * 0x38) + 64;
// A VtepCredential (proto::vtep_credential_size) and the largest
// CredentialRevocations (proto::max_credential_revocations_size: 32-byte
// header, 16,384 entries of 16 bytes, signature), mirrored like the above
// (fleet-scale-networking task 2).
inline constexpr std::size_t vtep_credential_frame = 160;
// A FrameNotice (proto::frame_notice_size), mirrored the same way.
inline constexpr std::size_t frame_notice_body = 56;
inline constexpr std::size_t max_credential_revocations_frame = 0x20 + (16384 * 0x10) + 64;
// The larger of a CellKeyCertificate (140 bytes) and the largest
// CellKeyRevocations (proto::max_cell_key_revocations_size).
inline constexpr std::size_t max_cell_key_frame = 0x20 + (1024 * 0x10) + 64;
static_assert(max_tunnel_peers_frame <= max_map_frame);

inline constexpr std::size_t response_head_size = 2;
inline constexpr std::size_t inventory_head_size = 20;
inline constexpr std::size_t inventory_entry_size = 4;
// Bounded so an inventory response fits one message with room to spare.
inline constexpr std::size_t max_inventory_entries = 1000;
inline constexpr std::size_t health_body_size = 8;
// proto::group_policy_size (version 1) and the version 2 bounds (no
// entries; 200 of 0x28 bytes), mirrored; tests/oar_protocol_test.cpp pins
// them.
inline constexpr std::size_t group_policy_frame_size = 0x80;
inline constexpr std::size_t min_group_policy_v2_frame = 0x20 + 64;
inline constexpr std::size_t max_group_policy_frame = 0x20 + (200 * 0x28) + 64;
inline constexpr std::size_t usage_request_size = 4;
inline constexpr std::size_t usage_head_size = 8;
inline constexpr std::size_t usage_entry_size = 96;
inline constexpr std::size_t max_usage_page = 40;  // 3848 bytes: one message
// proto::max_group_usage_entries, mirrored: one role never meters more.
inline constexpr std::size_t max_usage_entries = 1024;
inline constexpr std::uint8_t usage_detached = 0x01;
inline constexpr std::size_t security_usage_entry_size = 104;
inline constexpr std::size_t max_security_usage_page = 39;  // 4066 bytes: one message
// proto::max_edge_mapping_size, mirrored (4,096 entries of 72 bytes);
// tests/oar_protocol_test.cpp pins it.
inline constexpr std::size_t max_edge_mapping_frame = 295'032;
static_assert(max_edge_mapping_frame <= max_map_frame);
inline constexpr std::size_t edge_status_body_size = 40;
inline constexpr std::uint8_t edge_status_gap = 0x01;
inline constexpr std::uint8_t edge_status_overflow = 0x02;
inline constexpr std::size_t edge_usage_request_size = 8;
inline constexpr std::size_t edge_usage_head_size = 8;
inline constexpr std::size_t edge_usage_entry_size = 88;
inline constexpr std::size_t max_edge_usage_page = 46;  // 4058 bytes: one message
// One edge role meters at most this many public addresses (an EdgeTable
// past its default capacity of 1,048,576 entries is full anyway).
inline constexpr std::size_t max_edge_usage_total = std::size_t{1} << 24U;
inline constexpr std::size_t nat_usage_request_size = 8;
inline constexpr std::size_t nat_usage_head_size = 16;
inline constexpr std::size_t nat_usage_entry_size = 40;
inline constexpr std::size_t max_nat_usage_page = 101;  // 4058 bytes: one message
inline constexpr std::size_t stream_status_request_size = 8;
inline constexpr std::size_t stream_status_head_size = 112;
inline constexpr std::size_t max_stream_status_page = 164;  // 4048 bytes: one message
// Every VNI a role could hold.
inline constexpr std::size_t max_stream_status_total = std::size_t{1} << 24U;
// One host role meters at most this many NAT gateways (16 per VPC).
inline constexpr std::size_t max_nat_usage_total = std::size_t{1} << 16U;
// proto::ReplicaConfig frames, mirrored (one member and no attachment, five
// members and sixteen attachments); tests/oar_protocol_test.cpp pins them.
inline constexpr std::size_t min_replica_config_frame = 0x88 + 0x20 + 64;
inline constexpr std::size_t max_replica_config_frame = 0x88 + (5 * 0x20) + (16 * 0x18) + 64;
// proto::VpcConfigFrame version 3 sizes, mirrored (one block, subnet,
// table and local route; five blocks, four DNS servers per family, 200
// subnets, 200 tables, 4,096 routes, a 253-byte domain, an internet and an
// egress-only gateway of 24 bytes and 16 NAT gateways of 24 bytes, eight
// addresses and sixteen 2-byte blocks); tests/oar_protocol_test.cpp pins
// them.
inline constexpr std::size_t min_vpc_config_frame = 0x48 + 0x08 + 0x20 + 0x08 + 0x20 + 64;
inline constexpr std::size_t max_vpc_config_frame =
    0x48 + (5 * 0x08) + (4 * 4) + (4 * 16) + (200 * 0x20) + (200 * 0x08) + (4096 * 0x20) + 253 +
    (2 * 0x18) + (16 * (0x18 + (8 * 4) + (16 * 2))) + 64;
static_assert(max_vpc_config_frame <= max_map_frame);
// proto::VpcStream sizes, mirrored (a header and signature with no
// records; the largest MapUpdate, which bounds every link record);
// tests/oar_protocol_test.cpp pins them.
inline constexpr std::size_t min_vpc_stream_frame = 0x48 + 64;
inline constexpr std::size_t max_vpc_stream_frame = max_map_frame;
// proto::EdgeGroup sizes, mirrored (fleet-scale-networking task 14): a
// 32-byte header, up to 1,024 roles and 4,096 prefixes of 24 bytes each,
// a 64-byte signature. Sent in chunks like vpc_stream (vendor type 0x35).
inline constexpr std::size_t min_edge_group_frame = 0x20 + 64;
inline constexpr std::size_t max_edge_group_frame = 0x20 + (1024 * 0x18) + (4096 * 0x18) + 64;
static_assert(max_edge_group_frame <= max_map_frame);
// Largest GroupMembers frame (proto::max_group_members_size: 32-byte
// header, 512 groups of 24 bytes, 4096 VTEPs of 16, 64-byte signature),
// pinned the same way.
inline constexpr std::size_t max_group_members_frame = 0x20 + (512 * 0x18) + (4096 * 0x10) + 64;
static_assert(max_group_members_frame <= max_map_frame);
// Largest SecurityPolicy frame (proto::max_security_policy_size: 1,024
// groups, 4,096 rules, 4,096 members, 16,384 memberships, 1,024 tracking
// entries and the signature), pinned the same way.
inline constexpr std::size_t max_security_policy_frame = 368'744;
static_assert(max_security_policy_frame <= max_map_frame);
// Largest InstanceMetadata frame (proto::max_instance_metadata_size: a
// 56-byte header, nine strings of up to 255 bytes with their sizes, 64
// public IPv4 associations behind their count, 16 KiB of user data, a
// 64-byte signature), pinned the same way.
inline constexpr std::size_t max_instance_metadata_frame =
    0x38 + (9 * 256) + 1 + (64 * 8) + 16384 + 64;
// Largest VolumeLayout frame (proto::max_volume_layout_size: the header, 64
// stripe groups of five members, 16 gateways, 16 attachments, the source
// section and the signature).
inline constexpr std::size_t max_volume_layout_frame =
    0x78 + (64 * (16 + (5 * 32))) + (16 * 32) + (16 * 24) + 64 + 64;
// Largest InstanceSecrets frame: the header and eight entries of the
// longest name and value.
inline constexpr std::size_t instance_secrets_head_size = 24;
inline constexpr std::size_t instance_secret_entry_head_size = 4;
inline constexpr std::size_t max_instance_secrets_frame =
    instance_secrets_head_size +
    (proto::max_instance_secrets *
     (instance_secret_entry_head_size + proto::max_secret_name_size + proto::max_secret_size));
static_assert(max_instance_secrets_frame <= max_map_frame);
// ImageStores frames: the header and entries, each as big as allowed.
inline constexpr std::size_t image_stores_head_size = 8;
inline constexpr std::size_t image_store_entry_head_size = 8;
inline constexpr std::size_t max_image_stores = 16;
inline constexpr std::size_t max_image_store_text = 4096;
inline constexpr std::size_t max_image_store_ca = 16384;
inline constexpr std::size_t max_image_stores_frame =
    image_stores_head_size +
    (max_image_stores * (image_store_entry_head_size + max_image_store_text + max_image_store_ca));
static_assert(max_image_stores_frame <= max_map_frame);
inline constexpr std::size_t membership_request_size = 8;
inline constexpr std::size_t membership_head_size = 12;
inline constexpr std::size_t membership_entry_size = 32;
inline constexpr std::size_t max_membership_page = 120;  // 3854 bytes: one message
// oar-net's max_role_memberships and proto::max_group_membership_entries,
// mirrored: one role never reports more joins.
inline constexpr std::size_t max_memberships = 1024;
inline constexpr std::uint16_t membership_since = 0x0001;
inline constexpr std::uint8_t membership_unchanged = 0x01;
inline constexpr std::size_t volume_op_frame_size = 0x30 + 0x30 + 64;  // proto::volume_op_size
inline constexpr std::size_t lease_grant_size = 16;
inline constexpr std::size_t report_request_size = 16;
inline constexpr std::size_t report_chunk_head_size = 16;
inline constexpr std::size_t max_report_chunk =
    max_body_size - response_head_size - report_chunk_head_size;
// Largest report a role may send (at least proto::max_report_size, pinned).
inline constexpr std::size_t max_role_report = std::size_t{1} << 17U;
inline constexpr std::size_t cert_answer_head_size = 4;
inline constexpr std::size_t eject_request_size = 4;
inline constexpr std::size_t eject_answer_size = 2;
inline constexpr std::size_t copy_volume_head_size = 40;
inline constexpr std::size_t copy_volume_start_size = copy_volume_head_size + 2 * volume_key_size;
inline constexpr std::size_t copy_volume_answer_size = 32;
// Largest certificate request that fits one cert_request answer (below
// proto::max_csr_size; a P-256 request is a few hundred bytes).
inline constexpr std::size_t max_csr = max_body_size - response_head_size - cert_answer_head_size;
// proto::max_cert_chain_size, mirrored; tests/oar_protocol_test.cpp pins it.
inline constexpr std::size_t max_cert_chain = 16384;
static_assert(max_cert_chain <= max_map_frame);

// Result of a request. Values are part of the wire protocol: never renumber.
enum class Status : std::uint8_t {
    ok = 0,
    unknown_function = 1,  // no such function on this role
    wrong_type = 2,        // the function is not of the type the request names
    bad_request = 3,       // the request body did not decode
    busy = 4,              // the function is in a state that cannot take the request
    failed = 5,            // the role tried and failed (cleaning error, bad map frame)
    unsupported = 6,       // this role does not implement the operation
};

// Which data-plane role answers on a slot. Values are wire protocol.
enum class Role : std::uint8_t {
    net = 1,
    blk = 2,
    gpu = 3,
    hold = 4,   // block volume replicas: no functions
    khold = 5,  // khold stripe group members (kythira khold-block-service): no functions
    edge = 6,   // an edge server's role (vpc-internet-gateways): a VTEP, no functions
};

// Values are wire protocol.
enum class HealthState : std::uint8_t {
    ok = 0,
    degraded = 1,
    faulted = 2,
};

// What an eject request does. Values are wire protocol.
enum class EjectOp : std::uint8_t {
    request = 1,
    cancel = 2,
    query = 3,
};

// Where a function stands in a cooperative detach. Values are wire protocol.
enum class EjectState : std::uint8_t {
    none = 0,       // no eject requested
    requested = 1,  // requested; the guest still holds the device
    released = 2,   // the guest let go
};

// What a copy_volume request does. Values are wire protocol.
enum class CopyOp : std::uint8_t {
    start = 1,
    query = 2,
    release = 3,
};

// Which way a copy_volume goes. Values are wire protocol.
enum class CopyDirection : std::uint8_t {
    to_network = 1,  // the local volume into the network volume
    to_local = 2,    // the network volume into the local volume
};

// Where a copy stands. Values are wire protocol.
enum class CopyVolumeState : std::uint8_t {
    none = 0,  // no copy of this pair (never started, or released)
    copying = 1,
    completed = 2,  // every block copied and the target flushed
    failed = 3,
};

// Why a copy failed. Values are wire protocol.
enum class CopyVolumeFailure : std::uint8_t {
    none = 0,
    source_io = 1,
    target_io = 2,
    not_hydrated = 3,  // the network source still awaits hydration
    out_of_range = 4,
    crypto = 5,
};

[[nodiscard]] auto to_string(Status s) noexcept -> const char*;
[[nodiscard]] auto to_string(Role r) noexcept -> const char*;
// Whether a role takes part in enrollment: the storage roles (blk, hold,
// khold) and the network role, whose bulk channel (fleet-scale-networking
// Requirement 6.1) authenticates with its role certificate.
[[nodiscard]] constexpr auto enrolls(Role r) noexcept -> bool {
    return r == Role::blk || r == Role::hold || r == Role::khold || r == Role::net ||
           r == Role::edge;
}
[[nodiscard]] auto to_string(HealthState h) noexcept -> const char*;

// Whether a role may report functions of `type`.
[[nodiscard]] auto role_serves(Role role, FunctionType type) noexcept -> bool;

enum class BodyError : std::uint8_t {
    truncated,          // shorter than the body's fixed size
    trailing_bytes,     // longer than the body's size
    reserved_not_zero,  // a reserved byte is set
    unknown_enum,       // function type, cleaning action, status, role or state out of range
    zero_id,            // vm_id, nic_id or volume_id is zero (ids are never zero)
    bad_vni,            // zero, or wider than 24 bits
    bad_mac,            // not a locally administered unicast MAC
    bad_vtep,           // zero for the net role, non-zero for any other
    type_mismatch,      // config does not match the function type, or role cannot serve it
    not_increasing,     // inventory entries not in strictly increasing fn order
    too_many_entries,   // inventory larger than max_inventory_entries
    bad_chunk,          // map_update total, offset or chunk length out of range
    status_with_body,   // a non-ok response carries bytes after its head
    bad_geometry,       // block size not 512/4096, or capacity zero, ragged or too large
    bad_key_length,     // wrapped key empty, too long, or not the length the body says
    zero_key,           // a tunnel private or public key is all zero
    bad_image,          // an image volume's image name is all zero
    bad_csr,            // a certificate request longer than max_csr
    bad_group,          // a membership's family is not 4 or 6, or an IPv4 group has a tail
    bad_secret,         // a secret name invalid or out of order, or a value empty or too long
    bad_text,           // an identity text not printable ASCII, or a required one empty
    bad_address,        // an edge meter's family not 4 or 6, or its address not unicast
};

[[nodiscard]] auto to_string(BodyError e) noexcept -> const char*;

// ---- Requests -------------------------------------------------------------

struct NicConfig {
    NicId nic_id{0};
    std::uint32_t vni{0};
    Mac mac{};

    friend auto operator==(const NicConfig&, const NicConfig&) -> bool = default;
};

struct BlkConfig {
    VolumeId volume_id{0};
    // A network volume's attachment (block-volume-service task 12): both
    // zero for a volume on the role's own media.
    std::uint64_t attachment_id{0};
    std::uint32_t generation{0};
    // How the guest sees the volume; nullopt (0 on the wire) for none named,
    // which is virtio-blk. A role serves only the interfaces its placement
    // offers (hardware_identity's block_interfaces) and refuses the rest
    // with Status::unsupported.
    std::optional<proto::GuestBlockInterface> interface{};

    [[nodiscard]] auto network() const noexcept -> bool { return attachment_id != 0; }
    [[nodiscard]] auto guest_interface() const noexcept -> proto::GuestBlockInterface {
        return interface.value_or(proto::GuestBlockInterface::virtio_blk);
    }

    friend auto operator==(const BlkConfig&, const BlkConfig&) -> bool = default;
};

// monostate for GPU functions, which take no configuration.
using FunctionConfig = std::variant<std::monostate, NicConfig, BlkConfig>;

struct PrepareFunction {
    FunctionNumber fn{0};
    FunctionType type{FunctionType::nic_vf};
    VmId vm_id{0};
    FunctionConfig config;

    friend auto operator==(const PrepareFunction&, const PrepareFunction&) -> bool = default;
};

struct CleanFunction {
    FunctionNumber fn{0};
    CleaningAction action{CleaningAction::reset_nic_vf};

    friend auto operator==(const CleanFunction&, const CleanFunction&) -> bool = default;
};

// The key is a view: into the caller's ScopedKey when encoding, into the
// received message when decoding. The receiver copies it into its key slot
// and wipes the message (OarEndpoint does).
//
// An encrypted image volume (oar-blk Requirement 8.8, task 15) gets its
// image key K_img in the same request, after the attachment's ephemeral
// key: a 144-byte body instead of 80. A role that predates it refuses the
// longer body as the wrong size, so an encrypted image never attaches
// without its key.
struct DeliverKey {
    FunctionNumber fn{0};
    VolumeId volume_id{0};
    std::span<const std::byte, volume_key_size> key;
    std::optional<std::span<const std::byte, volume_key_size>> image_key;
};

struct DropKey {
    FunctionNumber fn{0};
    VolumeId volume_id{0};

    friend auto operator==(const DropKey&, const DropKey&) -> bool = default;
};

// The storage role's half of CREATE_VOLUME. `wrapped_key` views into the
// caller's blob when encoding, into the message when decoding.
struct CreateVolume {
    VolumeId volume_id{0};
    VmId owner_vm{0};
    std::uint64_t capacity_sectors{0};
    std::uint32_t block_size{sector_size};
    std::span<const std::byte> wrapped_key;
    std::uint16_t image_store{0};  // non-zero: an image volume
    ImageName image_name{};        // set exactly when image_store is
};

struct DeleteVolume {
    VolumeId volume_id{0};

    friend auto operator==(const DeleteVolume&, const DeleteVolume&) -> bool = default;
};

// REWRAP_VOLUME: the new owner and the key helm re-wrapped for it.
struct RewrapVolume {
    VolumeId volume_id{0};
    VmId owner_vm{0};
    std::span<const std::byte> wrapped_key;
};

// The network role's WireGuard keys. The key spans view into the caller's
// buffers when encoding, into the message when decoding; the receiver
// copies them during the call (OarEndpoint wipes the message after).
struct SetTunnelKey {
    std::span<const std::byte, tunnel_key_size> private_key;
    std::uint32_t grace_seconds{0};  // non-zero: a rotation keeping the old key this long
};

struct SetTunnelPeer {
    Vtep vtep{};
    std::span<const std::byte, tunnel_key_size> public_key;
    std::span<const std::byte, tunnel_key_size> psk;
};

struct RemoveTunnelPeer {
    Vtep vtep{};

    friend auto operator==(const RemoveTunnelPeer&, const RemoveTunnelPeer&) -> bool = default;
};

struct LeaseGrant {
    VolumeId volume_id{0};
    std::uint64_t epoch{0};

    friend auto operator==(const LeaseGrant&, const LeaseGrant&) -> bool = default;
};

struct ReportRequest {
    std::uint64_t ack{0};  // the last report read whole, or 0
    std::uint32_t offset{0};

    friend auto operator==(const ReportRequest&, const ReportRequest&) -> bool = default;
};

// One chunk of the role's oldest report. `chunk` views into the role's
// queue when encoding, into the message when decoding.
struct ReportChunk {
    std::uint64_t report_seq{0};
    std::uint32_t total{0};  // 0: nothing to report
    std::uint32_t offset{0};
    std::span<const std::byte> chunk;
};

// A storage role's answer to cert_request. `csr` views into the role's
// storage when encoding, into the message when decoding; empty: the role
// wants no certificate now.
struct CertAnswer {
    Role role{Role::blk};
    std::span<const std::byte> csr;
};

struct Eject {
    FunctionNumber fn{0};
    EjectOp op{EjectOp::query};

    friend auto operator==(const Eject&, const Eject&) -> bool = default;
};

// copy_volume. The keys are set exactly for start; they view into the
// caller's buffers when encoding, into the message when decoding.
struct CopyVolume {
    CopyOp op{CopyOp::query};
    CopyDirection direction{CopyDirection::to_network};
    std::uint32_t mib_per_s{0};
    VolumeId local_volume_id{0};
    VolumeId network_volume_id{0};
    std::uint64_t attachment_id{0};
    std::uint32_t generation{0};
    std::optional<std::span<const std::byte, volume_key_size>> local_key;
    std::optional<std::span<const std::byte, volume_key_size>> network_key;
};

struct CopyAnswer {
    CopyVolumeState state{CopyVolumeState::none};
    CopyVolumeFailure failure{CopyVolumeFailure::none};  // none unless failed
    std::uint64_t total_bytes{0};
    std::uint64_t done_bytes{0};
    std::uint64_t written_bytes{0};

    friend auto operator==(const CopyAnswer&, const CopyAnswer&) -> bool = default;
};

// One chunk of a MapUpdate frame. `chunk` views into the message.
struct MapChunk {
    std::uint32_t total{0};
    std::uint32_t offset{0};
    std::span<const std::byte> chunk;
};

[[nodiscard]] auto encode_prepare_function(const PrepareFunction& p)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_prepare_function(std::span<const std::byte> body) noexcept
    -> std::expected<PrepareFunction, BodyError>;

[[nodiscard]] auto encode_clean_function(const CleanFunction& c)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_clean_function(std::span<const std::byte> body) noexcept
    -> std::expected<CleanFunction, BodyError>;

// The returned buffer holds the key: the caller wipes it with secure_zero.
[[nodiscard]] auto encode_deliver_key(const DeliverKey& d)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_deliver_key(std::span<const std::byte> body) noexcept
    -> std::expected<DeliverKey, BodyError>;

[[nodiscard]] auto encode_drop_key(const DropKey& d)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_drop_key(std::span<const std::byte> body) noexcept
    -> std::expected<DropKey, BodyError>;

[[nodiscard]] auto encode_map_chunk(const MapChunk& m)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_map_chunk(std::span<const std::byte> body) noexcept
    -> std::expected<MapChunk, BodyError>;

[[nodiscard]] auto encode_create_volume(const CreateVolume& c)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_create_volume(std::span<const std::byte> body) noexcept
    -> std::expected<CreateVolume, BodyError>;

[[nodiscard]] auto encode_delete_volume(const DeleteVolume& d)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_delete_volume(std::span<const std::byte> body) noexcept
    -> std::expected<DeleteVolume, BodyError>;

[[nodiscard]] auto encode_rewrap_volume(const RewrapVolume& v)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_rewrap_volume(std::span<const std::byte> body) noexcept
    -> std::expected<RewrapVolume, BodyError>;

// The returned buffers of the first two hold keys: the caller wipes them.
[[nodiscard]] auto encode_set_tunnel_key(const SetTunnelKey& k)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_set_tunnel_key(std::span<const std::byte> body) noexcept
    -> std::expected<SetTunnelKey, BodyError>;

[[nodiscard]] auto encode_set_tunnel_peer(const SetTunnelPeer& p)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_set_tunnel_peer(std::span<const std::byte> body) noexcept
    -> std::expected<SetTunnelPeer, BodyError>;

[[nodiscard]] auto encode_remove_tunnel_peer(const RemoveTunnelPeer& r)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_remove_tunnel_peer(std::span<const std::byte> body) noexcept
    -> std::expected<RemoveTunnelPeer, BodyError>;

// replica_config and volume_op bodies: the frame itself, a view into the
// body. Only its size is checked here; the role decodes and verifies it.
[[nodiscard]] auto encode_replica_config_frame(std::span<const std::byte> frame)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_replica_config_frame(std::span<const std::byte> body) noexcept
    -> std::expected<std::span<const std::byte>, BodyError>;
// vpc_config bodies, the same way.
[[nodiscard]] auto encode_volume_op_frame(std::span<const std::byte> frame)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_volume_op_frame(std::span<const std::byte> body) noexcept
    -> std::expected<std::span<const std::byte>, BodyError>;

[[nodiscard]] auto encode_lease_grant(const LeaseGrant& g)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_lease_grant(std::span<const std::byte> body) noexcept
    -> std::expected<LeaseGrant, BodyError>;

[[nodiscard]] auto encode_report_request(const ReportRequest& r)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_report_request(std::span<const std::byte> body) noexcept
    -> std::expected<ReportRequest, BodyError>;

[[nodiscard]] auto encode_usage_request(std::uint16_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_usage_request(std::span<const std::byte> body) noexcept
    -> std::expected<std::uint16_t, BodyError>;

// function_inventory and health requests have empty bodies.
[[nodiscard]] auto decode_empty(std::span<const std::byte> body) noexcept
    -> std::expected<void, BodyError>;

// ---- Responses ------------------------------------------------------------

struct InventoryEntry {
    FunctionNumber fn{0};
    FunctionType type{FunctionType::nic_vf};

    friend auto operator==(const InventoryEntry&, const InventoryEntry&) -> bool = default;
};

struct Inventory {
    Role role{Role::net};
    Vtep vtep{};
    std::vector<InventoryEntry> functions;  // strictly increasing fn

    friend auto operator==(const Inventory&, const Inventory&) -> bool = default;
};

struct Health {
    HealthState state{HealthState::ok};
    std::uint16_t fault_code{0};
    std::uint32_t uptime_seconds{0};

    friend auto operator==(const Health&, const Health&) -> bool = default;
};

// One NIC attachment's cumulative group meter, as a network role keeps it
// (oar-net VSwitch GroupUsage).
struct UsageEntry {
    NicId nic_id{0};
    std::uint32_t vni{0};
    bool detached{false};
    std::uint64_t attachment{0};
    std::uint64_t frames{0};
    std::uint64_t bytes{0};
    std::uint64_t replicas_remote{0};
    std::uint64_t replica_bytes_remote{0};
    std::uint64_t replicas_local{0};
    std::uint64_t replica_bytes_local{0};
    std::uint64_t drop_policy{0};
    std::uint64_t drop_rate{0};
    std::uint64_t drop_fanout{0};

    friend auto operator==(const UsageEntry&, const UsageEntry&) -> bool = default;
};

// One NIC attachment's cumulative security group meter, as a network role
// keeps it (oar-net SecurityMeter; flows_in_use is a gauge).
struct SecurityUsageEntry {
    NicId nic_id{0};
    std::uint32_t vni{0};
    bool detached{false};
    std::uint64_t attachment{0};
    std::uint64_t allowed_out{0};
    std::uint64_t allowed_in{0};
    std::uint64_t drop_out_rule{0};
    std::uint64_t drop_in_rule{0};
    std::uint64_t drop_no_group{0};
    std::uint64_t drop_fragment{0};
    std::uint64_t drop_flow_limit{0};
    std::uint64_t drop_flow_budget{0};
    std::uint64_t flows_evicted{0};
    std::uint32_t flows_in_use{0};

    friend auto operator==(const SecurityUsageEntry&, const SecurityUsageEntry&) -> bool = default;
};

template<typename Entry> struct BasicUsagePage {
    std::uint16_t total{0};  // entries in the whole snapshot
    std::vector<Entry> entries;

    friend auto operator==(const BasicUsagePage&, const BasicUsagePage&) -> bool = default;
};
using UsagePage = BasicUsagePage<UsageEntry>;
using SecurityUsagePage = BasicUsagePage<SecurityUsageEntry>;

// The role's side of group_usage and security_usage paging. `snapshot` is
// called on cursor 0 and returns every meter (attached NICs, then final
// readings of NICs detached since its last call, which it forgets). Final
// readings of a snapshot whose last page was never read are carried into
// the next one.
template<typename Entry, std::size_t PageSize> class BasicUsagePager {
public:
    using Snapshot = std::vector<Entry>;
    using Page = BasicUsagePage<Entry>;

    template<typename F>
    auto page(std::uint16_t cursor, F&& snapshot) -> std::expected<Page, Status> {
        if (cursor == 0) {
            take(std::forward<F>(snapshot)());
        }
        return serve(cursor);
    }

private:
    static auto key(const Entry& e) noexcept -> std::pair<NicId, std::uint64_t> {
        return {e.nic_id, e.attachment};
    }

    auto take(Snapshot fresh) -> void {
        if (_open) {
            // The last read stopped part way: its final readings were
            // taken from the switch already, so they must not be lost.
            for (const auto& e : _snapshot) {
                if (e.detached) {
                    fresh.push_back(e);
                }
            }
        }
        std::ranges::sort(fresh, {}, key);
        const auto dup = std::ranges::unique(fresh, {}, key);
        fresh.erase(dup.begin(), dup.end());
        if (fresh.size() > max_usage_entries) {
            // Keep final readings first: they cannot be read again.
            std::ranges::stable_partition(fresh, [](const Entry& e) { return e.detached; });
            fresh.resize(max_usage_entries);
            std::ranges::sort(fresh, {}, key);
        }
        _snapshot = std::move(fresh);
        _open = true;
    }

    auto serve(std::uint16_t cursor) -> std::expected<Page, Status> {
        const std::size_t total = _snapshot.size();
        if (!_open || cursor > total || (cursor == total && cursor != 0)) {
            return std::unexpected(Status::bad_request);
        }
        const std::size_t count = std::min(PageSize, total - cursor);
        Page page{.total = static_cast<std::uint16_t>(total), .entries = {}};
        const auto first = _snapshot.begin() + cursor;
        page.entries.assign(first, first + static_cast<std::ptrdiff_t>(count));
        if (cursor + count == total) {
            _open = false;
        }
        return page;
    }

    Snapshot _snapshot;
    bool _open{false};  // a snapshot whose last page has not been served
};
using UsagePager = BasicUsagePager<UsageEntry, max_usage_page>;
using SecurityUsagePager = BasicUsagePager<SecurityUsageEntry, max_security_usage_page>;

// An edge role's table state (edge_status), as report kind 22 carries it.
struct EdgeStatus {
    std::uint64_t epoch{0};
    std::uint64_t snapshot_id{0};
    std::uint64_t applied_sequence{0};
    std::uint32_t entries{0};
    std::uint32_t capacity{0};
    bool gap{false};
    bool overflow{false};

    friend auto operator==(const EdgeStatus&, const EdgeStatus&) -> bool = default;
};

struct EdgeUsagePage {
    std::uint32_t total{0};  // entries in the whole snapshot
    std::vector<proto::EdgeUsageEntry> entries;

    friend auto operator==(const EdgeUsagePage&, const EdgeUsagePage&) -> bool = default;
};

// The role's side of edge_usage paging: `snapshot` is called on cursor 0
// and returns every meter in (family, address) order; later cursors page
// through that snapshot. Meters are cumulative since the role's epoch, so
// a read that stops part way loses nothing: the next one starts over.
class EdgeUsagePager {
public:
    using Snapshot = std::vector<proto::EdgeUsageEntry>;

    template<typename F>
    auto page(std::uint32_t cursor, F&& snapshot) -> std::expected<EdgeUsagePage, Status> {
        if (cursor == 0) {
            take(std::forward<F>(snapshot)());
        }
        return serve(cursor);
    }

private:
    auto take(Snapshot fresh) -> void;
    auto serve(std::uint32_t cursor) -> std::expected<EdgeUsagePage, Status>;

    Snapshot _snapshot;
    bool _open{false};
};

struct NatUsagePage {
    std::uint32_t total{0};  // entries in the whole snapshot
    std::uint64_t epoch{0};  // the role's; non-zero
    std::vector<proto::NatUsageEntry> entries;

    friend auto operator==(const NatUsagePage&, const NatUsagePage&) -> bool = default;
};

// The role's side of nat_usage paging, like EdgeUsagePager: `snapshot` is
// called on cursor 0 and returns every gateway's meter; later cursors page
// through it. Every page carries `epoch`, which the role draws when it
// starts.
class NatUsagePager {
public:
    using Snapshot = std::vector<proto::NatUsageEntry>;

    // `epoch` must be non-zero.
    explicit NatUsagePager(std::uint64_t epoch) noexcept : _epoch{epoch} {}

    template<typename F>
    auto page(std::uint32_t cursor, F&& snapshot) -> std::expected<NatUsagePage, Status> {
        if (cursor == 0) {
            take(std::forward<F>(snapshot)());
        }
        return serve(cursor);
    }

    [[nodiscard]] auto epoch() const noexcept -> std::uint64_t { return _epoch; }

private:
    auto take(Snapshot fresh) -> void;
    auto serve(std::uint32_t cursor) -> std::expected<NatUsagePage, Status>;

    std::uint64_t _epoch;
    Snapshot _snapshot;
    bool _open{false};
};

struct StreamStatusPage {
    std::uint32_t total{0};  // VNIs in the whole snapshot
    proto::StreamRoleStatus role;
    std::vector<proto::StreamVniStatus> entries;

    friend auto operator==(const StreamStatusPage&, const StreamStatusPage&) -> bool = default;
};

// The role's side of stream_status paging, like NatUsagePager: `snapshot`
// is called on cursor 0 and returns the role's head and every VNI; later
// cursors page through it, each page repeating the head.
class StreamStatusPager {
public:
    struct Snapshot {
        proto::StreamRoleStatus role;
        std::vector<proto::StreamVniStatus> vnis;
    };

    template<typename F>
    auto page(std::uint32_t cursor, F&& snapshot) -> std::expected<StreamStatusPage, Status> {
        if (cursor == 0) {
            take(std::forward<F>(snapshot)());
        }
        return serve(cursor);
    }

private:
    auto take(Snapshot fresh) -> void;
    auto serve(std::uint32_t cursor) -> std::expected<StreamStatusPage, Status>;

    Snapshot _snapshot;
    bool _open{false};
};

// One NIC's snooped join of one multicast group (oar-net VSwitch
// Membership), as group_membership lists it.
struct MembershipEntry {
    NicId nic_id{0};
    std::uint32_t vni{0};
    bool ipv6{false};
    std::array<std::byte, 16> group{};  // IPv4 in the first four bytes, the rest zero

    friend auto operator==(const MembershipEntry&, const MembershipEntry&) -> bool = default;
};

struct MembershipRequest {
    std::uint16_t cursor{0};
    // The generation helm last read whole; cursor 0 with a matching
    // generation is answered "unchanged" without a snapshot.
    std::optional<std::uint32_t> since;

    friend auto operator==(const MembershipRequest&, const MembershipRequest&) -> bool = default;
};

struct MembershipPage {
    std::uint32_t generation{0};  // of the snapshot the page is from
    bool unchanged{false};        // only on cursor 0: total and entries are empty
    std::uint16_t total{0};
    std::vector<MembershipEntry> entries;

    friend auto operator==(const MembershipPage&, const MembershipPage&) -> bool = default;
};

// The role's side of group_membership paging. `generation` names the
// role's current join list (it changes whenever the list does); cursor 0
// answers unchanged when it equals the request's `since`, and otherwise
// takes a fresh snapshot from `snapshot`, which later pages are served
// from. A snapshot larger than max_memberships is cut to it.
class MembershipPager {
public:
    using Snapshot = std::vector<MembershipEntry>;

    template<typename F>
    auto page(const MembershipRequest& request, std::uint32_t generation, F&& snapshot)
        -> std::expected<MembershipPage, Status> {
        if (request.cursor == 0) {
            if (request.since == generation) {
                return MembershipPage{
                    .generation = generation, .unchanged = true, .total = 0, .entries = {}};
            }
            take(generation, std::forward<F>(snapshot)());
        }
        return serve(request.cursor);
    }

private:
    auto take(std::uint32_t generation, Snapshot fresh) -> void;
    auto serve(std::uint16_t cursor) -> std::expected<MembershipPage, Status>;

    std::uint32_t _generation{0};
    Snapshot _snapshot;
    bool _open{false};
};

// The role's side of hold_reports: the reports it has not yet seen helm
// read whole, oldest first, at most `limit` (older ones are dropped and
// counted: a status report supersedes them, and faults repeat).
class ReportQueue {
public:
    explicit ReportQueue(std::size_t limit = 1024) : _limit{limit} {}

    // `report` is an encoded proto::Report numbered `seq` (non-zero, never
    // repeated); empty or larger than max_role_report is refused.
    auto push(std::uint64_t seq, std::vector<std::byte> report) -> bool;
    // Drops the oldest report if it is `request.ack`, then answers with a
    // chunk of the oldest left (valid until the next call).
    auto serve(const ReportRequest& request) -> std::expected<ReportChunk, Status>;

    [[nodiscard]] auto size() const noexcept -> std::size_t { return _reports.size(); }
    [[nodiscard]] auto dropped() const noexcept -> std::uint64_t { return _dropped; }

private:
    struct Entry {
        std::uint64_t seq{0};
        std::vector<std::byte> bytes;
    };
    std::size_t _limit;
    std::deque<Entry> _reports;
    std::uint64_t _dropped{0};
};

// A decoded response head. `body` is what follows it, empty unless status is ok.
struct ResponseView {
    Status status{Status::ok};
    std::span<const std::byte> body;
};

// A response with the given status and (only for ok) body.
[[nodiscard]] auto encode_response(Status status, std::span<const std::byte> body = {})
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_response(std::span<const std::byte> response) noexcept
    -> std::expected<ResponseView, BodyError>;

// Inventory and health bodies, as carried after an ok head.
[[nodiscard]] auto encode_inventory(const Inventory& inv)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_inventory(std::span<const std::byte> body)
    -> std::expected<Inventory, BodyError>;

// group_usage page bodies. decode checks the page against the cursor
// it answers.
[[nodiscard]] auto encode_usage_page(const UsagePage& page, std::uint16_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_usage_page(std::span<const std::byte> body, std::uint16_t cursor)
    -> std::expected<UsagePage, BodyError>;
// security_usage page bodies (the request is group_usage's).
[[nodiscard]] auto encode_security_usage_page(const SecurityUsagePage& page, std::uint16_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_security_usage_page(std::span<const std::byte> body, std::uint16_t cursor)
    -> std::expected<SecurityUsagePage, BodyError>;
// edge_status and edge_usage bodies. decode_edge_usage_page checks the
// page against the cursor it answers.
[[nodiscard]] auto encode_edge_status(const EdgeStatus& status)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_edge_status(std::span<const std::byte> body)
    -> std::expected<EdgeStatus, BodyError>;
[[nodiscard]] auto encode_edge_usage_request(std::uint32_t cursor) -> std::vector<std::byte>;
[[nodiscard]] auto decode_edge_usage_request(std::span<const std::byte> body) noexcept
    -> std::expected<std::uint32_t, BodyError>;
[[nodiscard]] auto encode_edge_usage_page(const EdgeUsagePage& page, std::uint32_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_edge_usage_page(std::span<const std::byte> body, std::uint32_t cursor)
    -> std::expected<EdgeUsagePage, BodyError>;
// nat_usage bodies. decode_nat_usage_page checks the page against the
// cursor it answers.
[[nodiscard]] auto encode_nat_usage_request(std::uint32_t cursor) -> std::vector<std::byte>;
[[nodiscard]] auto decode_nat_usage_request(std::span<const std::byte> body) noexcept
    -> std::expected<std::uint32_t, BodyError>;
[[nodiscard]] auto encode_nat_usage_page(const NatUsagePage& page, std::uint32_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_nat_usage_page(std::span<const std::byte> body, std::uint32_t cursor)
    -> std::expected<NatUsagePage, BodyError>;
// stream_status bodies. decode_stream_status_page checks the page against
// the cursor it answers.
[[nodiscard]] auto encode_stream_status_request(std::uint32_t cursor) -> std::vector<std::byte>;
[[nodiscard]] auto decode_stream_status_request(std::span<const std::byte> body) noexcept
    -> std::expected<std::uint32_t, BodyError>;
[[nodiscard]] auto encode_stream_status_page(const StreamStatusPage& page, std::uint32_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_stream_status_page(std::span<const std::byte> body, std::uint32_t cursor)
    -> std::expected<StreamStatusPage, BodyError>;
// group_membership bodies. decode_membership_page checks the page against
// the cursor that asked for it.
[[nodiscard]] auto encode_membership_request(const MembershipRequest& request)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_membership_request(std::span<const std::byte> body) noexcept
    -> std::expected<MembershipRequest, BodyError>;
[[nodiscard]] auto encode_membership_page(const MembershipPage& page, std::uint16_t cursor)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_membership_page(std::span<const std::byte> body, std::uint16_t cursor)
    -> std::expected<MembershipPage, BodyError>;
// group_members chunks use the map_update chunk format (MapChunk).

// hold_reports chunk bodies.
[[nodiscard]] auto encode_report_chunk(const ReportChunk& c)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_report_chunk(std::span<const std::byte> body) noexcept
    -> std::expected<ReportChunk, BodyError>;

// eject requests and answers.
[[nodiscard]] auto encode_eject(const Eject& e) -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_eject(std::span<const std::byte> body) noexcept
    -> std::expected<Eject, BodyError>;
[[nodiscard]] auto encode_eject_answer(EjectState s)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_eject_answer(std::span<const std::byte> body) noexcept
    -> std::expected<EjectState, BodyError>;

// copy_volume requests and answers. A start needs both keys and non-zero
// IDs, attachment and generation; query and release take no keys. An
// answer's failure is none unless its state is failed, and its done and
// written bytes never pass its total.
[[nodiscard]] auto encode_copy_volume(const CopyVolume& c)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_copy_volume(std::span<const std::byte> body) noexcept
    -> std::expected<CopyVolume, BodyError>;
[[nodiscard]] auto encode_copy_answer(const CopyAnswer& a)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_copy_answer(std::span<const std::byte> body) noexcept
    -> std::expected<CopyAnswer, BodyError>;

// cert_request answer bodies.
[[nodiscard]] auto encode_cert_answer(const CertAnswer& a)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_cert_answer(std::span<const std::byte> body) noexcept
    -> std::expected<CertAnswer, BodyError>;

// One instance secret in the clear (instance_secrets). `value` is secret:
// whoever holds one wipes it (secure_zero) before letting it go.
struct InstanceSecretValue {
    std::string name;
    std::vector<std::byte> value;
    friend auto operator==(const InstanceSecretValue&, const InstanceSecretValue&)
        -> bool = default;
};

struct InstanceSecrets {
    NicId nic_id{0};
    std::uint64_t vm_id{0};
    std::vector<InstanceSecretValue> secrets;  // names strictly ascending; empty removes
    friend auto operator==(const InstanceSecrets&, const InstanceSecrets&) -> bool = default;
};

// instance_secrets frames. Neither wipes its input; the encoder's output
// and the decoder's values hold the secrets.
[[nodiscard]] auto encode_instance_secrets(const InstanceSecrets& s)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_instance_secrets(std::span<const std::byte> frame)
    -> std::expected<InstanceSecrets, BodyError>;
// Wipes every value and empties the list.
auto wipe(InstanceSecrets& s) noexcept -> void;

// One object store as helm sends it (image_stores): the text of its image
// store file and the certificates of the CA file that names, if any.
// `text` can hold a secret key: whoever holds one wipes it.
struct ImageStoreEntry {
    std::uint16_t id{0};
    std::string text;
    std::string ca_pem;
    friend auto operator==(const ImageStoreEntry&, const ImageStoreEntry&) -> bool = default;
};

struct ImageStores {
    std::vector<ImageStoreEntry> stores;  // IDs strictly ascending; empty: none
    friend auto operator==(const ImageStores&, const ImageStores&) -> bool = default;
};

// image_stores frames. Neither wipes its input; the encoder's output and
// the decoder's texts hold the secrets.
[[nodiscard]] auto encode_image_stores(const ImageStores& s)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_image_stores(std::span<const std::byte> frame)
    -> std::expected<ImageStores, BodyError>;
// Wipes every text and certificate and empties the table.
auto wipe(ImageStores& s) noexcept -> void;

// A board's identity (.kiro/specs/server-provisioning/ Requirement 6.1):
// its serial and firmware, and for a storage role each drive it serves.
// helm puts them in its hardware_identity report.
inline constexpr std::size_t role_identity_fixed_size = 6 + (2 * proto::identity_text_size);
inline constexpr std::size_t role_drive_size = proto::identity_text_size + 8;
inline constexpr std::size_t max_role_drives = proto::max_identity_drives;

struct RoleDrive {
    proto::IdentityText serial{};
    std::uint64_t size_bytes{0};
    friend auto operator==(const RoleDrive&, const RoleDrive&) -> bool = default;
};

struct RoleIdentity {
    proto::IdentityText serial{};
    proto::IdentityText firmware{};
    std::vector<RoleDrive> drives;  // strictly increasing serial
    friend auto operator==(const RoleIdentity&, const RoleIdentity&) -> bool = default;
};

[[nodiscard]] auto encode_role_identity(const RoleIdentity& identity)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_role_identity(std::span<const std::byte> body)
    -> std::expected<RoleIdentity, BodyError>;

// A role process's identity options, shared by every role's command line:
//   --serial TEXT         the board's serial (required for an identity)
//   --firmware TEXT       its firmware version
//   --drive-serial SERIAL:BYTES  a drive the role serves (repeatable)
// Empty when `flag` is none of them; false when its value is bad; true
// when it was taken into `out`.
[[nodiscard]] auto parse_identity_option(std::string_view flag, std::string_view value,
                                         RoleIdentity& out) -> std::optional<bool>;
// An identity a role can answer with: a serial, valid text, drives in
// serial order (what parse_identity_option builds once --serial is given).
[[nodiscard]] auto valid_role_identity(const RoleIdentity& identity) -> bool;

// The storage target on a BlueField-2 card (.kiro/specs/dpu-profiles/
// design "Guest volumes on a BlueField-2"): helm tells the net role which
// of the target's ports a guest NIC may reach, from the interfaces of the
// volumes attached to the NIC's VM (iSCSI for iscsi, NVMe/TCP for
// nvme_tcp). Each request replaces the NIC's ports; 0 closes the target
// to it. The answer is the status alone: unknown_function when the
// function is not a NIC the role serves, unsupported from a role without
// a storage target.
enum class StoragePort : std::uint8_t {
    iscsi = 0x01,     // 3260
    nvme_tcp = 0x02,  // 4420
};
inline constexpr std::uint8_t storage_port_mask = 0x03;
inline constexpr std::size_t storage_access_request_size = 4;

struct StorageAccessRequest {
    FunctionNumber fn{0};
    std::uint8_t ports{0};  // StoragePort bits

    [[nodiscard]] auto allows(StoragePort p) const noexcept -> bool {
        return (ports & std::to_underlying(p)) != 0;
    }
    friend auto operator==(const StorageAccessRequest&, const StorageAccessRequest&)
        -> bool = default;
};

// The storage port a guest block interface needs, or 0 for one served
// without the storage target (virtio-blk, NVMe).
[[nodiscard]] constexpr auto storage_port_of(proto::GuestBlockInterface i) noexcept
    -> std::uint8_t {
    switch (i) {
        case proto::GuestBlockInterface::iscsi:
            return std::to_underlying(StoragePort::iscsi);
        case proto::GuestBlockInterface::nvme_tcp:
            return std::to_underlying(StoragePort::nvme_tcp);
        default:
            return 0;
    }
}

[[nodiscard]] auto encode_storage_access(const StorageAccessRequest& r)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_storage_access(std::span<const std::byte> body) noexcept
    -> std::expected<StorageAccessRequest, BodyError>;

// Held functions (bluefield2-control-card task 12, Requirement 8.5): what
// a role still serves for a VM. A helm that restarted in place knows no VM
// and would clean every function its roles list, cutting each running
// guest off; it asks instead, and adopts each held function whose VM hull
// still runs. A role that predates the request answers unsupported, and
// helm cleans as before.
inline constexpr std::size_t held_functions_request_size = 4;
inline constexpr std::size_t held_functions_head_size = 8;
inline constexpr std::size_t held_function_size = 16;
inline constexpr std::size_t max_held_functions = 250;
static_assert(response_head_size + held_functions_head_size +
                  (max_held_functions * held_function_size) <=
              max_body_size);

struct HeldFunction {
    FunctionNumber fn{0};
    FunctionType type{FunctionType::nic_vf};
    VmId vm_id{0};
    friend auto operator==(const HeldFunction&, const HeldFunction&) -> bool = default;
};

struct HeldFunctions {
    std::vector<HeldFunction> functions;  // strictly increasing fn
    bool more{false};                     // ask again from functions.back().fn + 1
    friend auto operator==(const HeldFunctions&, const HeldFunctions&) -> bool = default;
};

[[nodiscard]] auto encode_held_functions_request(FunctionNumber from_fn) -> std::vector<std::byte>;
[[nodiscard]] auto decode_held_functions_request(std::span<const std::byte> body) noexcept
    -> std::expected<FunctionNumber, BodyError>;
// `from_fn` is the request's: decode refuses an entry below it.
[[nodiscard]] auto encode_held_functions(const HeldFunctions& held, FunctionNumber from_fn)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_held_functions(std::span<const std::byte> body, FunctionNumber from_fn)
    -> std::expected<HeldFunctions, BodyError>;
// One page of `held` (strictly increasing fn) from from_fn on, as a role
// answers.
[[nodiscard]] auto page_held_functions(std::span<const HeldFunction> held, FunctionNumber from_fn)
    -> HeldFunctions;

// Target functions (.kiro/specs/storage-vm-nvme/ task 17, Requirement 14;
// dpu-profiles task 8 on a card): a blk role that runs the storage target
// serves NVMe/TCP and iSCSI attachments as functions numbered with
// target_function_bit set, listed in its inventory after its emulated
// functions, though no device stands behind them (hull plugs nothing for
// one). The controller names a free one per attachment, and helm drives
// it as any blk function: prepare_function names
// interface nvme_tcp or iscsi, target_access says who may log in,
// deliver_key brings the target up (and, as for a controller, nothing
// before it), clean_function takes it down. target_access comes before
// the first key and may not change a target that is up (busy).
inline constexpr FunctionNumber target_function_bit = 0x8000;
[[nodiscard]] constexpr auto is_target_function(FunctionNumber fn) noexcept -> bool {
    return (fn & target_function_bit) != 0;
}
[[nodiscard]] constexpr auto target_index(FunctionNumber fn) noexcept -> std::uint16_t {
    return static_cast<std::uint16_t>(fn & ~target_function_bit);
}

// Who may log in to a target function, with the secrets helm drew for the
// attachment (the guest gets the same through hull's launch parameters):
//   nvme_tcp  name = the host NQN, secret = its DH-HMAC-CHAP secret
//             (DHHC-1 form), peer_secret = the controller's for
//             bidirectional authentication or empty; no users.
//   iscsi     name = the initiator name, user/secret = the CHAP name and
//             secret the initiator sends, peer_user/peer_secret = mutual
//             CHAP's (both or neither).
// Every field is 1 to 255 printable ASCII bytes (empty where it may be
// left out). The views point into the encoder's caller or into the
// received message, which both ends wipe (it carries secrets).
inline constexpr std::size_t target_access_head_size = 16;
inline constexpr std::size_t max_target_access_field = 255;

struct TargetAccess {
    FunctionNumber fn{target_function_bit};
    proto::GuestBlockInterface interface{proto::GuestBlockInterface::nvme_tcp};
    std::string_view name;
    std::string_view user{};
    std::string_view secret;
    std::string_view peer_user{};
    std::string_view peer_secret{};

    friend auto operator==(const TargetAccess&, const TargetAccess&) -> bool = default;
};

[[nodiscard]] auto encode_target_access(const TargetAccess& a)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_target_access(std::span<const std::byte> body) noexcept
    -> std::expected<TargetAccess, BodyError>;

// The guest's half of an NVMe/TCP or iSCSI attachment (storage-vm-nvme
// task 17, Requirement 14.3): helm sends the logins it drew for the
// attachment (the same TargetAccess the blk role got, its fn the target
// function) to each NIC function of the VM on its net role, which serves
// them to that NIC's guest through instance metadata (oar/net/
// metadata_http.hpp, /<version>/storage-logins/) until helm removes them
// (no access) or the role cleans the NIC. The body carries secrets, so
// both ends wipe it.
inline constexpr std::size_t storage_login_head_size = 16;
inline constexpr std::size_t max_storage_logins_per_nic = 16;

struct StorageLogin {
    FunctionNumber fn{0};  // the NIC function
    VolumeId volume_id{0};
    std::optional<TargetAccess> access{};  // none: remove the volume's login

    friend auto operator==(const StorageLogin&, const StorageLogin&) -> bool = default;
};

[[nodiscard]] auto encode_storage_login(const StorageLogin& l)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_storage_login(std::span<const std::byte> body) noexcept
    -> std::expected<StorageLogin, BodyError>;

// Media sanitize (.kiro/specs/server-provisioning/ Requirement 5.3): helm
// asks each storage role to sanitize every drive it serves (NVMe Sanitize
// with crypto erase, else block erase) at decommission. A sanitize runs
// for minutes to hours, so `start` begins it (or reports the one already
// running or finished) and `query` asks how it stands; both answer with
// the state, and once done with every drive's result by serial, drives
// that could not be sanitized included.
enum class SanitizeOp : std::uint8_t {
    start = 1,
    query = 2,
};
enum class SanitizeState : std::uint8_t {
    running = 1,
    done = 2,
};

inline constexpr std::size_t sanitize_request_size = 8;
inline constexpr std::size_t sanitize_fixed_size = 6;
inline constexpr std::size_t sanitize_drive_size = proto::identity_text_size + 8;

struct DriveSanitize {
    proto::IdentityText serial{};
    proto::SanitizeResult result{proto::SanitizeResult::failed};
    friend auto operator==(const DriveSanitize&, const DriveSanitize&) -> bool = default;
};

struct SanitizeStatus {
    SanitizeState state{SanitizeState::running};
    std::vector<DriveSanitize> drives;  // empty while running; strictly increasing serial
    friend auto operator==(const SanitizeStatus&, const SanitizeStatus&) -> bool = default;
};

[[nodiscard]] auto encode_sanitize_request(SanitizeOp op) -> std::vector<std::byte>;
[[nodiscard]] auto decode_sanitize_request(std::span<const std::byte> body)
    -> std::expected<SanitizeOp, BodyError>;
[[nodiscard]] auto encode_sanitize_status(const SanitizeStatus& status)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_sanitize_status(std::span<const std::byte> body)
    -> std::expected<SanitizeStatus, BodyError>;

[[nodiscard]] auto encode_health(const Health& h)
    -> std::expected<std::vector<std::byte>, BodyError>;
[[nodiscard]] auto decode_health(std::span<const std::byte> body) noexcept
    -> std::expected<Health, BodyError>;

}  // namespace ak::helm::oar
