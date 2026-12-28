// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Shared pieces of the controller wire formats (.kiro/specs/controller-interface/):
// the error type, the Ed25519 sizes, and the key ID rule.
//
// src/proto/ is header-only and depends only on src/common/wire.hpp, so the
// controller (kythira's EC2 module) can include it without linking any
// antikythera library. It encodes and decodes frames and says which bytes
// are signed; it never signs or verifies. Signing is the controller's job
// (kythira's HSM/KMS) and verification is the receiver's (hull for slots,
// oar-net for mapping updates and tunnel peer sets), each with its own Ed25519
// implementation.
//
// All multi-byte fields are little-endian, matching the mailbox slot.

#include <cstddef>
#include <cstdint>

#include "common/wire.hpp"

namespace ak::proto {

// Controller signing key ID (Requirement 1.3). 0 means "unsigned" and is
// never valid on a frame the controller signs, as in the mailbox slot.
using KeyId = std::uint16_t;
inline constexpr KeyId no_key_id = 0;

inline constexpr std::size_t ed25519_signature_size = 64;

enum class DecodeError : std::uint8_t {
    truncated,                // the frame ended before a field did
    trailing_bytes,           // bytes after the end of the frame
    bad_magic,                //
    bad_version,              // a frame format version this code does not speak
    bad_key_id,               // key_id is no_key_id
    key_id_mismatch,          // envelope key_id differs from the slot header's key_id
    bad_server_id,            // server_id 0 (never allocated)
    reserved_not_zero,        // a reserved byte is non-zero
    bad_vni,                  // VNI 0 or wider than 24 bits
    bad_map_version,          // mapping version 0 (versions start at 1)
    too_many_entries,         // more than max_map_entries
    bad_nic_id,               // NIC ID 0
    nic_ids_not_ascending,    // entries not in strictly increasing NIC ID order
    bad_mac,                  // MAC not a locally administered unicast address
    bad_vtep,                 // owner VTEP address unspecified (all zero) or multicast
    bad_report_seq,           // report sequence number 0
    bad_boot_id,              // inventory boot ID 0
    bad_id,                   // a VM, volume or command identifier that must be non-zero is 0
    unknown_value,            // an enum field holds a value the protocol does not define
    bad_capacity,             // a free count larger than its total
    not_ascending,            // a list that must be in strictly increasing key order is not
    bad_owner,                // a function's owner VM disagrees with its state
    bad_record_type,          // a link record type this code does not speak
    record_too_large,         // a link record longer than max_record_payload
    too_many_addresses,       // more than max_guest_addresses of one family
    bad_guest_address,        // a guest address that is not unicast
    addresses_not_ascending,  // guest addresses not in strictly increasing order
    unknown_address_nic,      // a guest address owned by a NIC not in the mapping
    server_id_mismatch,       // envelope server_id differs from the slot header's server_id
    bad_policy_version,       // group policy version 0 (versions start at 1)
    bad_group_limits,         // group policy limits that do not fit its mode or bounds
    bad_epoch,                // volume epoch 0 (epochs start at 1)
    bad_block_size,           // a volume block size other than 512 or 4096
    bad_member,               // a replica member with no endpoint, port or replica_gen
    bad_roles,                // replica roles break the one-primary rule
    too_many_members,         // no members, or more than max_replica_members
    too_many_attachments,     // more than max_volume_attachments
    bad_attachment_mode,      // more than one read-write attachment without multi_attach
    bad_qos,                  // a QoS limit of 0, or a burst below its baseline
    bad_source,               // a volume source whose fields do not fit its kind
    bad_peers_version,        // tunnel peer set version 0 (versions start at 1)
    bad_public_key,           // a tunnel public key is all zero
    duplicate_public_key,     // two tunnel peers share a public key
    bad_header_crc,           // a hold frame header whose CRC32C does not match
    bad_block_range,          // a block count or LBA range a hold opcode does not allow
    bad_payload_size,         // a hold payload whose length does not fit its opcode
    bad_hold_direction,       // a hold flag or status that does not fit the opcode's direction
    bad_der,                  // a certificate or CSR field that is not DER SEQUENCEs
    bad_config_version,       // VPC config version 0 (versions start at 1)
    bad_vpc_config,           // a VPC prefix, gateway, domain or lease outside its rules
    bad_route,                // a route with host bits, a bad length, or breaking its table's rules
    bad_members_version,      // group member list version 0 (versions start at 1)
    bad_group,                // a group address that is not a replicable multicast group
    bad_metadata_version,     // instance metadata version 0 (versions start at 1)
    bad_metadata,             // an instance metadata string, option or user data outside its rules
    bad_stripe,               // a stripe unit or stripe width outside its bounds
    bad_redirect,             // a hold v2 redirect whose leader fields disagree with each other
    bad_group_members,        // a stripe group's member kinds break the layout rules
    bad_mirror,               // mirror fields that disagree with the mirror flags
    bad_generation,           // standing set generation or power policy version 0
    bad_standing_entry,  // a standing instance's commands, volumes, NICs or secrets break the rules
    bad_power_policy,    // a power-on policy tier or delay outside its rules
    bad_text,            // a fixed text field that is not printable ASCII padded with zeros
    bad_security_rule,   // a security group rule outside its rules
    bad_security_policy,  // a security group, member or tracking entry outside its rules
    bad_validity,         // a credential's not_before is not before its not_after
    bad_list_version,     // revocation list version 0 (versions start at 1)
    bad_cell_key,         // a regional network key certificate naming a cell
    bad_batch_proof,      // a batch trailer deeper than 12 levels or an index outside its depth
    bad_gateway,          // a VPC gateway, its addresses or port blocks outside their rules
    bad_edge_mapping,     // an edge mapping part, sequence or entry outside its rules
    bad_frame_size,       // a frame notice's size is 0 or over max_notice_frame_size
    bad_stream_header,    // VPC stream kind, part, snapshot or sequence fields that disagree
    bad_stream_record,    // a VPC stream record body that breaks its type's rules
    bad_edge_group,       // an edge group's IDs, roles or prefixes outside their rules
    bad_card,             // BlueField card uses, slots or readings that break their rules
    bad_helm_group,       // helm guest counts, states or images that break their rules
    bad_storage_vm,       // storage VM numbers, counts or interfaces that break their rules
    bad_service_vm,       // a service VM layout, command or result that breaks its rules
    bad_model_profile,    // a model profile's name, section lengths or digests outside its rules
};

[[nodiscard]] inline constexpr auto to_string(DecodeError e) noexcept -> const char* {
    switch (e) {
        case DecodeError::truncated:
            return "truncated";
        case DecodeError::trailing_bytes:
            return "trailing bytes";
        case DecodeError::bad_magic:
            return "bad magic";
        case DecodeError::bad_version:
            return "unsupported format version";
        case DecodeError::bad_key_id:
            return "missing key id";
        case DecodeError::key_id_mismatch:
            return "envelope key id differs from slot key id";
        case DecodeError::bad_server_id:
            return "server id 0";
        case DecodeError::server_id_mismatch:
            return "envelope server id differs from slot server id";
        case DecodeError::reserved_not_zero:
            return "reserved bytes not zero";
        case DecodeError::bad_vni:
            return "VNI 0 or wider than 24 bits";
        case DecodeError::bad_map_version:
            return "mapping version 0";
        case DecodeError::too_many_entries:
            return "too many mapping entries";
        case DecodeError::bad_nic_id:
            return "NIC id 0";
        case DecodeError::nic_ids_not_ascending:
            return "NIC ids not strictly ascending";
        case DecodeError::bad_mac:
            return "MAC not locally administered unicast";
        case DecodeError::bad_vtep:
            return "owner VTEP unspecified or multicast";
        case DecodeError::bad_report_seq:
            return "report sequence 0";
        case DecodeError::bad_boot_id:
            return "boot id 0";
        case DecodeError::bad_id:
            return "identifier 0";
        case DecodeError::unknown_value:
            return "unknown enum value";
        case DecodeError::bad_capacity:
            return "free count exceeds total";
        case DecodeError::not_ascending:
            return "list not strictly ascending";
        case DecodeError::bad_owner:
            return "function owner disagrees with its state";
        case DecodeError::bad_record_type:
            return "unknown link record type";
        case DecodeError::record_too_large:
            return "link record too large";
        case DecodeError::too_many_addresses:
            return "too many guest addresses";
        case DecodeError::bad_guest_address:
            return "guest address not unicast";
        case DecodeError::addresses_not_ascending:
            return "guest addresses not strictly ascending";
        case DecodeError::unknown_address_nic:
            return "guest address owned by a NIC not in the mapping";
        case DecodeError::bad_policy_version:
            return "policy version 0";
        case DecodeError::bad_group_limits:
            return "group policy limits do not fit its mode";
        case DecodeError::bad_epoch:
            return "volume epoch 0";
        case DecodeError::bad_block_size:
            return "block size not 512 or 4096";
        case DecodeError::bad_member:
            return "replica member without endpoint, port or replica generation";
        case DecodeError::bad_roles:
            return "replica roles break the one-primary rule";
        case DecodeError::too_many_members:
            return "no replica members, or too many";
        case DecodeError::too_many_attachments:
            return "too many volume attachments";
        case DecodeError::bad_attachment_mode:
            return "several read-write attachments without multi-attach";
        case DecodeError::bad_qos:
            return "QoS limit 0 or burst below baseline";
        case DecodeError::bad_source:
            return "volume source fields do not fit its kind";
        case DecodeError::bad_peers_version:
            return "tunnel peer set version 0";
        case DecodeError::bad_public_key:
            return "tunnel public key all zero";
        case DecodeError::duplicate_public_key:
            return "two tunnel peers share a public key";
        case DecodeError::bad_header_crc:
            return "hold header checksum mismatch";
        case DecodeError::bad_block_range:
            return "block range not allowed for the hold opcode";
        case DecodeError::bad_payload_size:
            return "hold payload length does not fit its opcode";
        case DecodeError::bad_hold_direction:
            return "hold flags or status do not fit the opcode";
        case DecodeError::bad_der:
            return "not a sequence of DER SEQUENCEs";
        case DecodeError::bad_config_version:
            return "VPC config version 0";
        case DecodeError::bad_vpc_config:
            return "VPC config field outside its rules";
        case DecodeError::bad_route:
            return "route prefix, length or kind breaks its table's rules";
        case DecodeError::bad_members_version:
            return "group members version 0";
        case DecodeError::bad_group:
            return "not a replicable multicast group";
        case DecodeError::bad_metadata_version:
            return "instance metadata version 0";
        case DecodeError::bad_metadata:
            return "instance metadata field outside its rules";
        case DecodeError::bad_stripe:
            return "stripe unit or stripe width outside its bounds";
        case DecodeError::bad_redirect:
            return "redirect leader fields disagree";
        case DecodeError::bad_group_members:
            return "stripe group member kinds break the layout rules";
        case DecodeError::bad_mirror:
            return "mirror fields disagree with the mirror flags";
        case DecodeError::bad_generation:
            return "standing generation or policy version 0";
        case DecodeError::bad_standing_entry:
            return "standing instance entry breaks its rules";
        case DecodeError::bad_power_policy:
            return "power-on policy field outside its rules";
        case DecodeError::bad_text:
            return "text field not printable ASCII padded with zeros";
        case DecodeError::bad_security_rule:
            return "security group rule outside its rules";
        case DecodeError::bad_security_policy:
            return "security group, member or tracking entry outside its rules";
        case DecodeError::bad_validity:
            return "credential validity window is empty";
        case DecodeError::bad_list_version:
            return "revocation list version is zero";
        case DecodeError::bad_cell_key:
            return "regional network key certificate names a cell";
        case DecodeError::bad_batch_proof:
            return "batch proof deeper than 12 levels or leaf index outside it";
        case DecodeError::bad_gateway:
            return "VPC gateway, address or port block outside its rules";
        case DecodeError::bad_edge_mapping:
            return "edge mapping part, sequence or entry outside its rules";
        case DecodeError::bad_frame_size:
            return "frame notice size is zero or too large";
        case DecodeError::bad_stream_header:
            return "VPC stream header fields disagree";
        case DecodeError::bad_stream_record:
            return "VPC stream record breaks its type's rules";
        case DecodeError::bad_edge_group:
            return "edge group IDs, roles or prefixes outside their rules";
        case DecodeError::bad_card:
            return "BlueField card uses, slots or readings outside their rules";
        case DecodeError::bad_helm_group:
            return "helm guest counts, states or images outside their rules";
        case DecodeError::bad_storage_vm:
            return "storage VM numbers, counts or interfaces outside their rules";
        case DecodeError::bad_service_vm:
            return "service VM layout, command or result breaks its rules";
        case DecodeError::bad_model_profile:
            return "model profile name, section lengths or digests outside their rules";
    }
    return "unknown";
}

}  // namespace ak::proto
