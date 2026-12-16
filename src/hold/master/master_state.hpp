// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Byte encodings of the master's committed state (MasterState, see
// master.hpp), for a replicated controller to keep in its log and
// snapshots: one record per server, volume, snapshot, lineage and pending
// op, so a decision commits only the records it changed, and the whole
// state as one blob. Multi-byte fields are little-endian; every record
// starts with a version byte (1). Times are signed milliseconds on the
// exporter's clock. Decoders are strict: an unknown version or enum value,
// a boolean other than 0 or 1, a short buffer or trailing bytes are
// refused, and an accepted record re-encodes to the same bytes.
//
//   server    v | server_id u64 | endpoint 16 | port u16 | rack u32 |
//             power u32 | capacity_bytes u64 | up u8 | draining u8
//   volume    v | spec | epoch u64 | flags u32 | qos | members | away |
//             attachments | retired | next_generation u32 |
//             next_replica_gen u32 | failover u8 | move | loss_possible u8 |
//             last_manifest | scrubs
//   snapshot  v | snapshot_id u64 | store_id u32 | status u8 | started i64 |
//             n u16 | n x part
//   lineage   v | lineage_id u64 | gc_wanted u8 | gc_running u8
//   op        v | the VolumeOp frame (proto/volume_op.hpp) with key_id 1
//             and a zero signature; decoded back to key_id 0
//   state     v | taken i64 | next_op u64 | then servers, volumes,
//             snapshots, lineages, ops: n u32 | n x (len u32 | record);
//             erased: n u32 | n x u64

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include "hold/master/master.hpp"

namespace ak::hold::master {

enum class StateError : std::uint8_t {
    truncated,  // the buffer ended inside a field
    bad_value,  // unknown version, enum value or boolean, or a refused op
    trailing,   // bytes after the record
};

[[nodiscard]] auto to_string(StateError e) noexcept -> const char*;

[[nodiscard]] auto encode_server_record(const ServerRecord& r) -> std::vector<std::byte>;
[[nodiscard]] auto decode_server_record(std::span<const std::byte> bytes)
    -> std::expected<ServerRecord, StateError>;

[[nodiscard]] auto encode_volume_record(const Volume& v) -> std::vector<std::byte>;
[[nodiscard]] auto decode_volume_record(std::span<const std::byte> bytes)
    -> std::expected<Volume, StateError>;

[[nodiscard]] auto encode_snapshot_record(const Snapshot& s) -> std::vector<std::byte>;
[[nodiscard]] auto decode_snapshot_record(std::span<const std::byte> bytes)
    -> std::expected<Snapshot, StateError>;

[[nodiscard]] auto encode_lineage_record(const LineageRecord& l) -> std::vector<std::byte>;
[[nodiscard]] auto decode_lineage_record(std::span<const std::byte> bytes)
    -> std::expected<LineageRecord, StateError>;

// Refuses an op the VolumeOp encoder refuses (bad_value).
[[nodiscard]] auto encode_op_record(const proto::VolumeOp& op)
    -> std::expected<std::vector<std::byte>, StateError>;
[[nodiscard]] auto decode_op_record(std::span<const std::byte> bytes)
    -> std::expected<proto::VolumeOp, StateError>;

[[nodiscard]] auto encode_master_state(const MasterState& s)
    -> std::expected<std::vector<std::byte>, StateError>;
[[nodiscard]] auto decode_master_state(std::span<const std::byte> bytes)
    -> std::expected<MasterState, StateError>;

}  // namespace ak::hold::master
