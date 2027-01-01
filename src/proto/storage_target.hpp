// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The storage target's names (.kiro/specs/storage-vm-nvme/ task 17,
// Requirement 14; dpu-profiles task 8): what a guest logs in to for an
// NVMe/TCP or iSCSI attachment, the same on every server. The blk role
// that serves the target (oar/blk/spdk/volume_controller.hpp,
// iscsi_target.hpp) and the net role that tells the guest its logins
// through instance metadata (oar/net/metadata_http.hpp) both name a
// volume from here, so they cannot disagree.
//
//   volume ID      vol- and the 64-bit volume ID in 17 lowercase hex
//                  digits, as EC2 writes them
//   NVMe/TCP       subsystem NQN nqn.2026-12.org.bit63.kythira:<volume ID>
//                  at 169.254.169.252 or [fd00:ec2::252], port 4420
//   iSCSI          target IQN iqn.2026-12.org.bit63.kythira:<volume ID>
//                  at the same addresses, port 3260, LUN 0; the guest's
//                  initiator name is iqn.2026-12.org.bit63.kythira:vm-<VM
//                  ID in 16 lowercase hex digits>, also its CHAP name, and
//                  the target answers mutual CHAP as ak-storage-target
//
// oar-net lets a guest NIC reach those addresses only on the ports its
// attachments open (oar/net/vswitch.hpp's storage target).

#include <cstdint>
#include <format>
#include <string>
#include <string_view>

namespace ak::proto {

inline constexpr std::string_view storage_volume_nqn_prefix = "nqn.2026-12.org.bit63.kythira:";
inline constexpr std::string_view storage_volume_iqn_prefix = "iqn.2026-12.org.bit63.kythira:";
inline constexpr std::string_view storage_target_ipv4_text = "169.254.169.252";
inline constexpr std::string_view storage_target_ipv6_text = "fd00:ec2::252";
inline constexpr std::uint16_t storage_target_nvme_tcp_port = 4420;
inline constexpr std::uint16_t storage_target_iscsi_port = 3260;
inline constexpr std::string_view storage_target_chap_name = "ak-storage-target";

[[nodiscard]] inline auto storage_volume_id_text(std::uint64_t volume_id) -> std::string {
    return std::format("vol-{:017x}", volume_id);
}

[[nodiscard]] inline auto storage_volume_nqn(std::uint64_t volume_id) -> std::string {
    return std::string{storage_volume_nqn_prefix} + storage_volume_id_text(volume_id);
}

[[nodiscard]] inline auto storage_volume_iqn(std::uint64_t volume_id) -> std::string {
    return std::string{storage_volume_iqn_prefix} + storage_volume_id_text(volume_id);
}

[[nodiscard]] inline auto storage_initiator_name(std::uint64_t vm_id) -> std::string {
    return std::format("{}vm-{:016x}", storage_volume_iqn_prefix, vm_id);
}

}  // namespace ak::proto
