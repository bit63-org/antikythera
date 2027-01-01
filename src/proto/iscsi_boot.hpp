// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A guest firmware's iSCSI boot settings (.kiro/specs/storage-vm-nvme/
// task 17d, Requirement 14.4): what hull hands the guest's EDK2 firmware
// through Cloud Hypervisor's fw_cfg device as the file
// opt/org.bit63.antikythera/iscsi-boot, for a VM whose boot volume is an
// iSCSI attachment. The firmware's IScsiDxe turns it into one attempt on
// the first NIC it starts (hull/guest-firmware/patches/0001, whose
// IScsiBootConfigLibFwCfg is the reader and refuses anything but exactly
// this):
//
//   magic        4  "AKIB"
//   version      1  1
//   flags        1  bit 0: mutual CHAP
//   target port  2  little-endian
//   target IPv4  4  network order
//   boot LUN     8  the SCSI LUN structure (LUN 0: zero)
//   six strings, each a length byte and that many characters of 0x21-0x7E:
//     target name, initiator name (1-223), CHAP name (1-126), CHAP secret
//     (12-16), reverse CHAP name (1-126 with mutual CHAP, else 0) and
//     reverse CHAP secret (12-16 with mutual CHAP, else 0)
//
// The NIC's own address comes from DHCP. The file holds the guest's
// secrets; hull writes it into the VM's run directory, readable by that
// VM's VMM only.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string_view>
#include <vector>

#include "proto/storage_target.hpp"

namespace ak::proto {

inline constexpr std::string_view iscsi_boot_fw_cfg_name = "opt/org.bit63.antikythera/iscsi-boot";
inline constexpr std::array<std::byte, 4> iscsi_boot_magic{std::byte{'A'}, std::byte{'K'},
                                                           std::byte{'I'}, std::byte{'B'}};
inline constexpr std::uint8_t iscsi_boot_version = 1;
inline constexpr std::uint8_t iscsi_boot_flag_mutual = 0x01;
inline constexpr std::size_t iscsi_boot_name_max = 223;
inline constexpr std::size_t iscsi_boot_chap_name_max = 126;
inline constexpr std::size_t iscsi_boot_secret_min = 12;
inline constexpr std::size_t iscsi_boot_secret_max = 16;

struct IScsiBootSettings {
    std::array<std::uint8_t, 4> target_ipv4{};
    std::uint16_t target_port{0};
    std::uint64_t lun{0};  // 0-255, single-level addressing
    std::string_view target_name;
    std::string_view initiator_name;
    std::string_view chap_name;
    std::string_view chap_secret;
    std::string_view reverse_chap_name;  // empty: one-way CHAP
    std::string_view reverse_chap_secret;
};

enum class IScsiBootError : std::uint8_t {
    bad_port,    // 0
    bad_lun,     // over 255
    bad_string,  // a length out of range or a character outside 0x21-0x7E
};

namespace iscsi_boot_detail {

[[nodiscard]] constexpr auto printable(std::string_view s, std::size_t min, std::size_t max)
    -> bool {
    if (s.size() < min || s.size() > max) {
        return false;
    }
    for (const char c : s) {
        const auto b = static_cast<unsigned char>(c);
        if (b < 0x21 || b > 0x7E) {
            return false;
        }
    }
    return true;
}

}  // namespace iscsi_boot_detail

// The file for `s`, or why not.
[[nodiscard]] inline auto encode_iscsi_boot(const IScsiBootSettings& s)
    -> std::expected<std::vector<std::byte>, IScsiBootError> {
    using iscsi_boot_detail::printable;
    if (s.target_port == 0) {
        return std::unexpected(IScsiBootError::bad_port);
    }
    constexpr std::uint64_t max_single_level_lun = 255;
    if (s.lun > max_single_level_lun) {
        return std::unexpected(IScsiBootError::bad_lun);
    }
    const bool mutual = !s.reverse_chap_name.empty() || !s.reverse_chap_secret.empty();
    if (!printable(s.target_name, 1, iscsi_boot_name_max) ||
        !printable(s.initiator_name, 1, iscsi_boot_name_max) ||
        !printable(s.chap_name, 1, iscsi_boot_chap_name_max) ||
        !printable(s.chap_secret, iscsi_boot_secret_min, iscsi_boot_secret_max) ||
        (mutual &&
         (!printable(s.reverse_chap_name, 1, iscsi_boot_chap_name_max) ||
          !printable(s.reverse_chap_secret, iscsi_boot_secret_min, iscsi_boot_secret_max)))) {
        return std::unexpected(IScsiBootError::bad_string);
    }
    std::vector<std::byte> out;
    out.insert(out.end(), iscsi_boot_magic.begin(), iscsi_boot_magic.end());
    out.push_back(std::byte{iscsi_boot_version});
    out.push_back(std::byte{mutual ? iscsi_boot_flag_mutual : std::uint8_t{0}});
    out.push_back(static_cast<std::byte>(s.target_port & 0xFFU));
    out.push_back(static_cast<std::byte>(s.target_port >> 8U));
    for (const auto b : s.target_ipv4) {
        out.push_back(std::byte{b});
    }
    // SAM single-level LUN, peripheral addressing: byte 1 is the LUN.
    std::array<std::byte, 8> lun{};
    lun[1] = static_cast<std::byte>(s.lun);
    out.insert(out.end(), lun.begin(), lun.end());
    for (const auto text : {s.target_name, s.initiator_name, s.chap_name, s.chap_secret,
                            s.reverse_chap_name, s.reverse_chap_secret}) {
        out.push_back(static_cast<std::byte>(text.size()));
        for (const char c : text) {
            out.push_back(static_cast<std::byte>(c));
        }
    }
    return out;
}

// A guest's own boot settings as hull writes them: the volume's target
// (LUN 0) at `target_ipv4` on the iSCSI port, the VM's initiator name as
// its CHAP name too, and mutual CHAP with the target's fixed name, as
// helm's TargetCredentials draws them. hull passes the storage target's
// 169.254.169.252; the firmware check (hull/guest-firmware/check.sh)
// passes its own address.
[[nodiscard]] inline auto encode_guest_iscsi_boot(std::uint64_t vm_id, std::uint64_t volume_id,
                                                  std::string_view secret,
                                                  std::string_view peer_secret,
                                                  std::array<std::uint8_t, 4> target_ipv4)
    -> std::expected<std::vector<std::byte>, IScsiBootError> {
    const auto target = storage_volume_iqn(volume_id);
    const auto initiator = storage_initiator_name(vm_id);
    return encode_iscsi_boot({.target_ipv4 = target_ipv4,
                              .target_port = storage_target_iscsi_port,
                              .lun = 0,
                              .target_name = target,
                              .initiator_name = initiator,
                              .chap_name = initiator,
                              .chap_secret = secret,
                              .reverse_chap_name = storage_target_chap_name,
                              .reverse_chap_secret = peer_secret});
}

}  // namespace ak::proto
