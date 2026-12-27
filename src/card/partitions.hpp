// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The card's partitions by GPT name, for ak-card-init (.kiro/specs/
// bluefield2-control-card/ design "The card image"). The card has no
// udev, so init reads PARTNAME= from sysfs itself:
//
//   - /dev/disk/by-partlabel/NAME links, so helm.conf names the sealed
//     store as /dev/disk/by-partlabel/ak-store on the card's eMMC
//     (mmcblk0) and on harbor's card VM (vda) alike;
//   - ak-state (ext4, made by the installer) mounted at /var/lib/ak,
//     mode 0700, for helm's master key, store anchor and audit log.
//
// A label on two block devices (a second card's eMMC, a stray disk) gets
// no link and is never mounted: which one is ours cannot be told apart.

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace ak::card {

struct BlockPartition {
    std::string name;     // PARTNAME
    std::string devname;  // DEVNAME, e.g. "mmcblk0p5"
};

// Every block device under SYS_CLASS_BLOCK whose uevent has a PARTNAME.
[[nodiscard]] auto list_partitions(const std::filesystem::path& sys_class_block =
                                       "/sys/class/block") -> std::vector<BlockPartition>;

// DEV/disk/by-partlabel/NAME -> ../../DEVNAME for each name found once.
// Returns one problem per link that could not be made or label found
// twice; an existing correct link is left alone.
[[nodiscard]] auto link_partitions(const std::vector<BlockPartition>& parts,
                                   const std::filesystem::path& dev = "/dev")
    -> std::vector<std::string>;

// The device of NAME when it is on exactly one block device.
[[nodiscard]] auto find_partition(const std::vector<BlockPartition>& parts, std::string_view name,
                                  const std::filesystem::path& dev = "/dev")
    -> std::optional<std::filesystem::path>;

// Mounts ak-state (ext4, nosuid, nodev, noexec), or a helm guest's
// ak-helm-state when there is no ak-state, at TARGET and makes the
// mount point's root 0700 root:root. nullopt on success, else why not.
[[nodiscard]] auto mount_state(const std::vector<BlockPartition>& parts,
                               const std::filesystem::path& target = "/var/lib/ak",
                               const std::filesystem::path& dev = "/dev")
    -> std::optional<std::string>;

}  // namespace ak::card
