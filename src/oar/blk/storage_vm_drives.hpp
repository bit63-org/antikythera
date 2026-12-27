// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// How the storage VM finds and takes its drives at boot (.kiro/specs/
// storage-vm-nvme/ task 6, design "The storage VM image"). hull
// cold-plugs each whole NVMe drive into the storage VM by VFIO before it
// boots; the storage VM's kernel has no NVMe driver, so every drive is
// still unbound when ak-storage-vm --boot runs, and SPDK's own NVMe driver
// takes it through vfio-pci in no-IOMMU mode (the storage VM has no
// vIOMMU: its memory is its own, and SPDK only DMAs to its hugepages).
//
//   find_nvme_drives   every PCI function under `pci_root` whose class is
//                      NVMe (01 08 02), in address order, which is the
//                      order hull plugged them in
//   bind_to_vfio       driver_override = vfio-pci, then drivers_probe; a
//                      function already bound to another driver is
//                      refused, never taken from it
//   spdk_drive_config  SPDK's JSON configuration attaching drive i as
//                      controller "nvme<i>" (its namespace 1 is bdev
//                      "nvme<i>n1", drive_bdev(i))
//
// The paths are parameters so tests run against a directory tree.

#include <cstddef>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ak::oar::blk {

inline constexpr std::string_view nvme_class_code = "0x010802";
inline constexpr std::string_view vfio_pci_driver = "vfio-pci";

// PCI addresses (dddd:bb:dd.f), sorted. A directory that cannot be read
// is no drives.
[[nodiscard]] auto find_nvme_drives(const std::filesystem::path& pci_root)
    -> std::vector<std::string>;

// `pci_root` is /sys/bus/pci/devices, `drivers_probe` /sys/bus/pci/drivers_probe.
[[nodiscard]] auto bind_to_vfio(const std::filesystem::path& pci_root,
                                const std::filesystem::path& drivers_probe, const std::string& bdf)
    -> std::expected<void, std::string>;

[[nodiscard]] auto drive_bdev(std::size_t index) -> std::string;

[[nodiscard]] auto spdk_drive_config(const std::vector<std::string>& drives) -> std::string;

}  // namespace ak::oar::blk
