// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A function hull hands a VM of its own whole: a helm guest's control
// port or helm disk (helm-kvm-guests task 9), a storage VM's drives and
// network function (storage-vm-nvme task 5). A PCI function (bdf,
// iommu_group), or, when `socket` is set, a vfio-user function a software
// board serves. Apart from helm_supervisor.hpp since cardless-host-option
// task 6, so the storage VM builds without the kvm profile.

#include <cstdint>
#include <filesystem>
#include <string>

namespace ak::hull {

struct HelmFunction {
    std::string device_id;  // the VMM's name for it, e.g. "ak-helm-disk"
    std::string bdf;
    std::uint32_t iommu_group{0};
    std::filesystem::path socket{};
    friend auto operator==(const HelmFunction&, const HelmFunction&) -> bool = default;
};

}  // namespace ak::hull
