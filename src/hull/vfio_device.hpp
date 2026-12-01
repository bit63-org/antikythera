// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// VfioDevice: one PCI function opened through VFIO, the steps every hull
// userspace driver shares (.kiro/specs/hull-host-agent/ task 4,
// .kiro/specs/dpu-profiles/ task 3). Opens the function's IOMMU group in a
// type1v2 container, which gives the function an empty DMA domain, and
// gets the device fd. What the function may then reach is up to the
// caller: the mailbox maps nothing, the virtio-net driver maps its rings.
//
// The initramfs has already bound the function to vfio-pci and checked
// that its group holds nothing else.

#include <cstdint>
#include <expected>
#include <string>

#include <linux/vfio.h>

namespace ak::hull {

struct VfioError {
    std::string step;  // what failed, e.g. "VFIO_GROUP_GET_DEVICE_FD"
    int error{0};      // errno, or 0 for a check that failed without one
};

[[nodiscard]] auto to_string(const VfioError& e) -> std::string;

class VfioDevice {
public:
    // `bdf` is the function's PCI address, e.g. "0000:01:00.0". `sysfs` and
    // `dev` are the roots of /sys and /dev (tests point them elsewhere).
    [[nodiscard]] static auto open(const std::string& bdf, const std::string& sysfs = "/sys",
                                   const std::string& dev = "/dev")
        -> std::expected<VfioDevice, VfioError>;

    VfioDevice(const VfioDevice&) = delete;
    auto operator=(const VfioDevice&) -> VfioDevice& = delete;
    VfioDevice(VfioDevice&& other) noexcept;
    auto operator=(VfioDevice&& other) noexcept -> VfioDevice&;
    ~VfioDevice();

    [[nodiscard]] auto container() const noexcept -> int { return _container; }
    [[nodiscard]] auto device() const noexcept -> int { return _device; }
    // The MSI-X vector 0 eventfd, or -1 before wire_msix_vector0().
    [[nodiscard]] auto irq() const noexcept -> int { return _irq; }

    [[nodiscard]] auto region(std::uint32_t index) const
        -> std::expected<vfio_region_info, VfioError>;
    // Sets `bits` (PCI_COMMAND_MEMORY, PCI_COMMAND_MASTER) in the command
    // register.
    [[nodiscard]] auto enable(std::uint16_t bits) const -> std::expected<void, VfioError>;
    // Wires MSI-X vector 0 to a new eventfd, kept in irq().
    [[nodiscard]] auto wire_msix_vector0() -> std::expected<void, VfioError>;

private:
    VfioDevice() = default;
    auto close_all() noexcept -> void;

    int _container{-1};
    int _group{-1};
    int _device{-1};
    int _irq{-1};
};

// The IOMMU group number of `bdf`, from its sysfs iommu_group link.
[[nodiscard]] auto iommu_group_of(const std::string& bdf, const std::string& sysfs = "/sys")
    -> std::expected<std::string, VfioError>;

}  // namespace ak::hull
