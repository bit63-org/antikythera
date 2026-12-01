// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/vfio_device.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <format>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <linux/pci_regs.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace ak::hull {

namespace {

auto fail(std::string step, int error = errno) -> std::unexpected<VfioError> {
    return std::unexpected(VfioError{.step = std::move(step), .error = error});
}

}  // namespace

auto to_string(const VfioError& e) -> std::string {
    if (e.error == 0) {
        return e.step;
    }
    return std::format("{}: {}", e.step, std::strerror(e.error));
}

auto iommu_group_of(const std::string& bdf, const std::string& sysfs)
    -> std::expected<std::string, VfioError> {
    std::error_code ec;
    const auto link = std::filesystem::read_symlink(
        std::filesystem::path{sysfs} / "bus/pci/devices" / bdf / "iommu_group", ec);
    if (ec) {
        return fail("read iommu_group link of " + bdf, ec.value());
    }
    auto group = link.filename().string();
    if (group.empty() || group.find_first_not_of("0123456789") != std::string::npos) {
        return fail("iommu_group link of " + bdf + " names no group", 0);
    }
    return group;
}

auto VfioDevice::open(const std::string& bdf, const std::string& sysfs, const std::string& dev)
    -> std::expected<VfioDevice, VfioError> {
    const auto group = iommu_group_of(bdf, sysfs);
    if (!group) {
        return std::unexpected(group.error());
    }
    VfioDevice d;
    d._container = ::open((dev + "/vfio/vfio").c_str(), O_RDWR | O_CLOEXEC);
    if (d._container < 0) {
        return fail("open /dev/vfio/vfio");
    }
    if (::ioctl(d._container, VFIO_GET_API_VERSION) != VFIO_API_VERSION) {
        return fail("VFIO_GET_API_VERSION", 0);
    }
    if (::ioctl(d._container, VFIO_CHECK_EXTENSION, VFIO_TYPE1v2_IOMMU) <= 0) {
        return fail("VFIO_CHECK_EXTENSION(TYPE1v2)", 0);
    }
    d._group = ::open((dev + "/vfio/" + *group).c_str(), O_RDWR | O_CLOEXEC);
    if (d._group < 0) {
        return fail("open /dev/vfio/" + *group);
    }
    vfio_group_status status{.argsz = sizeof(vfio_group_status), .flags = 0};
    if (::ioctl(d._group, VFIO_GROUP_GET_STATUS, &status) < 0) {
        return fail("VFIO_GROUP_GET_STATUS");
    }
    if ((status.flags & VFIO_GROUP_FLAGS_VIABLE) == 0) {
        return fail("group " + *group + " is not viable (a member is bound to a host driver)", 0);
    }
    if (::ioctl(d._group, VFIO_GROUP_SET_CONTAINER, &d._container) < 0) {
        return fail("VFIO_GROUP_SET_CONTAINER");
    }
    // Creates the function's IOMMU domain, empty until the caller maps.
    if (::ioctl(d._container, VFIO_SET_IOMMU, VFIO_TYPE1v2_IOMMU) < 0) {
        return fail("VFIO_SET_IOMMU");
    }
    d._device = ::ioctl(d._group, VFIO_GROUP_GET_DEVICE_FD, bdf.c_str());
    if (d._device < 0) {
        return fail("VFIO_GROUP_GET_DEVICE_FD");
    }
    return d;
}

VfioDevice::VfioDevice(VfioDevice&& other) noexcept
    : _container{std::exchange(other._container, -1)},
      _group{std::exchange(other._group, -1)},
      _device{std::exchange(other._device, -1)},
      _irq{std::exchange(other._irq, -1)} {}

auto VfioDevice::operator=(VfioDevice&& other) noexcept -> VfioDevice& {
    if (this != &other) {
        close_all();
        _container = std::exchange(other._container, -1);
        _group = std::exchange(other._group, -1);
        _device = std::exchange(other._device, -1);
        _irq = std::exchange(other._irq, -1);
    }
    return *this;
}

VfioDevice::~VfioDevice() {
    close_all();
}

auto VfioDevice::close_all() noexcept -> void {
    for (int* fd : {&_irq, &_device, &_group, &_container}) {
        if (*fd >= 0) {
            ::close(*fd);
            *fd = -1;
        }
    }
}

auto VfioDevice::region(std::uint32_t index) const -> std::expected<vfio_region_info, VfioError> {
    vfio_region_info info{};
    info.argsz = sizeof(info);
    info.index = index;
    if (::ioctl(_device, VFIO_DEVICE_GET_REGION_INFO, &info) < 0) {
        return fail(std::format("VFIO_DEVICE_GET_REGION_INFO({})", index));
    }
    return info;
}

auto VfioDevice::enable(std::uint16_t bits) const -> std::expected<void, VfioError> {
    const auto config = region(VFIO_PCI_CONFIG_REGION_INDEX);
    if (!config) {
        return std::unexpected(config.error());
    }
    std::uint16_t command = 0;
    const auto at = static_cast<off_t>(config->offset + PCI_COMMAND);
    if (::pread(_device, &command, sizeof(command), at) != static_cast<ssize_t>(sizeof(command))) {
        return fail("read PCI_COMMAND");
    }
    command = static_cast<std::uint16_t>(command | bits);
    if (::pwrite(_device, &command, sizeof(command), at) != static_cast<ssize_t>(sizeof(command))) {
        return fail("write PCI_COMMAND");
    }
    return {};
}

auto VfioDevice::wire_msix_vector0() -> std::expected<void, VfioError> {
    if (_irq < 0) {
        _irq = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (_irq < 0) {
            return fail("eventfd");
        }
    }
    // struct vfio_irq_set ends in a flexible data[] array: build it in a
    // suitably aligned buffer with room for one eventfd.
    alignas(vfio_irq_set) std::array<std::byte, sizeof(vfio_irq_set) + sizeof(int)> buf{};
    vfio_irq_set set{};
    set.argsz = static_cast<std::uint32_t>(buf.size());
    set.flags = VFIO_IRQ_SET_DATA_EVENTFD | VFIO_IRQ_SET_ACTION_TRIGGER;
    set.index = VFIO_PCI_MSIX_IRQ_INDEX;
    set.start = 0;
    set.count = 1;
    std::memcpy(buf.data(), &set, sizeof(set));
    std::memcpy(buf.data() + sizeof(set), &_irq, sizeof(int));
    if (::ioctl(_device, VFIO_DEVICE_SET_IRQS, buf.data()) < 0) {
        return fail("VFIO_DEVICE_SET_IRQS(MSI-X)");
    }
    return {};
}

}  // namespace ak::hull
