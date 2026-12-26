// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/vfio_pci_function.hpp"

#include <bit>
#include <cerrno>
#include <utility>

#include <linux/pci_regs.h>
#include <linux/vfio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace ak::hull {

namespace {

// Configuration space and BARs are little-endian; values cross as native.
static_assert(std::endian::native == std::endian::little);

auto valid_width(std::size_t width) -> bool {
    return width == 1 || width == 2 || width == 4 || width == 8;
}

}  // namespace

VfioPciFunction::VfioPciFunction(VfioDevice vfio) : _vfio{std::move(vfio)} {}

auto VfioPciFunction::open(const std::string& bdf, const std::string& sysfs, const std::string& dev,
                           std::size_t window_bytes)
    -> std::expected<std::unique_ptr<VfioPciFunction>, VfioError> {
    constexpr std::size_t page = 4096;
    if (window_bytes == 0) {
        return std::unexpected(VfioError{.step = "DMA window size", .error = EINVAL});
    }
    window_bytes = (window_bytes + page - 1) & ~(page - 1);
    auto vfio = VfioDevice::open(bdf, sysfs, dev);
    if (!vfio) {
        return std::unexpected(vfio.error());
    }
    std::unique_ptr<VfioPciFunction> f{new VfioPciFunction(std::move(*vfio))};
    f->_window_size = window_bytes;

    const auto config = f->_vfio.region(VFIO_PCI_CONFIG_REGION_INDEX);
    if (!config) {
        return std::unexpected(config.error());
    }
    f->_config = {.offset = config->offset, .size = config->size};
    for (std::uint32_t i = 0; i < bars; ++i) {
        const auto r = f->_vfio.region(VFIO_PCI_BAR0_REGION_INDEX + i);
        if (r && (r->flags & VFIO_REGION_INFO_FLAG_READ) != 0) {
            f->_bars.at(i) = {.offset = r->offset, .size = r->size};
        }
    }

    // The DMA window: locked so it stays where the IOMMU maps it.
    void* window = ::mmap(nullptr, window_bytes, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED | MAP_POPULATE, -1, 0);
    if (window == MAP_FAILED) {
        return std::unexpected(VfioError{.step = "mmap DMA window", .error = errno});
    }
    f->_window = window;
    vfio_iommu_type1_dma_map map{};
    map.argsz = sizeof(map);
    map.flags = VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE;
    map.vaddr = reinterpret_cast<std::uintptr_t>(
        window);  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
    map.iova = window_iova;
    map.size = window_bytes;
    if (::ioctl(f->_vfio.container(), VFIO_IOMMU_MAP_DMA, &map) < 0) {
        return std::unexpected(VfioError{.step = "VFIO_IOMMU_MAP_DMA", .error = errno});
    }
    f->_mapped = true;

    if (auto ok = f->_vfio.enable(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER); !ok) {
        return std::unexpected(ok.error());
    }
    if (auto ok = f->_vfio.wire_msix_vector0(); !ok) {
        return std::unexpected(ok.error());
    }
    return f;
}

VfioPciFunction::~VfioPciFunction() {
    if (_mapped) {
        vfio_iommu_type1_dma_unmap unmap{};
        unmap.argsz = sizeof(unmap);
        unmap.iova = window_iova;
        unmap.size = _window_size;
        (void)::ioctl(_vfio.container(), VFIO_IOMMU_UNMAP_DMA, &unmap);
    }
    if (_window != nullptr) {
        ::munmap(_window, _window_size);
    }
}

auto VfioPciFunction::access(const Region& r, std::uint64_t offset, std::size_t width, void* value,
                             bool write) -> bool {
    if (!valid_width(width) || offset % width != 0 || offset + width > r.size) {
        return false;
    }
    const auto at = static_cast<off_t>(r.offset + offset);
    const ssize_t n = write ? ::pwrite(_vfio.device(), value, width, at)
                            : ::pread(_vfio.device(), value, width, at);
    return n == static_cast<ssize_t>(width);
}

auto VfioPciFunction::config_read(std::uint32_t offset, std::size_t width)
    -> std::optional<std::uint32_t> {
    if (width > sizeof(std::uint32_t)) {
        return std::nullopt;
    }
    std::uint32_t v = 0;
    if (!access(_config, offset, width, &v, false)) {
        return std::nullopt;
    }
    return v;
}

auto VfioPciFunction::config_write(std::uint32_t offset, std::size_t width, std::uint32_t value)
    -> bool {
    return width <= sizeof(std::uint32_t) && access(_config, offset, width, &value, true);
}

auto VfioPciFunction::bar_read(std::uint8_t bar, std::uint64_t offset, std::size_t width)
    -> std::optional<std::uint64_t> {
    if (bar >= bars) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    if (!access(_bars.at(bar), offset, width, &v, false)) {
        return std::nullopt;
    }
    return v;
}

auto VfioPciFunction::bar_write(std::uint8_t bar, std::uint64_t offset, std::size_t width,
                                std::uint64_t value) -> bool {
    return bar < bars && access(_bars.at(bar), offset, width, &value, true);
}

auto VfioPciFunction::dma() -> DmaWindow {
    return {.memory = {static_cast<std::byte*>(_window), _window_size}, .iova = window_iova};
}

}  // namespace ak::hull
