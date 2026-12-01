// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/vfio_mailbox.hpp"

#include <bit>
#include <utility>

#include <linux/pci_regs.h>
#include <linux/vfio.h>
#include <sys/mman.h>
#include <unistd.h>

#include "helm/mailbox.hpp"

namespace ak::hull {

namespace {

namespace mb = helm::mailbox;

// BAR0 is little-endian and is read with native 32-bit loads.
static_assert(std::endian::native == std::endian::little);

constexpr std::uint32_t all_ones = 0xFFFF'FFFF;  // what a failed PCIe read returns

}  // namespace

auto VfioMailbox::open(const std::string& bdf, const std::string& sysfs, const std::string& dev)
    -> std::expected<std::unique_ptr<VfioMailbox>, VfioMailboxError> {
    auto vfio = VfioDevice::open(bdf, sysfs, dev);
    if (!vfio) {
        return std::unexpected(vfio.error());
    }
    // No VFIO_IOMMU_MAP_DMA is ever issued on this container: the
    // function's IOMMU domain stays empty (Requirement 3.3).
    std::unique_ptr<VfioMailbox> m{new VfioMailbox(std::move(*vfio))};
    const int device = m->_vfio.device();

    const auto bar0 = m->_vfio.region(VFIO_PCI_BAR0_REGION_INDEX);
    if (!bar0) {
        return std::unexpected(bar0.error());
    }
    constexpr std::uint32_t rw = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
    if ((bar0->flags & rw) != rw || bar0->size < mb::reg::bar0_size) {
        return std::unexpected(
            VfioError{.step = "BAR0 is not a read-write region of at least 4 KiB", .error = 0});
    }
    m->_bar0_offset = bar0->offset;
    if ((bar0->flags & VFIO_REGION_INFO_FLAG_MMAP) != 0) {
        void* p = ::mmap(nullptr, mb::reg::bar0_size, PROT_READ | PROT_WRITE, MAP_SHARED, device,
                         static_cast<off_t>(bar0->offset));
        if (p != MAP_FAILED) {
            m->_bar0 = p;
        }
        // Otherwise fall back to pread/pwrite: slower, same semantics.
    }

    // Memory space for BAR0, bus mastering for the MSI-X message write.
    if (auto ok = m->_vfio.enable(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER); !ok) {
        return std::unexpected(ok.error());
    }
    if (auto ok = m->_vfio.wire_msix_vector0(); !ok) {
        return std::unexpected(ok.error());
    }
    return m;
}

VfioMailbox::~VfioMailbox() {
    if (_bar0 != nullptr) {
        ::munmap(_bar0, mb::reg::bar0_size);
    }
}

auto VfioMailbox::read32(std::size_t offset) -> std::uint32_t {
    if (offset % sizeof(std::uint32_t) != 0 || offset >= mb::reg::bar0_size) {
        return all_ones;
    }
    if (_bar0 != nullptr) {
        // One aligned 32-bit load from device memory.
        const auto* reg = static_cast<const volatile std::uint32_t*>(_bar0) + offset / 4;
        return *reg;
    }
    std::uint32_t v = 0;
    if (::pread(_vfio.device(), &v, sizeof(v), static_cast<off_t>(_bar0_offset + offset)) !=
        static_cast<ssize_t>(sizeof(v))) {
        return all_ones;
    }
    return v;
}

auto VfioMailbox::write32(std::size_t offset, std::uint32_t value) -> void {
    if (offset % sizeof(std::uint32_t) != 0 || offset >= mb::reg::bar0_size) {
        return;
    }
    if (_bar0 != nullptr) {
        auto* reg = static_cast<volatile std::uint32_t*>(_bar0) + offset / 4;
        *reg = value;
        return;
    }
    // A failed write is dropped, as a lost posted write would be.
    [[maybe_unused]] const ssize_t n =
        ::pwrite(_vfio.device(), &value, sizeof(value), static_cast<off_t>(_bar0_offset + offset));
}

}  // namespace ak::hull
