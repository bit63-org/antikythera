// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// VfioPciFunction: a HostFunction opened through VFIO, for hull's
// userspace virtio-net driver on a BlueField-2's host-facing function
// (.kiro/specs/dpu-profiles/ Requirement 2.2 and 2.4, task 3).
//
// Unlike the BAR0 mailbox, this function does DMA: one window of
// `window_size` bytes by default (more for oar-net's raw uplink, task 8b
// of helm-kvm-guests), anonymous and locked, is mapped into its IOMMU
// domain at `window_iova` and nothing else is, so the card can reach only
// the rings and buffers the driver keeps there. The IOMMU must run in
// strict mode (iommu.strict=1) so an unmap takes effect at once
// (Requirement 2.4).
//
// Configuration space and BARs are accessed with pread/pwrite on the
// device fd, which vfio-pci supports at 1, 2, 4 and 8 bytes. Memory space
// and bus mastering are enabled; MSI-X vector 0 is wired to irq_fd().

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>

#include "hull/pci_function.hpp"
#include "hull/vfio_device.hpp"
#include "hull/virtio_net_driver.hpp"

namespace ak::hull {

class VfioPciFunction final : public HostFunction {
public:
    static constexpr std::size_t window_size = virtio_net::dma_window_size;
    static constexpr std::uint64_t window_iova = 0x1000'0000;

    [[nodiscard]] static auto open(const std::string& bdf, const std::string& sysfs = "/sys",
                                   const std::string& dev = "/dev",
                                   std::size_t window = window_size)
        -> std::expected<std::unique_ptr<VfioPciFunction>, VfioError>;

    VfioPciFunction(const VfioPciFunction&) = delete;
    auto operator=(const VfioPciFunction&) -> VfioPciFunction& = delete;
    VfioPciFunction(VfioPciFunction&&) = delete;
    auto operator=(VfioPciFunction&&) -> VfioPciFunction& = delete;
    // Unmaps the window; whatever drove the function has reset it first.
    ~VfioPciFunction() override;

    [[nodiscard]] auto config_read(std::uint32_t offset, std::size_t width)
        -> std::optional<std::uint32_t> override;
    [[nodiscard]] auto config_write(std::uint32_t offset, std::size_t width, std::uint32_t value)
        -> bool override;
    [[nodiscard]] auto bar_read(std::uint8_t bar, std::uint64_t offset, std::size_t width)
        -> std::optional<std::uint64_t> override;
    [[nodiscard]] auto bar_write(std::uint8_t bar, std::uint64_t offset, std::size_t width,
                                 std::uint64_t value) -> bool override;
    [[nodiscard]] auto dma() -> DmaWindow override;
    [[nodiscard]] auto irq_fd() const noexcept -> int override { return _vfio.irq(); }

private:
    struct Region {
        std::uint64_t offset{0};  // in the device fd
        std::uint64_t size{0};
    };
    static constexpr std::size_t bars = 6;

    explicit VfioPciFunction(VfioDevice vfio);
    auto access(const Region& r, std::uint64_t offset, std::size_t width, void* value, bool write)
        -> bool;

    VfioDevice _vfio;
    Region _config;
    std::array<Region, bars> _bars{};
    void* _window{nullptr};
    std::size_t _window_size{window_size};
    bool _mapped{false};
};

}  // namespace ak::hull
