// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HostFunction: one PCI function as a userspace driver in hull sees it
// (.kiro/specs/dpu-profiles/ task 3). VfioPciFunction opens a real one
// through VFIO; tests put a device model behind the same seam.
//
// Accesses are host-order integers of 1, 2, 4 or 8 bytes; the
// implementation handles the little-endian bus. The DMA window is the
// only host memory the function can reach: the implementation maps it
// for the function's DMA (an IOMMU mapping under VFIO) at `iova`.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace ak::hull {

struct DmaWindow {
    std::span<std::byte> memory;  // the host's view
    std::uint64_t iova{0};        // the function's address for memory[0]
};

class HostFunction {
public:
    HostFunction() = default;
    HostFunction(const HostFunction&) = delete;
    auto operator=(const HostFunction&) -> HostFunction& = delete;
    HostFunction(HostFunction&&) = delete;
    auto operator=(HostFunction&&) -> HostFunction& = delete;
    virtual ~HostFunction() = default;

    // Configuration space; nullopt or false when the access failed.
    [[nodiscard]] virtual auto config_read(std::uint32_t offset, std::size_t width)
        -> std::optional<std::uint32_t> = 0;
    [[nodiscard]] virtual auto config_write(std::uint32_t offset, std::size_t width,
                                            std::uint32_t value) -> bool = 0;
    // A memory BAR.
    [[nodiscard]] virtual auto bar_read(std::uint8_t bar, std::uint64_t offset, std::size_t width)
        -> std::optional<std::uint64_t> = 0;
    [[nodiscard]] virtual auto bar_write(std::uint8_t bar, std::uint64_t offset, std::size_t width,
                                         std::uint64_t value) -> bool = 0;

    [[nodiscard]] virtual auto dma() -> DmaWindow = 0;
    // Readable when MSI-X vector 0 fired (read 8 bytes to clear it), or -1
    // when the function has no interrupt wired.
    [[nodiscard]] virtual auto irq_fd() const noexcept -> int = 0;
};

}  // namespace ak::hull
