// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes hull's NVMe admin queue (hull/nvme_admin.hpp, hull-host-agent
// task 12) against a controller whose every register value and every
// completion is fuzz input: a drive's firmware may answer anything. No
// input crashes, reads or writes outside the DMA window, or hangs (every
// wait is bounded; the options here make them short).

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

#include "hull/nvme_admin.hpp"
#include "hull/pci_function.hpp"

namespace {

namespace nvme = ak::hull::nvme;

class FuzzFunction final : public ak::hull::HostFunction {
public:
    explicit FuzzFunction(std::span<const std::byte> input) : _in{input} {}

    [[nodiscard]] auto config_read(std::uint32_t, std::size_t)
        -> std::optional<std::uint32_t> override {
        return 0;
    }
    [[nodiscard]] auto config_write(std::uint32_t, std::size_t, std::uint32_t) -> bool override {
        return true;
    }
    // Every register read is the next four input bytes, or fails once
    // the input is spent.
    [[nodiscard]] auto bar_read(std::uint8_t, std::uint64_t, std::size_t)
        -> std::optional<std::uint64_t> override {
        if (_in.size() < 4) {
            return std::nullopt;
        }
        std::uint32_t v = 0;
        std::memcpy(&v, _in.data(), 4);
        _in = _in.subspan(4);
        return v;
    }
    // A doorbell write lets the "controller" scribble input over the
    // completion queue and the data page, as DMA could.
    [[nodiscard]] auto bar_write(std::uint8_t, std::uint64_t off, std::size_t, std::uint64_t)
        -> bool override {
        if (off == nvme::doorbell_base && !_in.empty()) {
            const auto n = std::min<std::size_t>(_in.size(), 2 * nvme::page);
            std::memcpy(_window.data() + nvme::page, _in.data(), n);
            _in = _in.subspan(n);
        }
        return true;
    }
    [[nodiscard]] auto dma() -> ak::hull::DmaWindow override {
        return {.memory = _window, .iova = 0x1000'0000};
    }
    [[nodiscard]] auto irq_fd() const noexcept -> int override { return -1; }

private:
    std::span<const std::byte> _in;
    std::vector<std::byte> _window = std::vector<std::byte>(nvme::window_bytes);
};

}  // namespace

extern "C" auto LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) -> int {
    FuzzFunction f{std::span{reinterpret_cast<const std::byte*>(data), size}};
    ak::hull::NvmeAdmin admin{f,
                              {.command_timeout = std::chrono::milliseconds{1},
                               .max_ready = std::chrono::milliseconds{1},
                               .poll = std::chrono::microseconds{0}}};
    if (!admin.enable()) {
        return 0;
    }
    (void)admin.identify_controller();
    (void)admin.start_sanitize(ak::oar::blk::SanitizeAction::block_erase);
    (void)admin.sanitize_status();
    (void)admin.disable();
    return 0;
}
