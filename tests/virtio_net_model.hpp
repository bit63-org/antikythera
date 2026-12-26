// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A virtio-net PCI function for the userspace driver's tests: oar-net's
// own VirtioNetFunction behind hull's HostFunction seam, its DMA window
// registered as the model's guest memory. Frames the driver sends reach
// `sent` (and on_transmit); deliver() hands one to the driver.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <sys/eventfd.h>
#include <unistd.h>

#include "hull/pci_function.hpp"
#include "hull/virtio_net_driver.hpp"
#include "oar/net/virtio_net.hpp"
#include "oar/virtio/function.hpp"
#include "oar/virtio/guest_memory.hpp"
#include "oar/virtio/pci.hpp"

namespace ak::test::virtio_model {

namespace virtio = ak::oar::virtio;
namespace net = ak::oar::net;
using Bytes = std::vector<std::byte>;

inline constexpr std::uint64_t window_iova = 0x8000'0000;
inline constexpr std::array<std::uint8_t, 6> card_mac{0x02, 0x00, 0x00, 0x00, 0x00, 0x07};

inline auto to_mac(const std::array<std::uint8_t, 6>& m) -> net::MacAddress {
    net::MacAddress out{};
    for (std::size_t i = 0; i < m.size(); ++i) {
        out.at(i) = static_cast<std::byte>(m.at(i));
    }
    return out;
}

struct ModelOptions {
    std::size_t window = ak::hull::virtio_net::dma_window_size;
    bool interrupt = false;
    std::uint16_t vendor = virtio::pci_vendor_virtio;
    std::array<std::uint8_t, 6> mac = card_mac;
};

// The emulated function: config space built from the model's capability
// list, BAR 0 routed to it, the DMA window registered as its guest memory.
class ModelFunction final : public ak::hull::HostFunction,
                            public virtio::InterruptSink,
                            public net::FrameSink {
public:
    explicit ModelFunction(ModelOptions o = {}) : _window(o.window), _vendor{o.vendor} {
        if (!_memory.add_region(window_iova, _window)) {
            throw std::runtime_error("window");
        }
        auto n = net::VirtioNetFunction::create(
            {.identity = {.nic_id = net::geneve::NicId{5}, .mac = to_mac(o.mac), .mtu = 1500},
             .queue_size = 256},
            _memory, *this, *this);
        if (!n) {
            throw std::runtime_error("model");
        }
        _net = std::move(*n);
        if (o.interrupt) {
            _irq = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        }
        build_config();
    }
    ModelFunction(const ModelFunction&) = delete;
    auto operator=(const ModelFunction&) -> ModelFunction& = delete;
    ModelFunction(ModelFunction&&) = delete;
    auto operator=(ModelFunction&&) -> ModelFunction& = delete;
    ~ModelFunction() override {
        if (_irq >= 0) {
            ::close(_irq);
        }
    }

    // HostFunction.
    auto config_read(std::uint32_t offset, std::size_t width)
        -> std::optional<std::uint32_t> override {
        if (offset + width > _config.size()) {
            return std::nullopt;
        }
        std::uint32_t v = 0;
        std::memcpy(&v, _config.data() + offset, width);
        return v;
    }
    auto config_write(std::uint32_t /*offset*/, std::size_t /*width*/, std::uint32_t /*value*/)
        -> bool override {
        return true;
    }
    auto bar_read(std::uint8_t bar, std::uint64_t offset, std::size_t width)
        -> std::optional<std::uint64_t> override {
        if (bar != virtio::bar_layout::bar_index) {
            ++access_errors;
            return std::nullopt;
        }
        const auto v = _net->pci().bar_read(static_cast<std::uint32_t>(offset), width);
        if (!v) {
            ++access_errors;
            return 0;  // as the transport completes it
        }
        return *v;
    }
    auto bar_write(std::uint8_t bar, std::uint64_t offset, std::size_t width, std::uint64_t value)
        -> bool override {
        if (bar != virtio::bar_layout::bar_index) {
            ++access_errors;
            return false;
        }
        if (!_net->pci().bar_write(static_cast<std::uint32_t>(offset), width, value)) {
            ++access_errors;
        }
        return true;
    }
    auto dma() -> ak::hull::DmaWindow override { return {.memory = _window, .iova = window_iova}; }
    [[nodiscard]] auto irq_fd() const noexcept -> int override { return _irq; }

    // InterruptSink.
    auto raise(std::uint16_t vector) -> void override {
        raised.push_back(vector);
        if (_irq >= 0) {
            const std::uint64_t one = 1;
            [[maybe_unused]] const ssize_t n = ::write(_irq, &one, sizeof(one));
        }
    }
    // FrameSink.
    auto transmit(const net::TxFrame& frame) -> void override {
        sent.emplace_back(frame.frame.begin(), frame.frame.end());
        if (on_transmit) {
            on_transmit(sent.back());
        }
    }

    auto deliver(std::span<const std::byte> frame) -> net::RxResult { return _net->deliver(frame); }
    [[nodiscard]] auto model() -> net::VirtioNetFunction& { return *_net; }
    [[nodiscard]] auto window() -> std::span<std::byte> { return _window; }

    std::vector<Bytes> sent;
    std::vector<std::uint16_t> raised;
    std::function<void(const Bytes&)> on_transmit;
    int access_errors{0};

private:
    auto build_config() -> void {
        auto put16 = [this](std::size_t at, std::uint16_t v) { std::memcpy(&_config[at], &v, 2); };
        put16(0x00, _vendor);
        put16(0x02, _net->pci().identity().device_id);
        put16(0x06, 0x10);  // capability list
        _config[0x34] = std::byte{0x40};
        const auto caps = _net->pci().capabilities();
        std::size_t at = 0x40;
        for (std::size_t i = 0; i < caps.size(); ++i) {
            const std::size_t size = virtio::encode_capability(caps[i], 0).size();
            const std::size_t next = at + ((size + 3) & ~std::size_t{3});
            const auto last = i + 1 == caps.size();
            const auto bytes = virtio::encode_capability(
                caps[i], last ? std::uint8_t{0} : static_cast<std::uint8_t>(next));
            std::ranges::copy(bytes, _config.begin() + static_cast<std::ptrdiff_t>(at));
            at = next;
        }
    }

    std::vector<std::byte> _window;
    std::uint16_t _vendor;
    virtio::GuestMemory _memory;
    std::unique_ptr<net::VirtioNetFunction> _net;
    std::array<std::byte, 256> _config{};
    int _irq{-1};
};

}  // namespace ak::test::virtio_model
