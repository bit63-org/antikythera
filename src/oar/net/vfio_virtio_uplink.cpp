// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/vfio_virtio_uplink.hpp"

#include <algorithm>
#include <utility>

#include "hull/vfio_pci_function.hpp"

namespace ak::oar::net {

VfioVirtioUplink::VfioVirtioUplink(std::unique_ptr<hull::HostFunction> function,
                                   std::unique_ptr<hull::VirtioNetDriver> driver)
    : _function{std::move(function)}, _driver{std::move(driver)} {
    std::ranges::transform(_driver->mac(), _mac.begin(),
                           [](std::uint8_t b) { return static_cast<std::byte>(b); });
}

VfioVirtioUplink::~VfioVirtioUplink() {
    _driver.reset();  // resets the function first
}

auto VfioVirtioUplink::create(std::unique_ptr<hull::HostFunction> function,
                              hull::VirtioNetRawConfig config)
    -> std::expected<std::unique_ptr<VfioVirtioUplink>, std::string> {
    if (!function) {
        return std::unexpected(std::string{"no function"});
    }
    auto driver = hull::VirtioNetDriver::create_raw(*function, config);
    if (!driver) {
        return std::unexpected(std::string{"virtio-net: "} + hull::to_string(driver.error()));
    }
    return std::unique_ptr<VfioVirtioUplink>{
        new VfioVirtioUplink(std::move(function), std::move(*driver))};
}

auto VfioVirtioUplink::send(std::span<const std::byte> frame) -> bool {
    return _driver->send_frame(frame);
}

auto VfioVirtioUplink::flush() -> void {
    _driver->flush();
}

auto VfioVirtioUplink::receive(std::size_t budget,
                               const std::function<void(std::span<std::byte>)>& handle)
    -> std::size_t {
    return _driver->receive_frames(budget, handle);
}

auto VfioVirtioUplink::poll_fd() const noexcept -> int {
    return _driver->fd();
}

auto VfioVirtioUplink::healthy() const noexcept -> bool {
    return _driver->healthy();
}

auto VfioVirtioUplink::stats() const noexcept -> const hull::VirtioNetStats& {
    return _driver->stats();
}

auto VfioVirtioUplink::queue_size() const noexcept -> std::uint16_t {
    return _driver->queue_size();
}

auto open_vfio_virtio_uplink(const std::string& bdf, hull::VirtioNetRawConfig config)
    -> std::expected<std::unique_ptr<VfioVirtioUplink>, std::string> {
    auto function = hull::VfioPciFunction::open(
        bdf, "/sys", "/dev", hull::virtio_net::dma_window_for(config.queue_size));
    if (!function) {
        return std::unexpected(bdf + ": " + hull::to_string(function.error()));
    }
    return VfioVirtioUplink::create(std::move(*function), config);
}

}  // namespace ak::oar::net
