// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/virtio_net_driver.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <cstring>

#include <unistd.h>

namespace ak::hull {

namespace {

namespace vn = virtio_net;

// The rings are little-endian and are accessed with native loads and stores.
static_assert(std::endian::native == std::endian::little);

// Configuration space (PCI 3.0 section 6.1).
constexpr std::uint32_t cfg_vendor = 0x00;
constexpr std::uint32_t cfg_device = 0x02;
constexpr std::uint32_t cfg_status = 0x06;
constexpr std::uint32_t cfg_capabilities = 0x34;
constexpr std::uint32_t status_capability_list = 0x10;
constexpr std::uint32_t first_capability = 0x40;
constexpr std::uint32_t config_size = 0x100;
constexpr int max_capabilities = 48;  // (256 - 64) / 4: a longer walk is a loop

// Virtio PCI capability (spec 4.1.4).
constexpr std::uint32_t cap_id_vendor = 0x09;
constexpr std::uint32_t cap_len = 2;
constexpr std::uint32_t cap_cfg_type = 3;
constexpr std::uint32_t cap_bar = 4;
constexpr std::uint32_t cap_offset = 8;
constexpr std::uint32_t cap_length = 12;
constexpr std::uint32_t cap_notify_multiplier = 16;
constexpr std::uint32_t cap_size = 16;
constexpr std::uint32_t notify_cap_size = 20;
constexpr std::uint32_t type_common = 1;
constexpr std::uint32_t type_notify = 2;
constexpr std::uint32_t type_device = 4;
constexpr std::uint8_t max_bar = 5;

// Common configuration (spec 4.1.4.3).
namespace common {
constexpr std::uint32_t device_feature_select = 0;
constexpr std::uint32_t device_feature = 4;
constexpr std::uint32_t driver_feature_select = 8;
constexpr std::uint32_t driver_feature = 12;
constexpr std::uint32_t config_msix_vector = 16;
constexpr std::uint32_t num_queues = 18;
constexpr std::uint32_t device_status = 20;
constexpr std::uint32_t queue_select = 22;
constexpr std::uint32_t queue_size = 24;
constexpr std::uint32_t queue_msix_vector = 26;
constexpr std::uint32_t queue_enable = 28;
constexpr std::uint32_t queue_notify_off = 30;
constexpr std::uint32_t queue_desc = 32;
constexpr std::uint32_t queue_driver = 40;
constexpr std::uint32_t queue_device = 48;
constexpr std::uint32_t size = 56;  // through queue_device
}  // namespace common

constexpr std::uint8_t status_acknowledge = 1;
constexpr std::uint8_t status_driver = 2;
constexpr std::uint8_t status_driver_ok = 4;
constexpr std::uint8_t status_features_ok = 8;
constexpr std::uint8_t status_needs_reset = 64;
constexpr std::uint8_t status_failed = 128;
constexpr std::uint16_t no_vector = 0xFFFF;
constexpr int reset_polls = 1000;

// Split virtqueue (spec 2.7).
constexpr std::size_t desc_size = 16;
constexpr std::uint16_t desc_f_write = 2;
constexpr std::uint16_t avail_f_no_interrupt = 1;
constexpr std::size_t ring_header = 4;  // flags, idx
constexpr std::size_t used_elem_size = 8;
constexpr std::size_t page = 4096;

constexpr std::uint16_t ethertype_offset = 12;
constexpr std::size_t mac_size = 6;

[[nodiscard]] constexpr auto bit(unsigned b) -> std::uint64_t {
    return std::uint64_t{1} << b;
}

// The largest power of two no greater than both.
[[nodiscard]] constexpr auto queue_size_for(std::uint16_t device_max, std::uint16_t driver_max)
    -> std::uint16_t {
    return std::bit_floor(std::min(device_max, driver_max));
}

}  // namespace

auto to_string(VirtioNetError e) noexcept -> const char* {
    switch (e) {
        case VirtioNetError::not_virtio_net:
            return "not_virtio_net";
        case VirtioNetError::no_capabilities:
            return "no_capabilities";
        case VirtioNetError::bad_capability:
            return "bad_capability";
        case VirtioNetError::no_version_1:
            return "no_version_1";
        case VirtioNetError::features_refused:
            return "features_refused";
        case VirtioNetError::too_few_queues:
            return "too_few_queues";
        case VirtioNetError::queue_unavailable:
            return "queue_unavailable";
        case VirtioNetError::dma_window_too_small:
            return "dma_window_too_small";
        case VirtioNetError::access_failed:
            return "access_failed";
    }
    return "unknown";
}

VirtioNetDriver::VirtioNetDriver(HostFunction& function, std::optional<std::uint16_t> ethertype,
                                 std::uint16_t max_queue)
    : _function{&function},
      _ethertype{ethertype},
      _max_queue{max_queue},
      _window_needed{ethertype ? vn::dma_window_size : vn::dma_window_for(max_queue)},
      _dma{function.dma()} {}

auto VirtioNetDriver::create(HostFunction& function, std::uint16_t ethertype)
    -> std::expected<std::unique_ptr<VirtioNetDriver>, VirtioNetError> {
    std::unique_ptr<VirtioNetDriver> d{
        new VirtioNetDriver(function, ethertype, vn::max_queue_size)};
    if (auto ok = d->init(); !ok) {
        (void)d->set_status(status_failed);
        return std::unexpected(ok.error());
    }
    return d;
}

auto VirtioNetDriver::create_raw(HostFunction& function, VirtioNetRawConfig config)
    -> std::expected<std::unique_ptr<VirtioNetDriver>, VirtioNetError> {
    if (config.queue_size == 0 || config.queue_size > vn::max_raw_queue_size) {
        return std::unexpected(VirtioNetError::queue_unavailable);
    }
    std::unique_ptr<VirtioNetDriver> d{
        new VirtioNetDriver(function, std::nullopt, std::bit_floor(config.queue_size))};
    if (auto ok = d->init(); !ok) {
        (void)d->set_status(status_failed);
        return std::unexpected(ok.error());
    }
    return d;
}

VirtioNetDriver::~VirtioNetDriver() {
    // A reset stops the function's DMA into the window before it goes.
    (void)set_status(0);
}

auto VirtioNetDriver::common_read(std::uint32_t offset, std::size_t width)
    -> std::optional<std::uint64_t> {
    return _function->bar_read(_common.bar, _common.offset + offset, width);
}

auto VirtioNetDriver::common_write(std::uint32_t offset, std::size_t width, std::uint64_t value)
    -> bool {
    return _function->bar_write(_common.bar, _common.offset + offset, width, value);
}

auto VirtioNetDriver::set_status(std::uint8_t status) -> bool {
    if (_common.length == 0) {
        return false;  // the capabilities were never found
    }
    return common_write(common::device_status, 1, status);
}

auto VirtioNetDriver::find_capabilities() -> std::expected<void, VirtioNetError> {
    const auto vendor = _function->config_read(cfg_vendor, 2);
    const auto device = _function->config_read(cfg_device, 2);
    if (!vendor || !device) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    if (*vendor != vn::pci_vendor ||
        (*device != vn::pci_device_modern && *device != vn::pci_device_transitional)) {
        return std::unexpected(VirtioNetError::not_virtio_net);
    }
    const auto status = _function->config_read(cfg_status, 2);
    if (!status || (*status & status_capability_list) == 0) {
        return std::unexpected(VirtioNetError::no_capabilities);
    }
    auto at = _function->config_read(cfg_capabilities, 1);
    bool common = false;
    bool notify = false;
    bool device_cfg = false;
    for (int n = 0; at && *at != 0 && n < max_capabilities; ++n) {
        const std::uint32_t here = *at & ~std::uint32_t{3};
        if (here < first_capability || here + cap_size > config_size) {
            return std::unexpected(VirtioNetError::bad_capability);
        }
        const auto id = _function->config_read(here, 1);
        const auto len = _function->config_read(here + cap_len, 1);
        if (!id || !len) {
            return std::unexpected(VirtioNetError::access_failed);
        }
        if (*id == cap_id_vendor && *len >= cap_size) {
            const auto type = _function->config_read(here + cap_cfg_type, 1);
            const auto bar = _function->config_read(here + cap_bar, 1);
            const auto offset = _function->config_read(here + cap_offset, 4);
            const auto length = _function->config_read(here + cap_length, 4);
            if (!type || !bar || !offset || !length) {
                return std::unexpected(VirtioNetError::access_failed);
            }
            // The first of each kind the driver can use (spec 4.1.4).
            const Location where{
                .bar = static_cast<std::uint8_t>(*bar), .offset = *offset, .length = *length};
            const bool usable = *bar <= max_bar;
            if (*type == type_common && !common && usable) {
                _common = where;
                common = true;
            } else if (*type == type_notify && !notify && usable && *len >= notify_cap_size &&
                       here + notify_cap_size <= config_size) {
                const auto multiplier = _function->config_read(here + cap_notify_multiplier, 4);
                if (!multiplier) {
                    return std::unexpected(VirtioNetError::access_failed);
                }
                _notify = where;
                _notify_multiplier = *multiplier;
                notify = true;
            } else if (*type == type_device && !device_cfg && usable) {
                _device = where;
                device_cfg = true;
            }
        }
        at = _function->config_read(here + 1, 1);
    }
    if (!at) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    if (!common || !notify) {
        return std::unexpected(VirtioNetError::no_capabilities);
    }
    if (_common.length < common::size) {
        return std::unexpected(VirtioNetError::bad_capability);
    }
    return {};
}

auto VirtioNetDriver::negotiate() -> std::expected<void, VirtioNetError> {
    std::uint64_t offered = 0;
    for (std::uint32_t half = 0; half < 2; ++half) {
        if (!common_write(common::device_feature_select, 4, half)) {
            return std::unexpected(VirtioNetError::access_failed);
        }
        const auto f = common_read(common::device_feature, 4);
        if (!f) {
            return std::unexpected(VirtioNetError::access_failed);
        }
        offered |= (*f & 0xFFFF'FFFFU) << (32U * half);
    }
    if ((offered & bit(vn::feature_version_1)) == 0) {
        return std::unexpected(VirtioNetError::no_version_1);
    }
    const std::uint64_t wanted =
        bit(vn::feature_version_1) | bit(vn::feature_access_platform) | bit(vn::feature_mac);
    const std::uint64_t accepted = offered & wanted;
    for (std::uint32_t half = 0; half < 2; ++half) {
        if (!common_write(common::driver_feature_select, 4, half) ||
            !common_write(common::driver_feature, 4, (accepted >> (32U * half)) & 0xFFFF'FFFFU)) {
            return std::unexpected(VirtioNetError::access_failed);
        }
    }
    const std::uint8_t status = status_acknowledge | status_driver | status_features_ok;
    if (!set_status(status)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    const auto back = common_read(common::device_status, 1);
    if (!back || (*back & status_features_ok) == 0) {
        return std::unexpected(VirtioNetError::features_refused);
    }
    _have_mac = (accepted & bit(vn::feature_mac)) != 0 && _device.length >= mac_size;
    return {};
}

auto VirtioNetDriver::setup_queue(Queue& q, std::size_t at, std::uint16_t vector)
    -> std::expected<std::size_t, VirtioNetError> {
    if (!common_write(common::queue_select, 2, q.index)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    const auto max = common_read(common::queue_size, 2);
    if (!max) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    if (*max == 0) {
        return std::unexpected(VirtioNetError::queue_unavailable);
    }
    q.size = queue_size_for(static_cast<std::uint16_t>(*max), _max_queue);
    q.desc = at;
    q.avail = at + page;
    q.used = at + (2 * page);
    const auto notify_off = common_read(common::queue_notify_off, 2);
    if (!notify_off) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    q.notify = _notify.offset + (*notify_off * std::uint64_t{_notify_multiplier});
    if ((*notify_off * std::uint64_t{_notify_multiplier}) + 2 > _notify.length) {
        return std::unexpected(VirtioNetError::bad_capability);
    }
    const auto addr = [this](std::uint32_t field, std::size_t offset) {
        const std::uint64_t iova = _dma.iova + offset;
        return common_write(field, 4, iova & 0xFFFF'FFFFU) &&
               common_write(field + 4, 4, iova >> 32U);
    };
    if (!common_write(common::queue_size, 2, q.size) ||
        !common_write(common::queue_msix_vector, 2, vector) || !addr(common::queue_desc, q.desc) ||
        !addr(common::queue_driver, q.avail) || !addr(common::queue_device, q.used)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    // A function out of vectors reads back no_vector: receive is then polled.
    (void)common_read(common::queue_msix_vector, 2);
    if (!common_write(common::queue_enable, 2, 1)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    return at + (3 * page);
}

// Reset, and wait until the function says it is done (spec 4.1.4.3.2).
auto VirtioNetDriver::reset() -> std::expected<void, VirtioNetError> {
    if (!set_status(0)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    for (int n = 0; n < reset_polls; ++n) {
        const auto s = common_read(common::device_status, 1);
        if (!s) {
            return std::unexpected(VirtioNetError::access_failed);
        }
        if (*s == 0) {
            return {};
        }
    }
    return std::unexpected(VirtioNetError::access_failed);
}

auto VirtioNetDriver::probe_mac(HostFunction& function)
    -> std::expected<std::optional<std::array<std::uint8_t, 6>>, VirtioNetError> {
    // The window is never touched: a probe sets up no queue.
    VirtioNetDriver d{function, std::uint16_t{0}, vn::max_queue_size};
    if (auto ok = d.find_capabilities(); !ok) {
        return std::unexpected(ok.error());
    }
    if (auto ok = d.reset(); !ok) {
        return std::unexpected(ok.error());
    }
    if (!d.set_status(status_acknowledge) || !d.set_status(status_acknowledge | status_driver)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    if (auto ok = d.negotiate(); !ok) {
        return std::unexpected(ok.error());
    }
    if (!d._have_mac) {
        return std::optional<std::array<std::uint8_t, 6>>{};
    }
    std::array<std::uint8_t, 6> mac{};
    for (std::size_t i = 0; i < mac_size; ++i) {
        const auto b = function.bar_read(d._device.bar, d._device.offset + i, 1);
        if (!b) {
            return std::unexpected(VirtioNetError::access_failed);
        }
        mac.at(i) = static_cast<std::uint8_t>(*b);
    }
    // The destructor resets the function again.
    return mac;
}

auto VirtioNetDriver::init() -> std::expected<void, VirtioNetError> {
    if (_dma.memory.size() < _window_needed) {
        return std::unexpected(VirtioNetError::dma_window_too_small);
    }
    if (auto ok = find_capabilities(); !ok) {
        return ok;
    }
    if (auto ok = reset(); !ok) {
        return ok;
    }
    std::ranges::fill(_dma.memory.first(_window_needed), std::byte{0});
    if (!set_status(status_acknowledge) || !set_status(status_acknowledge | status_driver)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    if (auto ok = negotiate(); !ok) {
        return ok;
    }
    const auto queues = common_read(common::num_queues, 2);
    if (!queues) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    if (*queues < 2) {
        return std::unexpected(VirtioNetError::too_few_queues);
    }
    if (!common_write(common::config_msix_vector, 2, no_vector)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    _rx.index = vn::rx_queue;
    _tx.index = vn::tx_queue;
    const std::uint16_t rx_vector = _function->irq_fd() >= 0 ? 0 : no_vector;
    auto at = setup_queue(_rx, 0, rx_vector);
    if (!at) {
        return std::unexpected(at.error());
    }
    at = setup_queue(_tx, *at, no_vector);
    if (!at) {
        return std::unexpected(at.error());
    }
    _rx.buffers = *at;
    _tx.buffers = _rx.buffers + (std::size_t{_rx.size} * vn::buffer_size);
    if (_tx.buffers + (std::size_t{_tx.size} * vn::buffer_size) > _window_needed) {
        return std::unexpected(VirtioNetError::dma_window_too_small);
    }

    if (_have_mac) {
        for (std::size_t i = 0; i < mac_size; ++i) {
            const auto b = _function->bar_read(_device.bar, _device.offset + i, 1);
            if (!b) {
                return std::unexpected(VirtioNetError::access_failed);
            }
            _mac.at(i) = static_cast<std::uint8_t>(*b);
        }
    }

    // Every receive buffer goes to the function; transmit buffers wait.
    for (std::uint16_t id = 0; id < _rx.size; ++id) {
        post(_rx, id, vn::buffer_size, true);
    }
    publish(_rx);
    put16(_tx.avail, avail_f_no_interrupt);
    _tx_free.clear();
    for (std::uint16_t id = _tx.size; id > 0; --id) {
        _tx_free.push_back(static_cast<std::uint16_t>(id - 1));
    }
    if (!set_status(status_acknowledge | status_driver | status_features_ok | status_driver_ok)) {
        return std::unexpected(VirtioNetError::access_failed);
    }
    _healthy = true;
    notify(_rx);
    return {};
}

auto VirtioNetDriver::put16(std::size_t at, std::uint16_t v) -> void {
    std::memcpy(_dma.memory.data() + at, &v, sizeof(v));
}

auto VirtioNetDriver::put32(std::size_t at, std::uint32_t v) -> void {
    std::memcpy(_dma.memory.data() + at, &v, sizeof(v));
}

auto VirtioNetDriver::put64(std::size_t at, std::uint64_t v) -> void {
    std::memcpy(_dma.memory.data() + at, &v, sizeof(v));
}

auto VirtioNetDriver::get32(std::size_t at) const -> std::uint32_t {
    std::uint32_t v = 0;
    std::memcpy(&v, _dma.memory.data() + at, sizeof(v));
    return v;
}

auto VirtioNetDriver::used_idx(const Queue& q) const -> std::uint16_t {
    // The function writes it by DMA: an acquire load orders the reads of
    // the used elements after it. The ring is 4 KiB aligned in the window.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): shared ring memory
    auto* idx = reinterpret_cast<std::uint16_t*>(_dma.memory.data() + q.used + 2);
    return std::atomic_ref<std::uint16_t>{*idx}.load(std::memory_order_acquire);
}

auto VirtioNetDriver::post(Queue& q, std::uint16_t id, std::uint32_t len, bool device_writes)
    -> void {
    const std::size_t d = q.desc + (std::size_t{id} * desc_size);
    put64(d, _dma.iova + q.buffers + (std::size_t{id} * vn::buffer_size));
    put32(d + 8, len);
    put16(d + 12, device_writes ? desc_f_write : 0);
    put16(d + 14, 0);
    put16(
        q.avail + ring_header + (std::size_t{static_cast<std::uint16_t>(q.avail_idx % q.size)} * 2),
        id);
    ++q.avail_idx;
}

auto VirtioNetDriver::publish(Queue& q) -> void {
    // Descriptors and ring entries before the index the function reads.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): shared ring memory
    auto* idx = reinterpret_cast<std::uint16_t*>(_dma.memory.data() + q.avail + 2);
    std::atomic_ref<std::uint16_t>{*idx}.store(q.avail_idx, std::memory_order_release);
}

auto VirtioNetDriver::notify(const Queue& q) -> void {
    // The index store before the doorbell write.
    std::atomic_thread_fence(std::memory_order_seq_cst);
    (void)_function->bar_write(_notify.bar, q.notify, 2, q.index);
}

auto VirtioNetDriver::fail() -> void {
    ++_stats.ring_errors;
    _healthy = false;
    (void)set_status(status_failed);
}

auto VirtioNetDriver::check_status() -> bool {
    const auto s = common_read(common::device_status, 1);
    if (s && (*s & status_needs_reset) != 0) {
        ++_stats.needs_reset;
        _healthy = false;
        return false;
    }
    return true;
}

auto VirtioNetDriver::reap_tx() -> void {
    const std::uint16_t idx = used_idx(_tx);
    if (static_cast<std::uint16_t>(idx - _tx.last_used) > _tx.size) {
        fail();
        return;
    }
    while (_tx.last_used != idx) {
        const std::size_t e =
            _tx.used + ring_header +
            (std::size_t{static_cast<std::uint16_t>(_tx.last_used % _tx.size)} * used_elem_size);
        const std::uint32_t id = get32(e);
        ++_tx.last_used;
        if (id >= _tx.size || std::ranges::find(_tx_free, id) != _tx_free.end()) {
            fail();
            return;
        }
        _tx_free.push_back(static_cast<std::uint16_t>(id));
    }
}

auto VirtioNetDriver::send(std::span<const std::byte> payload) -> bool {
    if (!_healthy || raw()) {
        return false;
    }
    if (payload.size() > vn::max_payload) {
        ++_stats.too_long;
        return false;
    }
    reap_tx();
    if (!_healthy) {
        return false;
    }
    if (_tx_free.empty()) {
        ++_stats.tx_full;
        return false;
    }
    const std::uint16_t id = _tx_free.back();
    _tx_free.pop_back();
    const auto buffer =
        _dma.memory.subspan(_tx.buffers + (std::size_t{id} * vn::buffer_size), vn::buffer_size);
    std::ranges::fill(buffer.first(vn::header_size), std::byte{0});
    auto eth = buffer.subspan(vn::header_size, vn::ethernet_header_size);
    std::ranges::fill(eth.first(mac_size), std::byte{0xFF});
    std::ranges::transform(_mac, eth.begin() + mac_size,
                           [](std::uint8_t b) { return static_cast<std::byte>(b); });
    eth[ethertype_offset] = static_cast<std::byte>(*_ethertype >> 8U);
    eth[ethertype_offset + 1] = static_cast<std::byte>(*_ethertype & 0xFFU);
    std::ranges::copy(payload, buffer.begin() + vn::header_size + vn::ethernet_header_size);
    post(_tx, id,
         static_cast<std::uint32_t>(vn::header_size + vn::ethernet_header_size + payload.size()),
         false);
    publish(_tx);
    notify(_tx);
    ++_stats.frames_out;
    return true;
}

auto VirtioNetDriver::receive(std::span<std::byte> buffer) -> std::optional<std::size_t> {
    if (raw()) {
        return std::nullopt;
    }
    bool drained = false;
    while (_healthy) {
        const std::uint16_t idx = used_idx(_rx);
        if (idx == _rx.last_used) {
            if (drained) {
                (void)check_status();
                return std::nullopt;
            }
            // Clear the interrupt, then look once more, so a frame that
            // landed in between is not left waiting on a cleared fd.
            if (const int fd = _function->irq_fd(); fd >= 0) {
                std::uint64_t count = 0;
                [[maybe_unused]] const ssize_t n = ::read(fd, &count, sizeof(count));
            }
            drained = true;
            continue;
        }
        if (static_cast<std::uint16_t>(idx - _rx.last_used) > _rx.size) {
            fail();
            return std::nullopt;
        }
        const std::size_t e =
            _rx.used + ring_header +
            (std::size_t{static_cast<std::uint16_t>(_rx.last_used % _rx.size)} * used_elem_size);
        const std::uint32_t id = get32(e);
        const std::uint32_t len = get32(e + 4);
        ++_rx.last_used;
        if (id >= _rx.size || len > vn::buffer_size) {
            fail();
            return std::nullopt;
        }
        const auto frame = std::span<const std::byte>{_dma.memory}.subspan(
            _rx.buffers + (std::size_t{id} * vn::buffer_size), len);
        std::optional<std::size_t> out;
        if (len < vn::header_size + vn::ethernet_header_size) {
            ++_stats.dropped_short;
        } else {
            const auto eth = frame.subspan(vn::header_size);
            const auto type = static_cast<std::uint16_t>(
                (std::to_integer<unsigned>(eth[ethertype_offset]) << 8U) |
                std::to_integer<unsigned>(eth[ethertype_offset + 1]));
            if (type != *_ethertype) {
                ++_stats.dropped_ethertype;
            } else {
                const auto body = eth.subspan(vn::ethernet_header_size);
                std::ranges::copy(body.first(std::min(body.size(), buffer.size())), buffer.begin());
                out = body.size();
                ++_stats.frames_in;
            }
        }
        post(_rx, static_cast<std::uint16_t>(id), vn::buffer_size, true);
        publish(_rx);
        notify(_rx);
        if (out) {
            return out;
        }
    }
    return std::nullopt;
}

auto VirtioNetDriver::claim_tx() -> std::optional<std::uint16_t> {
    reap_tx();
    if (!_healthy) {
        return std::nullopt;
    }
    if (_tx_free.empty()) {
        ++_stats.tx_full;
        return std::nullopt;
    }
    const std::uint16_t id = _tx_free.back();
    _tx_free.pop_back();
    return id;
}

auto VirtioNetDriver::send_frame(std::span<const std::byte> frame) -> bool {
    if (!_healthy || !raw()) {
        return false;
    }
    if (frame.size() > vn::max_raw_frame) {
        ++_stats.too_long;
        return false;
    }
    if (frame.size() < vn::ethernet_header_size) {
        ++_stats.dropped_short;
        return false;
    }
    const auto id = claim_tx();
    if (!id) {
        return false;
    }
    const auto buffer =
        _dma.memory.subspan(_tx.buffers + (std::size_t{*id} * vn::buffer_size), vn::buffer_size);
    std::ranges::fill(buffer.first(vn::header_size), std::byte{0});
    std::ranges::copy(frame, buffer.begin() + vn::header_size);
    post(_tx, *id, static_cast<std::uint32_t>(vn::header_size + frame.size()), false);
    _tx_pending = true;
    ++_stats.frames_out;
    return true;
}

auto VirtioNetDriver::flush() -> void {
    if (!_tx_pending || !_healthy) {
        return;
    }
    _tx_pending = false;
    publish(_tx);
    notify(_tx);
}

auto VirtioNetDriver::clear_irq() -> void {
    if (const int fd = _function->irq_fd(); fd >= 0) {
        std::uint64_t count = 0;
        [[maybe_unused]] const ssize_t n = ::read(fd, &count, sizeof(count));
    }
}

auto VirtioNetDriver::next_rx() -> std::optional<std::pair<std::uint16_t, std::uint32_t>> {
    const std::uint16_t idx = used_idx(_rx);
    if (idx == _rx.last_used) {
        return std::nullopt;
    }
    if (static_cast<std::uint16_t>(idx - _rx.last_used) > _rx.size) {
        fail();
        return std::nullopt;
    }
    const std::size_t e =
        _rx.used + ring_header +
        (std::size_t{static_cast<std::uint16_t>(_rx.last_used % _rx.size)} * used_elem_size);
    const std::uint32_t id = get32(e);
    const std::uint32_t len = get32(e + 4);
    ++_rx.last_used;
    if (id >= _rx.size || len > vn::buffer_size) {
        fail();
        return std::nullopt;
    }
    return std::pair{static_cast<std::uint16_t>(id), len};
}

auto VirtioNetDriver::receive_frames(std::size_t budget,
                                     const std::function<void(std::span<std::byte>)>& handle)
    -> std::size_t {
    if (!_healthy || !raw()) {
        return 0;
    }
    std::size_t handled = 0;
    std::size_t reposted = 0;
    bool cleared = false;
    while (handled < budget && _healthy) {
        auto next = next_rx();
        if (!next && _healthy && !cleared) {
            // Clear the interrupt, then look once more, so a frame that
            // landed in between is not left waiting on a cleared fd.
            clear_irq();
            cleared = true;
            next = next_rx();
        }
        if (!next) {
            break;
        }
        const auto [id, len] = *next;
        const auto buffer =
            _dma.memory.subspan(_rx.buffers + (std::size_t{id} * vn::buffer_size), len);
        if (len < vn::header_size + vn::ethernet_header_size) {
            ++_stats.dropped_short;
        } else {
            ++_stats.frames_in;
            ++handled;
            handle(buffer.subspan(vn::header_size));
        }
        post(_rx, id, vn::buffer_size, true);
        ++reposted;
    }
    if (reposted != 0 && _healthy) {
        publish(_rx);
        notify(_rx);
    }
    if (handled == 0 && _healthy) {
        (void)check_status();
    }
    return handled;
}

}  // namespace ak::hull
