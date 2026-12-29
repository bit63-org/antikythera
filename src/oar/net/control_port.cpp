// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/control_port.hpp"

#include <algorithm>
#include <cstring>

namespace ak::oar::net {

namespace {

constexpr std::size_t macs_size = 12;
constexpr std::size_t eth_size = 14;
constexpr std::uint16_t vid_mask = 0x0FFF;

[[nodiscard]] auto get16(std::span<const std::byte> b, std::size_t at) noexcept -> std::uint16_t {
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(b[at]) << 8U) |
                                      std::to_integer<unsigned>(b[at + 1]));
}

}  // namespace

auto vlan_of(std::span<const std::byte> frame) noexcept -> std::optional<std::uint16_t> {
    if (frame.size() < eth_size + vlan_tag_size || get16(frame, macs_size) != ethertype_vlan) {
        return std::nullopt;
    }
    return static_cast<std::uint16_t>(get16(frame, macs_size + 2) & vid_mask);
}

auto tag_vlan(std::span<const std::byte> frame, std::uint16_t vid,
              std::span<std::byte> out) noexcept -> std::optional<std::size_t> {
    if (frame.size() < eth_size || out.size() < frame.size() + vlan_tag_size) {
        return std::nullopt;
    }
    std::memcpy(out.data(), frame.data(), macs_size);
    out[macs_size] = static_cast<std::byte>(ethertype_vlan >> 8U);
    out[macs_size + 1] = static_cast<std::byte>(ethertype_vlan & 0xFFU);
    out[macs_size + 2] = static_cast<std::byte>((vid >> 8U) & 0x0FU);
    out[macs_size + 3] = static_cast<std::byte>(vid & 0xFFU);
    std::memcpy(out.data() + macs_size + vlan_tag_size, frame.data() + macs_size,
                frame.size() - macs_size);
    return frame.size() + vlan_tag_size;
}

auto untag_vlan(std::span<std::byte> frame) noexcept -> std::span<std::byte> {
    std::memmove(frame.data() + vlan_tag_size, frame.data(), macs_size);
    return frame.subspan(vlan_tag_size);
}

ControlPort::ControlPort(UplinkEndpoint& uplink, std::uint16_t vid) : _uplink{&uplink}, _vid{vid} {
    _uplink->set_vlan_tap(vid, [this](std::span<std::byte> f) { from_wire(f); });
}

ControlPort::~ControlPort() {
    _uplink->clear_vlan_tap(_vid);
}

auto ControlPort::transmit(const TxFrame& frame) -> void {
    if (_intercept && _intercept(frame.frame)) {
        ++_counters.intercepted;
        return;
    }
    if (frame.frame.size() >= eth_size) {
        const auto type = get16(frame.frame, macs_size);
        if (type == ethertype_vlan || type == ethertype_qinq) {
            ++_counters.dropped_tagged;
            return;
        }
    }
    const auto n = tag_vlan(frame.frame, _vid, _out);
    if (!n) {
        ++_counters.dropped_too_long;
        return;
    }
    if (!_uplink->send_frame(std::span{_out}.first(*n))) {
        ++_counters.dropped_uplink;
        return;
    }
    ++_counters.to_wire;
}

auto ControlPort::from_wire(std::span<std::byte> tagged) -> void {
    if (_function == nullptr) {
        ++_counters.dropped_not_ready;
        return;
    }
    if (_function->deliver(untag_vlan(tagged)) != RxResult::delivered) {
        ++_counters.dropped_not_ready;
        return;
    }
    ++_counters.from_wire;
}

}  // namespace ak::oar::net
