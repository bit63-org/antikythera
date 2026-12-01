// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/mailbox_transport.hpp"

#include <span>

#include "common/wire.hpp"

namespace ak::hull {

namespace {

namespace mb = helm::mailbox;

constexpr std::size_t word = sizeof(std::uint32_t);

}  // namespace

auto to_string(AttachError e) noexcept -> const char* {
    switch (e) {
        case AttachError::bad_magic:
            return "bad_magic";
        case AttachError::bad_version:
            return "bad_version";
    }
    return "unknown";
}

auto MmioTransport::attach() -> std::expected<void, AttachError> {
    if (_mmio->read32(mb::reg::magic) != mb::magic) {
        return std::unexpected(AttachError::bad_magic);
    }
    if (_mmio->read32(mb::reg::version) != mb::protocol_version) {
        return std::unexpected(AttachError::bad_version);
    }
    return {};
}

auto MmioTransport::command_doorbell() -> std::uint32_t {
    return _mmio->read32(mb::reg::cmd_doorbell);
}

auto MmioTransport::read_command() -> mb::Slot {
    mb::Slot slot{};
    for (std::size_t off = 0; off < mb::slot_size; off += word) {
        const std::uint32_t v = _mmio->read32(mb::reg::cmd_slot + off);
        wire::SpanWriter w{std::span{slot}.subspan(off, word)};
        (void)w.write(v, wire::Order::little);
    }
    return slot;
}

auto MmioTransport::send(HullSlot which, const mb::Slot& slot) -> void {
    const bool response = which == HullSlot::response;
    const std::size_t base = response ? mb::reg::rsp_slot : mb::reg::evt_slot;
    const std::size_t doorbell = response ? mb::reg::rsp_doorbell : mb::reg::evt_doorbell;
    for (std::size_t off = 0; off < mb::slot_size; off += word) {
        wire::Reader r{std::span{slot}.subspan(off, word)};
        _mmio->write32(base + off, r.le32().value_or(0));
    }
    _mmio->write32(doorbell, 1);
}

}  // namespace ak::hull
