// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/control.hpp"

#include "common/wire.hpp"

namespace ak::hull::storage_relay {

namespace {

constexpr std::size_t controller_fields_size = 16;  // doorbell size, flags, 0
constexpr std::size_t fault_body_size = 4;
constexpr std::size_t irqs_wired_body_size = 8;
constexpr std::size_t irq_wire_body_size = 8;
constexpr std::uint8_t max_fault = static_cast<std::uint8_t>(Fault::replay_refused);

auto known(std::uint16_t type) noexcept -> bool {
    switch (static_cast<ControlType>(type)) {
        case ControlType::add_controller:
        case ControlType::remove_controller:
        case ControlType::storage_up:
        case ControlType::storage_down:
        case ControlType::notify_listener:
        case ControlType::irqs_wired:
        case ControlType::fault:
        case ControlType::tenant_closed:
        case ControlType::storage_lost:
        case ControlType::irq_wire:
            return true;
    }
    return false;
}

}  // namespace

auto to_string(ControlError e) noexcept -> const char* {
    switch (e) {
        case ControlError::truncated:
            return "truncated";
        case ControlError::unknown_type:
            return "unknown type";
        case ControlError::reserved_set:
            return "reserved field set";
        case ControlError::bad_body:
            return "bad body";
        case ControlError::bad_windows:
            return "bad window table";
        case ControlError::bad_fds:
            return "wrong file descriptors";
    }
    return "unknown";
}

auto control_fd_count(const ControlFrame& frame) noexcept -> std::size_t {
    switch (frame.type) {
        case ControlType::add_controller:
            return 2;
        case ControlType::storage_up:
        case ControlType::notify_listener:
            return 1;
        case ControlType::irq_wire:
            return frame.count;
        default:
            return 0;
    }
}

auto decode_control(std::span<const std::byte> packet, std::size_t fd_count)
    -> std::expected<ControlFrame, ControlError> {
    if (packet.size() > max_control_frame) {
        return std::unexpected(ControlError::bad_body);
    }
    wire::Reader r{packet};
    auto type = r.le16();
    auto reserved = r.le16();
    auto controller = r.le32();
    if (!type || !reserved || !controller) {
        return std::unexpected(ControlError::truncated);
    }
    if (!known(*type)) {
        return std::unexpected(ControlError::unknown_type);
    }
    if (*reserved != 0) {
        return std::unexpected(ControlError::reserved_set);
    }
    ControlFrame f{.type = static_cast<ControlType>(*type), .controller = *controller};
    // irq_wire's count is in its body, checked there.
    if (f.type != ControlType::irq_wire && fd_count != control_fd_count(f)) {
        return std::unexpected(ControlError::bad_fds);
    }
    const auto body = r.rest();
    switch (f.type) {
        case ControlType::add_controller: {
            wire::Reader b{body};
            auto doorbell = b.le64();
            auto flags = b.le32();
            auto zero = b.le32();
            if (!doorbell || !flags || !zero) {
                return std::unexpected(ControlError::truncated);
            }
            if (*doorbell == 0 || *doorbell % page_size != 0 ||
                (*flags & ~controller_flag_direct) != 0 || *zero != 0) {
                return std::unexpected(ControlError::bad_body);
            }
            auto windows = decode_window_table(body.subspan(controller_fields_size));
            if (!windows) {
                return std::unexpected(ControlError::bad_windows);
            }
            f.doorbell_size = *doorbell;
            f.direct = (*flags & controller_flag_direct) != 0;
            f.windows = std::move(*windows);
            return f;
        }
        case ControlType::irqs_wired: {
            if (body.size() != irqs_wired_body_size) {
                return std::unexpected(ControlError::bad_body);
            }
            wire::Reader b{body};
            f.generation = b.le32().value_or(0);
            const auto ok = b.u8().value_or(0xFF);
            if (ok > 1 || body[5] != std::byte{0} || body[6] != std::byte{0} ||
                body[7] != std::byte{0}) {
                return std::unexpected(ControlError::bad_body);
            }
            f.ok = ok == 1;
            return f;
        }
        case ControlType::irq_wire: {
            if (body.size() != irq_wire_body_size) {
                return std::unexpected(ControlError::bad_body);
            }
            wire::Reader b{body};
            f.generation = b.le32().value_or(0);
            f.start = b.le16().value_or(0);
            f.count = b.le16().value_or(0);
            if (f.count == 0 || std::uint32_t{f.start} + f.count > direct_vectors) {
                return std::unexpected(ControlError::bad_body);
            }
            if (fd_count != f.count) {
                return std::unexpected(ControlError::bad_fds);
            }
            return f;
        }
        case ControlType::fault: {
            if (body.size() != fault_body_size) {
                return std::unexpected(ControlError::bad_body);
            }
            const auto code = std::to_integer<std::uint8_t>(body[0]);
            if (code > max_fault || body[1] != std::byte{0} || body[2] != std::byte{0} ||
                body[3] != std::byte{0}) {
                return std::unexpected(ControlError::bad_body);
            }
            f.fault = static_cast<Fault>(code);
            return f;
        }
        case ControlType::notify_listener:
            if (f.controller != 0) {
                return std::unexpected(ControlError::bad_body);
            }
            [[fallthrough]];
        default:
            if (!body.empty()) {
                return std::unexpected(ControlError::bad_body);
            }
            return f;
    }
}

auto encode_control(const ControlFrame& frame) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.le16(static_cast<std::uint16_t>(frame.type));
    w.le16(0);
    w.le32(frame.controller);
    switch (frame.type) {
        case ControlType::add_controller:
            w.le64(frame.doorbell_size);
            w.le32(frame.direct ? controller_flag_direct : 0U);
            w.le32(0);
            w.bytes(encode_window_table(frame.windows));
            break;
        case ControlType::fault:
            w.u8(static_cast<std::uint8_t>(frame.fault));
            w.u8(0);
            w.le16(0);
            break;
        case ControlType::irqs_wired:
            w.le32(frame.generation);
            w.u8(frame.ok ? 1 : 0);
            w.u8(0);
            w.le16(0);
            break;
        case ControlType::irq_wire:
            w.le32(frame.generation);
            w.le16(frame.start);
            w.le16(frame.count);
            break;
        default:
            break;
    }
    return out;
}

}  // namespace ak::hull::storage_relay
