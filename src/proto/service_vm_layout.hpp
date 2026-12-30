// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// ServiceVmLayout: the service VM lines of one host, signed by the
// controller (.kiro/specs/hull-host-agent/ Requirement 12.5, task 13a;
// design "Where a cardless host's frame comes from"). Link record type
// 36, controller -> helm. helm verifies it, keeps the newest generation
// in its sealed store, and writes its lines into the layout of the next
// host boot's provisioning frame (proto/provisioning.hpp, version 3), on
// a card as on a `kvm` host. hull does not verify it again: the frame is
// measured into PCR 15 and quoted, and kythira's metal checks the layout
// an S3 service VM reads against the host's record (metal task 16a), so
// a layout helm altered is caught end to end.
//
// Layout (little-endian; 0x20 bytes, the lines, then the signature):
//   0x00  magic          u32  'AKSL'
//   0x04  version        u16  frame format version (1)
//   0x06  key_id         u16  controller key that signed it; non-zero
//   0x08  server_id      u64  target server; non-zero
//   0x10  generation     u64  non-zero, increases on every change
//   0x18  layout_length  u16  bytes of `layout`, 0 to max_layout_size; 0
//                             is a host with no service VMs (a layout
//                             removed after its drives were sanitized)
//   0x1A  reserved       [6]  zero
//   0x20  layout         [layout_length] the `service-vm` lines exactly as
//                             kythira's render_service_vm_lines writes
//                             them: printable ASCII, each line ending in
//                             '\n' (proto/provisioning.hpp's rule)
//   then  signature      [64] Ed25519 over every byte before it
//
// A layout change is drain, sanitize, a new record, then a reboot the
// controller orders with host_power (Requirement 11): the new lines take
// effect at the next host boot and never under a running hull.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"
#include "proto/map_update.hpp"
#include "proto/provisioning.hpp"

namespace ak::proto {

inline constexpr std::uint32_t service_vm_layout_magic =
    0x4C53'4B41;  // "AKSL" as little-endian bytes
inline constexpr std::uint16_t service_vm_layout_version = 1;
inline constexpr std::size_t service_vm_layout_fixed_size = 0x20;
inline constexpr std::size_t min_service_vm_layout_size =
    service_vm_layout_fixed_size + ed25519_signature_size;
inline constexpr std::size_t max_service_vm_layout_size =
    min_service_vm_layout_size + max_layout_size;
inline constexpr std::size_t service_vm_layout_length_offset = 0x18;

struct ServiceVmLayout {
    KeyId key_id{no_key_id};
    std::uint64_t server_id{0};
    std::uint64_t generation{0};
    std::string layout{};  // empty: no service VMs
    Ed25519Signature signature{};
    friend auto operator==(const ServiceVmLayout&, const ServiceVmLayout&) -> bool = default;
};

// The bytes the signature covers: everything but the trailing signature.
[[nodiscard]] inline auto service_vm_layout_signed_bytes(std::span<const std::byte> frame) noexcept
    -> std::span<const std::byte> {
    return frame.size() < ed25519_signature_size
               ? frame.first(0)
               : frame.first(frame.size() - ed25519_signature_size);
}

inline auto set_service_vm_layout_signature(
    std::span<std::byte> frame,
    std::span<const std::byte, ed25519_signature_size> signature) noexcept -> void {
    if (frame.size() >= min_service_vm_layout_size) {
        std::ranges::copy(signature, frame.end() - ed25519_signature_size);
    }
}

namespace detail {

[[nodiscard]] inline auto check_service_vm_layout(const ServiceVmLayout& l) noexcept
    -> std::expected<void, DecodeError> {
    if (l.key_id == no_key_id) {
        return std::unexpected(DecodeError::bad_key_id);
    }
    if (l.server_id == 0) {
        return std::unexpected(DecodeError::bad_server_id);
    }
    if (l.generation == 0) {
        return std::unexpected(DecodeError::bad_generation);
    }
    return check_layout_text(l.layout);
}

}  // namespace detail

// Strict decode. Does not verify the signature: helm verifies
// service_vm_layout_signed_bytes(frame) against `signature` under
// `key_id`.
[[nodiscard]] inline auto decode_service_vm_layout(std::span<const std::byte> bytes)
    -> std::expected<ServiceVmLayout, DecodeError> {
    if (bytes.size() < min_service_vm_layout_size) {
        return std::unexpected(DecodeError::truncated);
    }
    wire::Reader r{bytes};
    const auto magic = r.le32().value_or(0);
    const auto version = r.le16().value_or(0);
    ServiceVmLayout l;
    l.key_id = r.le16().value_or(0);
    l.server_id = r.le64().value_or(0);
    l.generation = r.le64().value_or(0);
    const std::size_t length = r.le16().value_or(0);
    const bool zero = detail::all_zero(r.bytes(6).value_or(std::span<const std::byte>{}));
    if (magic != service_vm_layout_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (version != service_vm_layout_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (length > max_layout_size) {
        return std::unexpected(DecodeError::bad_service_vm);
    }
    const std::size_t size = min_service_vm_layout_size + length;
    if (bytes.size() < size) {
        return std::unexpected(DecodeError::truncated);
    }
    if (bytes.size() > size) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    // The length is exact, so these reads cannot fail.
    const auto text = r.bytes(length).value_or(std::span<const std::byte>{});
    l.layout.assign(reinterpret_cast<const char*>(text.data()), text.size());
    std::ranges::copy(r.bytes(ed25519_signature_size).value_or(std::span<const std::byte>{}),
                      l.signature.begin());
    if (!zero) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (auto ok = detail::check_service_vm_layout(l); !ok) {
        return std::unexpected(ok.error());
    }
    return l;
}

// Encodes a ServiceVmLayout (with whatever is in `signature`), enforcing
// every rule decode_service_vm_layout checks.
[[nodiscard]] inline auto encode_service_vm_layout(const ServiceVmLayout& l)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_service_vm_layout(l); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(min_service_vm_layout_size + l.layout.size());
    wire::Writer w{out};
    w.le32(service_vm_layout_magic);
    w.le16(service_vm_layout_version);
    w.le16(l.key_id);
    w.le64(l.server_id);
    w.le64(l.generation);
    w.le16(static_cast<std::uint16_t>(l.layout.size()));
    w.bytes(std::array<std::byte, 6>{});
    w.bytes(std::as_bytes(std::span{l.layout}));
    w.bytes(l.signature);
    return out;
}

}  // namespace ak::proto
