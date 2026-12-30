// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Provisioning: the measured file helm puts beside hull's UKI in the boot
// function, telling one boot of the host who it is and where its replay
// protection starts (.kiro/specs/cold-start/ Requirement 6, task 3;
// design "Why a boot epoch").
//
// hull refuses a command whose sequence number is not above the last one
// it accepted, but it has no disk: every boot starts from nothing, so an
// envelope captured before a power cycle could be replayed after it. helm
// records the last sequence number it relayed in its sealed store before
// relaying each command, and passes it here as `sequence_floor`; hull
// accepts only sequence numbers above it. `boot_epoch` is the secure
// element's counter, advanced before every host boot, so each boot is
// numbered and two boots never share one.
//
// The file is measured with the rest of the boot function, so the host
// cannot pick its own floor without changing its measurement.
//
// Layout (little-endian; 0x20 bytes in version 1, 0x28 in version 2,
// 0x28 plus the layout's length in version 3, 0x48 plus the layout's
// length in version 4):
//   0x00  magic           u32  'AKPV'
//   0x04  version         u16  frame format version (1 to 4)
//   0x06  mailbox         u8   MailboxTransport: how hull reaches helm's
//                              mailbox on this boot (dpu-profiles
//                              Requirement 1, task 1); 0, BAR0, is what
//                              every frame before the field meant
//   0x07  reserved        u8   zero
//   0x08  server_id       u64  this server; non-zero
//   0x10  boot_epoch      u64  the secure element's boot counter; non-zero
//   0x18  sequence_floor  u64  last command sequence number helm relayed;
//                              0 if none ever was
//   version 2 only:
//   0x20  cell_id         u32  the cell whose certified controller keys
//                              hull trusts (kythira fleet-cells
//                              Requirement 5); 0 for a deployment with no
//                              cells
//   0x24  reserved        u32  zero
//   version 3 only (in place of version 2's reserved word):
//   0x24  layout_length   u16  bytes of `layout`, 1 to max_layout_size
//   0x26  flags           u8   bit 0: cell_id is set (else it is zero)
//   0x27  reserved        u8   zero
//   0x28  layout          [layout_length] the host's service VM lines
//                              (.kiro/specs/hull-host-agent/ Requirement
//                              11.1): printable ASCII lines, each ending
//                              in '\n', as kythira's metal registry
//                              renders them; hull/service_vm_config.hpp
//                              parses them
//   version 4 only (version 3's head, then):
//   0x24  layout_length   u16  as version 3, but 0 (no layout) is allowed
//   0x28  profile_sha256  [32] SHA-256 of the model profile that follows
//                              the frame (proto/model_profile.hpp); never
//                              all zero
//   0x48  layout          [layout_length] as version 3
//
// Version 4 names the host's model profile
// (.kiro/specs/host-model-profiles/ Requirement 3): the record holding
// what used to be baked into the image as /etc/hull/hull.conf. The frame
// is measured into PCR 15 as before, and the profile is bound to it by
// this digest, so the PCR a host quotes covers which profile it booted
// without the profile being measured itself. Every frame that carries a
// profile is version 4; versions 1 to 3 mean "no profile", which only a
// build with a baked-in hull.conf accepts (hull/model_profile.hpp).
//
// A server with no cell configured gets version 1, so its frame (and the
// PCR it is measured into) is exactly what it was before cells existed.
// Being measured, the cell is as fixed as the server ID: a host cannot
// move itself into another cell's trust.
//
// A storage host with service VMs gets version 3: its layout is per host,
// so it travels in the frame that is already measured into PCR 15 before
// hull reads a byte of it, and the PCR 15 a host quotes covers the layout
// it runs. No other version carries a layout, so every frame before
// service VMs existed is the frame it was. The codec checks only the
// layout's bytes (printable ASCII and '\n', ending in '\n'); what the
// lines mean is hull's to check. Over the mailbox link (an HTTP-booted
// host) a frame longer than one 64-byte provision answer crosses in
// chunks (helm/mailbox_frame.hpp; host-model-profiles task 7).
//
// hull reads the transport before it can talk to helm, so it comes from
// here rather than from the mailbox; it is measured with the rest.
//
// hull also still reads the older provisioning file that holds only the
// server ID in decimal (hull/host_setup.hpp); a file that starts with this
// magic is this frame.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/wire.hpp"
#include "proto/codec.hpp"
#include "proto/standing_set.hpp"

namespace ak::proto {

inline constexpr std::uint32_t provisioning_magic = 0x5650'4B41;  // "AKPV" as little-endian bytes
inline constexpr std::uint16_t provisioning_version = 1;
inline constexpr std::uint16_t provisioning_cell_version = 2;
inline constexpr std::size_t provisioning_size = 0x20;       // version 1
inline constexpr std::size_t provisioning_cell_size = 0x28;  // version 2
inline constexpr std::uint16_t provisioning_layout_version = 3;
inline constexpr std::uint16_t provisioning_profile_version = 4;
inline constexpr std::size_t provisioning_profile_size = 0x48;  // version 4, before its layout
inline constexpr std::size_t provisioning_version_offset = 4;
inline constexpr std::size_t provisioning_layout_length_offset = 0x24;
// The longest layout a frame carries: two service VMs' lines with room to
// spare (kythira's own limits allow more, but a layout past this is
// refused here rather than truncated).
inline constexpr std::size_t max_layout_size = 2048;
inline constexpr std::size_t max_provisioning_size = provisioning_profile_size + max_layout_size;
inline constexpr std::uint8_t provisioning_flag_cell = 0x01;

// Values are part of the frame: never renumber.
enum class MailboxTransport : std::uint8_t {
    bar0 = 0,      // a register file in BAR0 (backplane, harbor's vfio-user, bluefield3)
    ethernet = 1,  // Ethernet frames on the host port (bluefield2; dpu-profiles Requirement 2)
};

[[nodiscard]] constexpr auto known(MailboxTransport t) noexcept -> bool {
    return t == MailboxTransport::bar0 || t == MailboxTransport::ethernet;
}

// The MAC helm gives the BlueField-2 host-facing virtio-net function that
// carries the Ethernet mailbox, so hull can tell it from the guest NIC
// functions that share its PCI IDs (.kiro/specs/host-model-profiles/
// task 3, design "Finding the mailbox without the profile"): locally
// administered, "AKMB" then 1 (hull's own source MAC when a function
// offers none ends in 0). No guest NIC may be given it.
inline constexpr std::array<std::byte, 6> mailbox_function_mac{std::byte{0x02}, std::byte{'A'},
                                                               std::byte{'K'},  std::byte{'M'},
                                                               std::byte{'B'},  std::byte{0x01}};

[[nodiscard]] constexpr auto is_mailbox_function_mac(std::span<const std::byte, 6> mac) noexcept
    -> bool {
    return std::ranges::equal(mac, mailbox_function_mac);
}

struct Provisioning {
    std::uint64_t server_id{0};
    std::uint64_t boot_epoch{0};
    std::uint64_t sequence_floor{0};
    MailboxTransport mailbox{MailboxTransport::bar0};
    std::optional<std::uint32_t> cell_id{};  // version 2 when set
    std::string layout{};                    // version 3 when non-empty
    // Version 4 when set: the model profile's SHA-256.
    std::optional<ImageDigest> profile_sha256{};
    friend auto operator==(const Provisioning&, const Provisioning&) -> bool = default;
};

// The size of the frame whose first bytes are `head`: by its version, or
// provisioning_size when the version is unknown, so decoding then reports
// it. A version 3 head must hold provisioning_cell_size bytes for its
// layout's length to be read; with fewer, or with a length out of range,
// the size is provisioning_cell_size, so decoding reports that too.
// Version 4 likewise, with provisioning_profile_size (and a length of 0
// allowed).
[[nodiscard]] inline auto provisioning_frame_size(std::span<const std::byte> head) noexcept
    -> std::size_t {
    wire::Reader r{head.subspan(std::min(head.size(), provisioning_version_offset))};
    const auto version = r.le16().value_or(0);
    if (version == provisioning_cell_version) {
        return provisioning_cell_size;
    }
    if (version == provisioning_layout_version || version == provisioning_profile_version) {
        const bool v4 = version == provisioning_profile_version;
        const std::size_t fixed = v4 ? provisioning_profile_size : provisioning_cell_size;
        if (head.size() < provisioning_cell_size) {
            return fixed;
        }
        wire::Reader l{head.subspan(provisioning_layout_length_offset)};
        const auto length = l.le16().value_or(0);
        if ((length == 0 && !v4) || length > max_layout_size) {
            return fixed;
        }
        return fixed + length;
    }
    return provisioning_size;
}

// Whether `bytes` claims to be a Provisioning frame (starts with its magic).
[[nodiscard]] inline auto is_provisioning_frame(std::span<const std::byte> bytes) noexcept -> bool {
    wire::Reader r{bytes};
    return r.le32().value_or(0) == provisioning_magic;
}

namespace detail {

// A service VM layout's bytes (version 3 and 4 frames, and the
// service_vm_layout record that carries it to helm,
// proto/service_vm_layout.hpp): printable ASCII lines, each ending in
// '\n'. Empty is no layout.
[[nodiscard]] inline auto check_layout_text(std::string_view layout) noexcept
    -> std::expected<void, DecodeError> {
    if (layout.size() > max_layout_size) {
        return std::unexpected(DecodeError::bad_service_vm);
    }
    if (!layout.empty()) {
        const bool text = std::ranges::all_of(
            layout, [](char c) { return c == '\n' || (c >= 0x20 && c <= 0x7E); });
        if (!text || layout.back() != '\n') {
            return std::unexpected(DecodeError::bad_text);
        }
    }
    return {};
}

[[nodiscard]] inline auto check_provisioning(const Provisioning& p) noexcept
    -> std::expected<void, DecodeError> {
    if (p.server_id == 0) {
        return std::unexpected(DecodeError::bad_server_id);
    }
    if (p.boot_epoch == 0) {
        return std::unexpected(DecodeError::bad_id);
    }
    if (!known(p.mailbox)) {
        return std::unexpected(DecodeError::unknown_value);
    }
    if (p.layout.size() > max_layout_size) {
        return std::unexpected(DecodeError::bad_service_vm);
    }
    if (p.profile_sha256 && detail::all_zero(*p.profile_sha256)) {
        return std::unexpected(DecodeError::bad_model_profile);
    }
    return check_layout_text(p.layout);
}

}  // namespace detail

[[nodiscard]] inline auto decode_provisioning(std::span<const std::byte> bytes)
    -> std::expected<Provisioning, DecodeError> {
    if (bytes.size() < provisioning_size) {
        return std::unexpected(DecodeError::truncated);
    }
    const auto size = provisioning_frame_size(bytes);
    if (bytes.size() < size) {
        return std::unexpected(DecodeError::truncated);
    }
    if (bytes.size() > size) {
        return std::unexpected(DecodeError::trailing_bytes);
    }
    // The length is exact, so these reads cannot fail.
    wire::Reader r{bytes};
    const auto magic = r.le32().value_or(0);
    const auto version = r.le16().value_or(0);
    const auto mailbox = r.u8().value_or(0);
    bool zero = r.u8().value_or(1) == 0;
    Provisioning p;
    p.mailbox = static_cast<MailboxTransport>(mailbox);
    p.server_id = r.le64().value_or(0);
    p.boot_epoch = r.le64().value_or(0);
    p.sequence_floor = r.le64().value_or(0);
    bool layout_ok = true;
    if (version == provisioning_cell_version) {
        p.cell_id = r.le32().value_or(0);
        zero = zero && r.le32().value_or(1) == 0;
    } else if (version == provisioning_layout_version || version == provisioning_profile_version) {
        const bool v4 = version == provisioning_profile_version;
        const auto cell = r.le32().value_or(0);
        const auto length = r.le16().value_or(0);
        const auto flags = r.u8().value_or(0);
        zero = zero && r.u8().value_or(1) == 0 && (flags & ~provisioning_flag_cell) == 0;
        if ((flags & provisioning_flag_cell) != 0) {
            p.cell_id = cell;
        } else {
            zero = zero && cell == 0;
        }
        if (v4) {
            ImageDigest d{};
            std::ranges::copy(r.bytes(image_digest_size).value_or(std::span<const std::byte>{}),
                              d.begin());
            p.profile_sha256 = d;
        }
        // provisioning_frame_size() gave the size from this length, so a
        // length out of range left exactly the head: refused below.
        layout_ok = (length != 0 || v4) && length <= max_layout_size;
        if (layout_ok && length != 0) {
            const auto text = r.bytes(length).value_or(std::span<const std::byte>{});
            p.layout.assign(reinterpret_cast<const char*>(text.data()), text.size());
        }
    }
    if (magic != provisioning_magic) {
        return std::unexpected(DecodeError::bad_magic);
    }
    if (version != provisioning_version && version != provisioning_cell_version &&
        version != provisioning_layout_version && version != provisioning_profile_version) {
        return std::unexpected(DecodeError::bad_version);
    }
    if (!layout_ok) {
        return std::unexpected(DecodeError::bad_service_vm);
    }
    if (!zero) {
        return std::unexpected(DecodeError::reserved_not_zero);
    }
    if (auto ok = detail::check_provisioning(p); !ok) {
        return std::unexpected(ok.error());
    }
    return p;
}

[[nodiscard]] inline auto encode_provisioning(const Provisioning& p)
    -> std::expected<std::vector<std::byte>, DecodeError> {
    if (auto ok = detail::check_provisioning(p); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    const bool profile = p.profile_sha256.has_value();
    const bool layout = profile || !p.layout.empty();
    out.reserve(profile     ? provisioning_profile_size + p.layout.size()
                : layout    ? provisioning_cell_size + p.layout.size()
                : p.cell_id ? provisioning_cell_size
                            : provisioning_size);
    wire::Writer w{out};
    w.le32(provisioning_magic);
    w.le16(profile     ? provisioning_profile_version
           : layout    ? provisioning_layout_version
           : p.cell_id ? provisioning_cell_version
                       : provisioning_version);
    w.u8(static_cast<std::uint8_t>(p.mailbox));
    w.u8(0);
    w.le64(p.server_id);
    w.le64(p.boot_epoch);
    w.le64(p.sequence_floor);
    if (layout) {
        w.le32(p.cell_id.value_or(0));
        w.le16(static_cast<std::uint16_t>(p.layout.size()));
        w.u8(p.cell_id ? provisioning_flag_cell : 0);
        w.u8(0);
        if (profile) {
            w.bytes(*p.profile_sha256);
        }
        w.bytes(std::as_bytes(std::span{p.layout}));
    } else if (p.cell_id) {
        w.le32(*p.cell_id);
        w.le32(0);
    }
    return out;
}

}  // namespace ak::proto
