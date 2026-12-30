// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The Ethernet sideband frame (.kiro/specs/bluefield2-control-card/
// Requirement 7.4, design "Combined and split placement"; task 9): how
// OarLink's SMBus packets cross the direct cable between a control card
// and a data card. One ethertype, 0x88B5 (the IEEE local experimental type
// the mailbox also uses, on a different link), told apart by its magic.
// The payload after the Ethernet header, little-endian:
//
//   0x00  magic    u32  'AKSB'
//   0x04  version  u8   frame format version (1)
//   0x05  slot     u8   the data role's sideband slot
//   0x06  seq      u32  0: hello; else the sender's frame number in this
//                       session, from 1, one more per frame
//   0x0A  body     hello: HelloBody (56 bytes); data: one SMBus packet as
//                  SocketBinding carries it (its byte count gives its
//                  length)
//   ....  tag      [16] data: the AES-256-GCM tag, no plaintext, over
//                  bytes [0x00, end of body) as additional data, under the
//                  sender's direction key, nonce seq u32 | slot u8 |
//                  direction u8 | zero [6]; hello: zero
//
// HelloBody:
//   0x00  role       u8   1 control (helm), 2 data
//   0x01  rsvd       [7]
//   0x08  public_key [32] the sender's static X25519 key
//   0x28  nonce      [16] fresh at every session the sender starts
//
// Frames shorter than Ethernet's 46-byte minimum payload arrive padded with
// zero bytes up to it; any other trailing byte is refused. The hello is
// not authenticated (nothing is shared yet); the static keys are, by
// pinning: helm keeps the data card's key from the role's enrollment and
// refuses another, so a moved or tapped cable carries nothing either end
// accepts (EthernetSidebandBinding, helm/sideband_ethernet.hpp).

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <variant>
#include <vector>

#include "helm/mctp.hpp"

namespace ak::helm::sideband_frame {

inline constexpr std::uint16_t ethertype = 0x88B5;
inline constexpr std::uint32_t magic = 0x4253'4B41;  // "AKSB" as little-endian bytes
inline constexpr std::uint8_t version = 1;
inline constexpr std::size_t header_size = 0x0A;
inline constexpr std::size_t tag_size = 16;
inline constexpr std::size_t key_size = 32;
inline constexpr std::size_t nonce_size = 16;
inline constexpr std::size_t hello_body_size = 0x38;
inline constexpr std::size_t min_payload = 46;
inline constexpr std::size_t hello_frame_size = header_size + hello_body_size + tag_size;
inline constexpr std::size_t max_frame_size = header_size + mctp::max_packet_size + tag_size;

// True when `payload` starts with the sideband's magic. On the host_storage
// placement (storage-vm-nvme Requirement 19) sideband frames share the host
// port with the Ethernet mailbox's, same ethertype: each end tells them
// apart by this before decoding either.
[[nodiscard]] constexpr auto has_magic(std::span<const std::byte> payload) noexcept -> bool {
    return payload.size() >= 4 && (std::to_integer<std::uint32_t>(payload[0]) |
                                   (std::to_integer<std::uint32_t>(payload[1]) << 8U) |
                                   (std::to_integer<std::uint32_t>(payload[2]) << 16U) |
                                   (std::to_integer<std::uint32_t>(payload[3]) << 24U)) == magic;
}
// The slot byte of a frame that has_magic (0x05), or 0 when it is too short.
[[nodiscard]] constexpr auto frame_slot(std::span<const std::byte> payload) noexcept
    -> std::uint8_t {
    return payload.size() > 5 ? std::to_integer<std::uint8_t>(payload[5]) : 0;
}

using PublicKey = std::array<std::byte, key_size>;
using Nonce = std::array<std::byte, nonce_size>;
using Tag = std::array<std::byte, tag_size>;

// Values are part of the frame: never renumber.
enum class Role : std::uint8_t {
    control = 1,
    data = 2,
};

struct Hello {
    Role role{Role::control};
    PublicKey public_key{};
    Nonce nonce{};
    friend auto operator==(const Hello&, const Hello&) -> bool = default;
};

struct Data {
    std::uint32_t seq{1};           // non-zero
    std::vector<std::byte> packet;  // one SMBus packet
    Tag tag{};
    friend auto operator==(const Data&, const Data&) -> bool = default;
};

struct Frame {
    std::uint8_t slot{0};
    std::variant<Hello, Data> body;
    friend auto operator==(const Frame&, const Frame&) -> bool = default;
};

enum class FrameError : std::uint8_t {
    truncated,
    trailing_bytes,
    bad_magic,
    bad_version,
    bad_role,
    bad_packet,  // a byte count outside the SMBus binding's range
    reserved_not_zero,
};

[[nodiscard]] auto to_string(FrameError e) noexcept -> const char*;

// The SMBus packet's length from its byte count (prefix + count + PEC),
// or 0 if the bytes cannot start a packet (fewer than the prefix, or a
// count below one transport header and source address).
[[nodiscard]] auto packet_length(std::span<const std::byte> bytes) noexcept -> std::size_t;

[[nodiscard]] auto decode(std::span<const std::byte> bytes) -> std::expected<Frame, FrameError>;

// The encoding (unpadded; the link pads). Data frames carry `tag` as
// given; tag_input() is what it covers.
[[nodiscard]] auto encode(const Frame& frame) -> std::expected<std::vector<std::byte>, FrameError>;

// The bytes a data frame's tag covers: header and packet.
[[nodiscard]] auto tag_input(std::span<const std::byte> encoded) -> std::span<const std::byte>;

// The GCM nonce of a data frame.
[[nodiscard]] auto gcm_nonce(std::uint32_t seq, std::uint8_t slot, Role sender) noexcept
    -> std::array<std::byte, 12>;

}  // namespace ak::helm::sideband_frame
