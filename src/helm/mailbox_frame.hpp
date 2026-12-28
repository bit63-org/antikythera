// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The Ethernet mailbox frame (.kiro/specs/dpu-profiles/ Requirement 2,
// task 3; design "Ethernet mailbox"): how a mailbox slot crosses the host
// port of a BlueField-2, which cannot present the BAR0 register file.
//
// One ethertype, 0x88B5 (IEEE 802 local experimental), on one host-facing
// function and its representor. The frame payload, after the Ethernet
// header, little-endian like the mailbox itself:
//
//   0x00  magic     u32  'AKMB' (the mailbox's own magic)
//   0x04  version   u8   frame format version (1)
//   0x05  kind      u8   FrameKind
//   0x06  epoch     u32  low 32 bits of the boot epoch (provisioning frame);
//                        a frame from another boot is dropped
//   0x0A  doorbell  u32  command: helm's command doorbell; response and
//                        event: the sender's count of that kind, from 1;
//                        ack: the value acknowledged; hello: 0;
//                        heartbeat: helm's count of heartbeats, from 1
//   0x0E  chunk     u16  0, except provision_request (the chunk asked
//                        for) and provision (the chunk carried)
//   0x10  chunks    u16  1: a 256-byte slot fits one frame on any link
//                        that carries Ethernet, so a slot is never split;
//                        provision: how many chunks the content has
//   0x12  body
//
// Bodies by kind:
//   command, response, event  one whole slot (256 bytes)
//   ack                       acked u8 (FrameKind acknowledged) | rsvd [3]
//   hello                     none
//   heartbeat                 none
//   provision_request         none
//   provision                 length u16 | status u16 | bytes [64]: the
//                             first `length` bytes of chunk `chunk` of
//                             the content, the rest zero (below)
//
// A heartbeat (helm-kvm-guests Requirement 10.3) goes from the active helm
// guest to hull every 5 s, sent from helm's main loop so a hung helm whose
// kernel still answers is caught; hull fences a guest that misses three.
// It carries no slot and is never acknowledged, so the slot state machine
// does not see it.
//
// provision_request and provision carry the provisioning frame to a host
// that HTTP-booted (dpu-profiles Requirement 4; Clark 2026-12-25): UEFI
// HTTP Boot fetches only the UKI, so hull-init asks helm for the frame on
// the mailbox link before it knows the boot epoch. Both go with epoch 0;
// the request's doorbell is hull-init's request number, which helm's
// answer repeats, so a late answer to an earlier request is recognised.
// hull-init extends PCR 15 with the frame's SHA-256 before decoding it,
// as it does for the boot function's partition. Neither is acked: hull
// asks again until it has an answer.
//
// Chunks (.kiro/specs/host-model-profiles/ task 7, the mechanism
// .kiro/specs/hull-host-agent/ task 13 uses too; design "Where a cardless
// host's frame comes from"). The content is what a boot function's
// ak-provisioning partition holds: the provisioning frame and, for a
// version 4 frame, the model profile after it, up to
// max_provision_content bytes. A version 3 frame's layout or a profile
// does not fit 64 bytes, so the answer is split: hull asks for chunk n
// (from 0, in order) and helm answers with chunk n of `chunks`, each 64
// bytes but the last (1 to 64). Every answer of one transfer carries the
// same `chunks`; one that does not starts it over. The status word:
//
//   0  not yet: length 0, chunk 0 of 1 (helm has no content for this boot
//      yet; hull keeps asking). With length > 0 it is the whole content
//      in one answer, as before chunks, which is how helm still answers a
//      content of at most 64 bytes, so a hull or helm from before chunks
//      agrees on every frame that fitted then.
//   1  chunk `chunk` of `chunks`.
//   2  unprovisioned: helm has no server ID for this host yet (a kvm host
//      before enrollment, hull-host-agent task 13c); length 0, chunk 0 of
//      1.
//
// Frames shorter than Ethernet's 46-byte minimum payload arrive padded, so
// an ack or hello may be followed by zero bytes up to that length; any
// other trailing byte is refused. Doorbells keep their BAR0 meaning, so a
// lost frame is resent and a duplicate recognised by its doorbell value;
// ordering and the one-command rule come from the mailbox above, not from
// the link (EthernetMailbox, hull's EthernetTransport).

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

#include "common/wire.hpp"
#include "helm/mailbox.hpp"

namespace ak::helm::mailbox_frame {

inline constexpr std::uint16_t ethertype = 0x88B5;
inline constexpr std::uint8_t version = 1;
inline constexpr std::size_t header_size = 0x12;
inline constexpr std::size_t ack_body_size = 4;
inline constexpr std::size_t provision_capacity = 64;
inline constexpr std::size_t provision_body_size = 4 + provision_capacity;
// The ak-provisioning partition's size: no content is larger.
inline constexpr std::size_t max_provision_content = std::size_t{1} << 20;
inline constexpr std::size_t max_provision_chunks =
    (max_provision_content + provision_capacity - 1) / provision_capacity;
// Ethernet's minimum payload; shorter frames are padded up to it.
inline constexpr std::size_t min_payload = 46;
inline constexpr std::size_t data_frame_size = header_size + mailbox::slot_size;
inline constexpr std::size_t max_frame_size = data_frame_size;
static_assert(header_size + provision_body_size <= max_frame_size);

// Values are part of the frame: never renumber.
enum class FrameKind : std::uint8_t {
    command = 1,            // helm to hull: the command slot
    response = 2,           // hull to helm: the response slot
    event = 3,              // hull to helm: the event slot
    ack = 4,                // either way: a frame of `acked` kind arrived
    hello = 5,              // hull to helm at attach: forget anything pending
    heartbeat = 6,          // helm to hull, on `kvm`: helm's main loop still runs
    provision_request = 7,  // hull-init to helm, before the epoch: the provisioning frame?
    provision = 8,          // helm to hull-init: the provisioning frame
};

[[nodiscard]] constexpr auto carries_slot(FrameKind k) noexcept -> bool {
    return k == FrameKind::command || k == FrameKind::response || k == FrameKind::event;
}

[[nodiscard]] constexpr auto known(FrameKind k) noexcept -> bool {
    return k >= FrameKind::command && k <= FrameKind::provision;
}

// Sent before the boot epoch is known: epoch 0 on the wire.
[[nodiscard]] constexpr auto pre_epoch(FrameKind k) noexcept -> bool {
    return k == FrameKind::provision_request || k == FrameKind::provision;
}

// A provision answer's status word (above). Values are part of the
// frame: never renumber.
enum class ProvisionStatus : std::uint16_t {
    not_yet = 0,  // or, with bytes, the whole content in one answer
    chunk = 1,
    unprovisioned = 2,
};

struct Frame {
    FrameKind kind{FrameKind::command};
    std::uint32_t epoch{0};
    std::uint32_t doorbell{0};
    FrameKind acked{FrameKind::command};    // ack only
    mailbox::Slot slot{};                   // command, response and event only
    std::vector<std::byte> provisioning{};  // provision only, at most provision_capacity
    // provision_request: the chunk asked for. provision: the chunk carried
    // and how many the content has. Every other kind: 0 of 1.
    std::uint16_t chunk{0};
    std::uint16_t chunks{1};
    ProvisionStatus status{ProvisionStatus::not_yet};  // provision only
    friend auto operator==(const Frame&, const Frame&) -> bool = default;
};

enum class FrameError : std::uint8_t {
    truncated,
    trailing_bytes,
    bad_magic,
    bad_version,
    unknown_kind,
    bad_chunking,
    reserved_not_zero,
    bad_provision,  // a provision answer whose status, length and chunk disagree
};

[[nodiscard]] constexpr auto to_string(FrameError e) noexcept -> const char* {
    switch (e) {
        case FrameError::truncated:
            return "truncated";
        case FrameError::trailing_bytes:
            return "trailing_bytes";
        case FrameError::bad_magic:
            return "bad_magic";
        case FrameError::bad_version:
            return "bad_version";
        case FrameError::unknown_kind:
            return "unknown_kind";
        case FrameError::bad_chunking:
            return "bad_chunking";
        case FrameError::reserved_not_zero:
            return "reserved_not_zero";
        case FrameError::bad_provision:
            return "bad_provision";
    }
    return "unknown";
}

namespace detail {

[[nodiscard]] constexpr auto body_size(FrameKind k) noexcept -> std::size_t {
    if (carries_slot(k)) {
        return mailbox::slot_size;
    }
    if (k == FrameKind::provision) {
        return provision_body_size;
    }
    return k == FrameKind::ack ? ack_body_size : 0;
}

[[nodiscard]] constexpr auto acked_ok(FrameKind k) noexcept -> bool {
    return k == FrameKind::command || k == FrameKind::response || k == FrameKind::event ||
           k == FrameKind::hello;
}

}  // namespace detail

[[nodiscard]] inline auto decode(std::span<const std::byte> bytes)
    -> std::expected<Frame, FrameError> {
    wire::Reader r{bytes};
    const auto magic = r.read<std::uint32_t>(wire::Order::little);
    const auto ver = r.u8();
    const auto kind = r.u8();
    const auto epoch = r.read<std::uint32_t>(wire::Order::little);
    const auto doorbell = r.read<std::uint32_t>(wire::Order::little);
    const auto chunk = r.read<std::uint16_t>(wire::Order::little);
    const auto chunks = r.read<std::uint16_t>(wire::Order::little);
    if (!chunks) {
        return std::unexpected(FrameError::truncated);
    }
    if (*magic != mailbox::magic) {
        return std::unexpected(FrameError::bad_magic);
    }
    if (*ver != version) {
        return std::unexpected(FrameError::bad_version);
    }
    Frame f;
    f.kind = static_cast<FrameKind>(*kind);
    if (!known(f.kind)) {
        return std::unexpected(FrameError::unknown_kind);
    }
    // Only the provision kinds are chunked; a request asks for one chunk.
    const bool chunked = f.kind == FrameKind::provision;
    if (f.kind == FrameKind::provision_request ? *chunks != 1
        : chunked                              ? (*chunks == 0 || *chunk >= *chunks)
                                               : (*chunk != 0 || *chunks != 1)) {
        return std::unexpected(FrameError::bad_chunking);
    }
    f.chunk = *chunk;
    f.chunks = *chunks;
    f.epoch = *epoch;
    f.doorbell = *doorbell;
    const std::size_t body = detail::body_size(f.kind);
    if (r.remaining() < body) {
        return std::unexpected(FrameError::truncated);
    }
    const auto rest = bytes.subspan(header_size);
    if (carries_slot(f.kind)) {
        std::ranges::copy(rest.first(mailbox::slot_size), f.slot.begin());
    } else if (f.kind == FrameKind::ack) {
        f.acked = static_cast<FrameKind>(rest[0]);
        if (!detail::acked_ok(f.acked)) {
            return std::unexpected(FrameError::unknown_kind);
        }
        if (std::ranges::any_of(rest.subspan(1, ack_body_size - 1),
                                [](std::byte b) { return b != std::byte{0}; })) {
            return std::unexpected(FrameError::reserved_not_zero);
        }
    } else if (f.kind == FrameKind::provision) {
        wire::Reader b{rest.first(provision_body_size)};
        const auto length = *b.le16();
        const auto status = *b.le16();
        if (length > provision_capacity) {
            return std::unexpected(FrameError::bad_provision);
        }
        const bool single = f.chunk == 0 && f.chunks == 1;
        switch (status) {
            case static_cast<std::uint16_t>(ProvisionStatus::not_yet):
                if (!single) {
                    return std::unexpected(FrameError::bad_provision);
                }
                break;
            case static_cast<std::uint16_t>(ProvisionStatus::chunk):
                // Every chunk but the last is full.
                if (length == 0 || (f.chunk + 1U < f.chunks && length != provision_capacity)) {
                    return std::unexpected(FrameError::bad_provision);
                }
                break;
            case static_cast<std::uint16_t>(ProvisionStatus::unprovisioned):
                if (!single || length != 0) {
                    return std::unexpected(FrameError::bad_provision);
                }
                break;
            default:
                return std::unexpected(FrameError::bad_provision);
        }
        f.status = static_cast<ProvisionStatus>(status);
        const auto data = rest.subspan(4, provision_capacity);
        if (std::ranges::any_of(data.subspan(length),
                                [](std::byte x) { return x != std::byte{0}; })) {
            return std::unexpected(FrameError::reserved_not_zero);
        }
        f.provisioning.assign(data.begin(), data.begin() + length);
    } else if (f.kind == FrameKind::hello && f.doorbell != 0) {
        return std::unexpected(FrameError::reserved_not_zero);
    }
    if (pre_epoch(f.kind) && f.epoch != 0) {
        return std::unexpected(FrameError::reserved_not_zero);
    }
    // Only a short frame may carry Ethernet's zero padding.
    const auto tail = rest.subspan(body);
    if (!tail.empty() && (bytes.size() > min_payload || std::ranges::any_of(tail, [](std::byte b) {
                              return b != std::byte{0};
                          }))) {
        return std::unexpected(FrameError::trailing_bytes);
    }
    return f;
}

[[nodiscard]] inline auto encode(const Frame& f) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(header_size + detail::body_size(f.kind));
    wire::Writer w{out};
    w.le32(mailbox::magic);
    w.u8(version);
    w.u8(static_cast<std::uint8_t>(f.kind));
    w.le32(pre_epoch(f.kind) ? 0 : f.epoch);
    w.le32(f.kind == FrameKind::hello ? 0 : f.doorbell);
    const bool chunked = f.kind == FrameKind::provision_request || f.kind == FrameKind::provision;
    w.le16(chunked ? f.chunk : 0);
    w.le16(f.kind == FrameKind::provision ? f.chunks : 1);
    if (carries_slot(f.kind)) {
        w.bytes(f.slot);
    } else if (f.kind == FrameKind::ack) {
        w.u8(static_cast<std::uint8_t>(f.acked));
        w.bytes(std::array<std::byte, ack_body_size - 1>{});
    } else if (f.kind == FrameKind::provision) {
        const auto n = std::min(f.provisioning.size(), provision_capacity);
        w.le16(static_cast<std::uint16_t>(n));
        w.le16(static_cast<std::uint16_t>(f.status));
        w.bytes(std::span{f.provisioning}.first(n));
        std::array<std::byte, provision_capacity> zeros{};
        w.bytes(std::span{zeros}.first(provision_capacity - n));
    }
    return out;
}

// helm's answer to a provision_request for chunk `chunk` of `content`
// (empty: none yet), with the request's doorbell. A content of at most
// provision_capacity bytes goes whole, as before chunks; nullopt for a
// chunk past the end or a content too large to send.
[[nodiscard]] inline auto provision_answer(std::span<const std::byte> content, std::uint16_t chunk,
                                           std::uint32_t doorbell) -> std::optional<Frame> {
    Frame f{.kind = FrameKind::provision, .doorbell = doorbell};
    if (content.size() <= provision_capacity) {
        if (chunk != 0) {
            return std::nullopt;
        }
        f.provisioning.assign(content.begin(), content.end());
        return f;  // not_yet, or the whole content in one answer
    }
    if (content.size() > max_provision_content) {
        return std::nullopt;
    }
    const auto chunks = (content.size() + provision_capacity - 1) / provision_capacity;
    if (chunk >= chunks) {
        return std::nullopt;
    }
    const auto at = std::size_t{chunk} * provision_capacity;
    const auto piece = content.subspan(at, std::min(provision_capacity, content.size() - at));
    f.provisioning.assign(piece.begin(), piece.end());
    f.chunk = chunk;
    f.chunks = static_cast<std::uint16_t>(chunks);
    f.status = ProvisionStatus::chunk;
    return f;
}

// hull's side: the chunks of one content, put back together in order.
class ProvisionAssembly {
public:
    enum class Step : std::uint8_t {
        waiting,        // not yet: keep asking for chunk 0
        unprovisioned,  // helm has no server ID for this host
        more,           // took a chunk; ask for next_chunk()
        restarted,      // a different `chunks`: begun again from chunk 0
        ignored,        // not the chunk asked for (late or repeated)
        done,           // content() is whole
        too_large,      // more than max_provision_content: begun again
    };

    [[nodiscard]] auto next_chunk() const noexcept -> std::uint16_t { return _next; }
    [[nodiscard]] auto content() const noexcept -> const std::vector<std::byte>& {
        return _content;
    }

    // A decoded provision answer.
    auto offer(const Frame& f) -> Step {
        if (f.status == ProvisionStatus::unprovisioned) {
            return Step::unprovisioned;
        }
        if (f.status == ProvisionStatus::not_yet) {
            if (f.provisioning.empty()) {
                return Step::waiting;
            }
            if (_next != 0) {
                return Step::ignored;  // a late answer from before chunks were offered
            }
            _content = f.provisioning;
            return Step::done;
        }
        if (_next != 0 && f.chunks != _chunks) {
            restart();
            if (f.chunk != 0) {
                return Step::restarted;
            }
        }
        if (f.chunk != _next) {
            return Step::ignored;
        }
        if (std::size_t{f.chunks} > max_provision_chunks) {
            restart();
            return Step::too_large;
        }
        _chunks = f.chunks;
        _content.insert(_content.end(), f.provisioning.begin(), f.provisioning.end());
        ++_next;
        return _next == _chunks ? Step::done : Step::more;
    }

private:
    auto restart() -> void {
        _content.clear();
        _next = 0;
        _chunks = 0;
    }

    std::vector<std::byte> _content;
    std::uint16_t _next{0};
    std::uint16_t _chunks{0};
};

// True if `later` is after `earlier` in u32 wrap-around order (within half
// the space), as doorbells and counts compare.
[[nodiscard]] constexpr auto after(std::uint32_t later, std::uint32_t earlier) noexcept -> bool {
    const std::uint32_t d = later - earlier;
    return d != 0 && d < 0x8000'0000U;
}

}  // namespace ak::helm::mailbox_frame
