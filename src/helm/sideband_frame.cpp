// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/sideband_frame.hpp"

#include <algorithm>

#include "common/wire.hpp"

namespace ak::helm::sideband_frame {

namespace {

auto all_zero(std::span<const std::byte> b) -> bool {
    return std::ranges::all_of(b, [](std::byte x) { return x == std::byte{0}; });
}

// After `used` bytes, only padding up to Ethernet's minimum may follow.
auto check_tail(std::span<const std::byte> bytes, std::size_t used)
    -> std::expected<void, FrameError> {
    if (bytes.size() > used && (bytes.size() > min_payload || !all_zero(bytes.subspan(used)))) {
        return std::unexpected(FrameError::trailing_bytes);
    }
    return {};
}

}  // namespace

auto to_string(FrameError e) noexcept -> const char* {
    switch (e) {
        case FrameError::truncated:
            return "truncated";
        case FrameError::trailing_bytes:
            return "trailing_bytes";
        case FrameError::bad_magic:
            return "bad_magic";
        case FrameError::bad_version:
            return "bad_version";
        case FrameError::bad_role:
            return "bad_role";
        case FrameError::bad_packet:
            return "bad_packet";
        case FrameError::reserved_not_zero:
            return "reserved_not_zero";
    }
    return "unknown";
}

auto packet_length(std::span<const std::byte> bytes) noexcept -> std::size_t {
    if (bytes.size() < mctp::smbus_prefix_size) {
        return 0;
    }
    const auto count = std::to_integer<std::size_t>(bytes[2]);
    if (count < mctp::counted_overhead) {
        return 0;
    }
    return mctp::smbus_prefix_size + count + mctp::pec_size;
}

auto decode(std::span<const std::byte> bytes) -> std::expected<Frame, FrameError> {
    wire::Reader r{bytes};
    const auto m = r.le32();
    const auto v = r.u8();
    const auto slot = r.u8();
    const auto seq = r.le32();
    if (!m || !v || !slot || !seq) {
        return std::unexpected(FrameError::truncated);
    }
    if (*m != magic) {
        return std::unexpected(FrameError::bad_magic);
    }
    if (*v != version) {
        return std::unexpected(FrameError::bad_version);
    }
    Frame f{.slot = *slot, .body = Hello{}};
    const auto rest = bytes.subspan(header_size);
    if (*seq == 0) {
        if (rest.size() < hello_body_size + tag_size) {
            return std::unexpected(FrameError::truncated);
        }
        Hello h;
        const auto role = std::to_integer<std::uint8_t>(rest[0]);
        if (role != static_cast<std::uint8_t>(Role::control) &&
            role != static_cast<std::uint8_t>(Role::data)) {
            return std::unexpected(FrameError::bad_role);
        }
        h.role = static_cast<Role>(role);
        if (!all_zero(rest.subspan(1, 7)) || !all_zero(rest.subspan(hello_body_size, tag_size))) {
            return std::unexpected(FrameError::reserved_not_zero);
        }
        std::ranges::copy(rest.subspan(8, key_size), h.public_key.begin());
        std::ranges::copy(rest.subspan(8 + key_size, nonce_size), h.nonce.begin());
        if (auto ok = check_tail(bytes, hello_frame_size); !ok) {
            return std::unexpected(ok.error());
        }
        f.body = h;
        return f;
    }
    const auto len = packet_length(rest);
    if (len == 0 && rest.size() >= mctp::smbus_prefix_size) {
        return std::unexpected(FrameError::bad_packet);
    }
    if (len == 0 || rest.size() < len + tag_size) {
        return std::unexpected(FrameError::truncated);
    }
    Data d;
    d.seq = *seq;
    d.packet.assign(rest.begin(), rest.begin() + static_cast<std::ptrdiff_t>(len));
    std::ranges::copy(rest.subspan(len, tag_size), d.tag.begin());
    if (auto ok = check_tail(bytes, header_size + len + tag_size); !ok) {
        return std::unexpected(ok.error());
    }
    f.body = std::move(d);
    return f;
}

auto encode(const Frame& frame) -> std::expected<std::vector<std::byte>, FrameError> {
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.le32(magic);
    w.u8(version);
    w.u8(frame.slot);
    if (const auto* h = std::get_if<Hello>(&frame.body)) {
        if (h->role != Role::control && h->role != Role::data) {
            return std::unexpected(FrameError::bad_role);
        }
        w.le32(0);
        w.u8(static_cast<std::uint8_t>(h->role));
        out.resize(out.size() + 7);
        w.bytes(h->public_key);
        w.bytes(h->nonce);
        out.resize(out.size() + tag_size);
        return out;
    }
    const auto& d = std::get<Data>(frame.body);
    if (d.seq == 0) {
        return std::unexpected(FrameError::bad_packet);
    }
    if (d.packet.size() > mctp::max_packet_size || packet_length(d.packet) != d.packet.size()) {
        return std::unexpected(FrameError::bad_packet);
    }
    w.le32(d.seq);
    w.bytes(d.packet);
    w.bytes(d.tag);
    return out;
}

auto tag_input(std::span<const std::byte> encoded) -> std::span<const std::byte> {
    return encoded.first(encoded.size() >= tag_size ? encoded.size() - tag_size : 0);
}

auto gcm_nonce(std::uint32_t seq, std::uint8_t slot, Role sender) noexcept
    -> std::array<std::byte, 12> {
    std::array<std::byte, 12> n{};
    for (std::size_t i = 0; i < 4; ++i) {
        n[i] = static_cast<std::byte>((seq >> (8 * i)) & 0xFFU);
    }
    n[4] = std::byte{slot};
    n[5] = static_cast<std::byte>(sender);
    return n;
}

}  // namespace ak::helm::sideband_frame
