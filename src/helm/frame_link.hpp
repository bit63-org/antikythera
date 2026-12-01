// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// FrameLink: one point-to-point Ethernet link carrying only the mailbox
// ethertype (.kiro/specs/dpu-profiles/ task 3). helm opens it on the
// representor of the host port, hull on the host-facing function: through
// AF_PACKET here (helm always; hull's fallback when the card has no
// virtio-net emulation), or through hull's own userspace virtio-net driver.
//
// A link moves frame payloads, the bytes after the Ethernet header. The
// link has exactly two ends, so frames go to the broadcast address and
// nothing depends on learning the peer's MAC.

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>

namespace ak::helm {

class FrameLink {
public:
    FrameLink() = default;
    FrameLink(const FrameLink&) = delete;
    auto operator=(const FrameLink&) -> FrameLink& = delete;
    FrameLink(FrameLink&&) = delete;
    auto operator=(FrameLink&&) -> FrameLink& = delete;
    virtual ~FrameLink() = default;

    // Sends one payload; false if the link refused it.
    [[nodiscard]] virtual auto send(std::span<const std::byte> payload) -> bool = 0;
    // The next payload waiting, copied into `buffer`, and its full length,
    // which is more than buffer.size() when it did not fit (the caller
    // drops it); nullopt when none is waiting. Never blocks.
    [[nodiscard]] virtual auto receive(std::span<std::byte> buffer)
        -> std::optional<std::size_t> = 0;
    // Readable when a payload is waiting, or -1 if the link has no fd.
    [[nodiscard]] virtual auto fd() const noexcept -> int = 0;
};

struct PacketLinkError {
    std::string step;  // what failed, e.g. "socket"
    int error{0};      // errno
};

[[nodiscard]] auto to_string(const PacketLinkError& e) -> std::string;

// An AF_PACKET datagram socket bound to one interface and the mailbox
// ethertype, so the kernel hands it no other frame. Needs CAP_NET_RAW.
class PacketLink final : public FrameLink {
public:
    [[nodiscard]] static auto open(const std::string& interface)
        -> std::expected<std::unique_ptr<PacketLink>, PacketLinkError>;

    PacketLink(const PacketLink&) = delete;
    auto operator=(const PacketLink&) -> PacketLink& = delete;
    PacketLink(PacketLink&&) = delete;
    auto operator=(PacketLink&&) -> PacketLink& = delete;
    ~PacketLink() override;

    [[nodiscard]] auto send(std::span<const std::byte> payload) -> bool override;
    [[nodiscard]] auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override;
    [[nodiscard]] auto fd() const noexcept -> int override { return _fd; }

private:
    PacketLink(int fd, int ifindex) noexcept : _fd{fd}, _ifindex{ifindex} {}

    int _fd;
    int _ifindex;
};

}  // namespace ak::helm
