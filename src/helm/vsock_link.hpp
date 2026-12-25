// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// VsockLink: the mailbox FrameLink of the `kvm` profile
// (.kiro/specs/helm-kvm-guests/ Requirement 5, task 2; design "Mailbox and
// sidebands"). helm runs in a Cloud Hypervisor guest and hull on the host;
// Cloud Hypervisor's hybrid vsock gives the guest an AF_VSOCK stream and
// hull an AF_UNIX stream on the host. The guest connects to the host (CID
// 2) on the mailbox port; Cloud Hypervisor connects that to the Unix
// socket `<vsock socket>_<port>`, on which hull listens.
//
// A stream has no frame boundaries, so each payload is preceded by its
// length:
//
//   len  u16  little-endian, 1..max_payload
//   body [len]
//
// One payload per length, no other reassembly. The receiver checks the
// length before it waits for the body, and a length of 0 or above its
// max_payload closes the link for good: nothing after a bad length can be
// trusted to start on a frame boundary, and the mailbox above recovers by
// a fresh connection and its hello, as it does on a card reset. The
// default max_payload is an Ethernet payload (1500 bytes), so anything the
// Ethernet mailbox carries crosses this link unchanged, the pre-epoch
// provisioning frames included.
//
// The frame bytes, doorbells, epochs and hello are the Ethernet mailbox's
// (mailbox_frame.hpp); EthernetMailbox and hull's EthernetTransport run on
// this link unchanged.
//
// Sends never block: what the socket does not take is kept and written
// on the next send or receive, up to max_unsent bytes, beyond which a send
// fails (the mailbox resends on its tick, so a slow peer loses nothing it
// is owed). Not thread-safe: one thread sends and receives.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "helm/frame_link.hpp"

namespace ak::helm {

inline constexpr std::size_t vsock_length_size = 2;
inline constexpr std::size_t default_vsock_max_payload = 1500;
// Cloud Hypervisor's hybrid vsock: the host is CID 2 to a guest.
inline constexpr std::uint32_t vsock_host_cid = 2;

// The length framing alone, for VsockLink and its fuzz target: feed it
// bytes as they arrive and take whole payloads out.
class StreamDeframer {
public:
    explicit StreamDeframer(std::size_t max_payload = default_vsock_max_payload)
        : _max{max_payload} {}

    // Appends bytes read from the stream. Ignored once broken.
    auto feed(std::span<const std::byte> bytes) -> void;

    // The next whole payload, or nullopt when none is complete yet or the
    // stream is broken.
    [[nodiscard]] auto next() -> std::optional<std::vector<std::byte>>;

    // True once a length of 0 or above max_payload arrived. Final.
    [[nodiscard]] auto broken() const noexcept -> bool { return _broken; }
    // Bytes held toward the next payload.
    [[nodiscard]] auto buffered() const noexcept -> std::size_t { return _in.size() - _head; }
    [[nodiscard]] auto max_payload() const noexcept -> std::size_t { return _max; }

private:
    std::size_t _max;
    std::vector<std::byte> _in;
    std::size_t _head{0};
    bool _broken{false};
};

// Prefixes one payload with its length; empty if it is empty or too long.
[[nodiscard]] auto vsock_frame(std::span<const std::byte> payload,
                               std::size_t max_payload = default_vsock_max_payload)
    -> std::vector<std::byte>;

struct VsockLinkError {
    std::string step;  // what failed, e.g. "connect"
    int error{0};      // errno
};

[[nodiscard]] auto to_string(const VsockLinkError& e) -> std::string;

struct VsockLinkStats {
    std::uint64_t frames_in{0};
    std::uint64_t frames_out{0};
    std::uint64_t send_refused{0};  // the unsent bytes were full, or the link was closed
};

class VsockLink final : public FrameLink {
public:
    static constexpr std::size_t default_max_unsent = 64 * 1024;

    // helm, in the guest: connects to hull's port over AF_VSOCK.
    [[nodiscard]] static auto connect_vsock(std::uint32_t cid, std::uint32_t port,
                                            std::size_t max_payload = default_vsock_max_payload)
        -> std::expected<std::unique_ptr<VsockLink>, VsockLinkError>;
    // A Unix stream socket at `path`: what harbor's helm uses where there
    // is no guest, and how tests join the two ends.
    [[nodiscard]] static auto connect_unix(const std::string& path,
                                           std::size_t max_payload = default_vsock_max_payload)
        -> std::expected<std::unique_ptr<VsockLink>, VsockLinkError>;
    // Takes ownership of a connected stream socket (an accepted connection
    // or one end of a socketpair). Makes it non-blocking.
    [[nodiscard]] static auto adopt(int fd, std::size_t max_payload = default_vsock_max_payload)
        -> std::expected<std::unique_ptr<VsockLink>, VsockLinkError>;

    VsockLink(const VsockLink&) = delete;
    auto operator=(const VsockLink&) -> VsockLink& = delete;
    VsockLink(VsockLink&&) = delete;
    auto operator=(VsockLink&&) -> VsockLink& = delete;
    ~VsockLink() override;

    // FrameLink.
    [[nodiscard]] auto send(std::span<const std::byte> payload) -> bool override;
    [[nodiscard]] auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override;
    // -1 once closed, so a poll loop stops waking on a dead link.
    [[nodiscard]] auto fd() const noexcept -> int override { return _closed ? -1 : _fd; }

    // True once the peer hung up, a read or write failed, or a bad length
    // arrived. The link stays closed; the owner opens a new one.
    [[nodiscard]] auto closed() const noexcept -> bool { return _closed; }
    [[nodiscard]] auto bad_length() const noexcept -> bool { return _deframer.broken(); }
    [[nodiscard]] auto unsent() const noexcept -> std::size_t { return _out.size(); }
    [[nodiscard]] auto stats() const noexcept -> const VsockLinkStats& { return _stats; }

private:
    VsockLink(int fd, std::size_t max_payload) noexcept : _fd{fd}, _deframer{max_payload} {}

    auto flush() -> void;
    auto fill() -> void;
    auto close_link() -> void;

    int _fd;
    bool _closed{false};
    StreamDeframer _deframer;
    std::vector<std::byte> _out;
    VsockLinkStats _stats;
};

// hull's end: listens on a Unix socket (Cloud Hypervisor's
// `<vsock socket>_<port>`) and hands out each connection as a VsockLink.
class VsockListener {
public:
    // Removes a stale socket file at `path` first.
    [[nodiscard]] static auto listen(const std::string& path,
                                     std::size_t max_payload = default_vsock_max_payload)
        -> std::expected<std::unique_ptr<VsockListener>, VsockLinkError>;

    VsockListener(const VsockListener&) = delete;
    auto operator=(const VsockListener&) -> VsockListener& = delete;
    VsockListener(VsockListener&&) = delete;
    auto operator=(VsockListener&&) -> VsockListener& = delete;
    ~VsockListener();

    // The next waiting connection, or nullopt if none is. Never blocks.
    [[nodiscard]] auto accept() -> std::optional<std::unique_ptr<VsockLink>>;
    [[nodiscard]] auto fd() const noexcept -> int { return _fd; }

private:
    VsockListener(int fd, std::string path, std::size_t max_payload)
        : _fd{fd}, _path{std::move(path)}, _max{max_payload} {}

    int _fd;
    std::string _path;
    std::size_t _max;
};

}  // namespace ak::helm
