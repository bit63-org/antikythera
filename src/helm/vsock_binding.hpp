// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// helm's ends of the `kvm` profile's vsock ports
// (.kiro/specs/helm-kvm-guests/ task 5b; design "Mailbox and sidebands").
//
// VsockBinding: a board's sideband. hull joins vsock port 1025 + i to the
// board's SOCK_SEQPACKET socket (hull/sideband_relay.hpp), one VsockLink
// frame per packet, so helm's OarLink runs on it as on a SocketBinding.
// A packet is at most mctp::max_packet_size bytes either way, as the
// relay bounds them.
//
// RedialLink: the mailbox. A VsockLink closes for good when hull hangs up
// (hull-agent restarted, or this guest was fenced and promoted again) or
// sends a bad length; the mailbox above must not hold a dead link, so
// this FrameLink dials again, at most once per retry interval, whenever
// it is used and the link is down. hull then says hello on the new
// connection and the mailbox starts over in its epoch.

#include "helm/frame_link.hpp"
#include "helm/sideband_binding.hpp"
#include "helm/vsock_link.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace ak::helm {

class VsockBinding final : public Binding {
public:
    // Connects to hull's port on the host (CID 2).
    [[nodiscard]] static auto connect(std::uint32_t port)
        -> std::expected<std::unique_ptr<VsockBinding>, BindingError>;

    explicit VsockBinding(std::unique_ptr<VsockLink> link) noexcept : _link{std::move(link)} {}

    auto send(std::span<const std::byte> packet) -> std::expected<void, BindingError> override;
    auto receive(std::chrono::milliseconds timeout)
        -> std::expected<std::vector<std::byte>, BindingError> override;

    [[nodiscard]] auto link() const noexcept -> const VsockLink& { return *_link; }

private:
    std::unique_ptr<VsockLink> _link;
};

struct RedialStats {
    std::uint64_t dials{0};  // connections made, the first included
    std::uint64_t dial_failures{0};
};

class RedialLink final : public FrameLink {
public:
    using Clock = std::chrono::steady_clock;
    using Dial = std::function<std::expected<std::unique_ptr<VsockLink>, VsockLinkError>()>;

    static constexpr std::chrono::milliseconds default_retry{1000};

    // Dials at once; a failure is retried on use.
    explicit RedialLink(Dial dial, std::chrono::milliseconds retry = default_retry);

    [[nodiscard]] auto send(std::span<const std::byte> payload) -> bool override;
    [[nodiscard]] auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override;
    // -1 while there is no connection: the owner's poll times out and its
    // next use dials again.
    [[nodiscard]] auto fd() const noexcept -> int override;

    [[nodiscard]] auto connected() const noexcept -> bool { return _link && !_link->closed(); }
    [[nodiscard]] auto stats() const noexcept -> const RedialStats& { return _stats; }
    // The last dial's failure, for the log.
    [[nodiscard]] auto last_error() const noexcept -> const std::optional<VsockLinkError>& {
        return _last_error;
    }

private:
    auto ensure() -> bool;

    Dial _dial;
    std::chrono::milliseconds _retry;
    std::unique_ptr<VsockLink> _link;
    std::optional<Clock::time_point> _last_dial;
    std::optional<VsockLinkError> _last_error;
    RedialStats _stats;
};

}  // namespace ak::helm
