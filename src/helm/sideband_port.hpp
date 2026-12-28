// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The split placement's sideband on a real card port (.kiro/specs/
// bluefield2-control-card/ Requirement 7.4, task 12): what helm on the
// control card and a data role on the data card both need around an
// EthernetSidebandBinding (helm/sideband_ethernet.hpp).
//
// - EthernetSideband: the binding together with the AF_PACKET socket on
//   the port the direct cable joins, which it owns.
// - load_sideband_key: this end's static X25519 key from a file of its 32
//   private bytes, made (0600, written whole then renamed) when missing,
//   so a card keeps its key across boots and its peer's pin holds.
// - FilePin: a data role's pin of helm's key, in a file of 32 bytes. The
//   first key seen is pinned (the role's enrollment over this sideband,
//   which the controller authorises, is when the pair is made); any other
//   is refused until the file is removed. helm keeps its pins in the
//   sealed store instead (helm.sideband-pin.N, helm/card_placement.hpp).

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

#include "helm/frame_link.hpp"
#include "helm/sideband_binding.hpp"
#include "helm/sideband_ethernet.hpp"
#include "helm/sideband_frame.hpp"

namespace ak::helm {

class EthernetSideband final : public Binding {
public:
    // Opens `interface` (CAP_NET_RAW) and starts a session as `role` for
    // `slot`: the first hello goes out at once.
    [[nodiscard]] static auto open(
        const std::string& interface, sideband_frame::Role role, std::uint8_t slot,
        SidebandKeyPair key, EthernetSidebandBinding::AcceptPeer accept_peer,
        std::chrono::milliseconds hello_interval = EthernetSidebandBinding::default_hello_interval)
        -> std::expected<std::unique_ptr<EthernetSideband>, PacketLinkError>;

    auto send(std::span<const std::byte> packet) -> std::expected<void, BindingError> override {
        return _binding.send(packet);
    }
    auto receive(std::chrono::milliseconds timeout)
        -> std::expected<std::vector<std::byte>, BindingError> override {
        return _binding.receive(timeout);
    }

    // Reads frames and says hello until a session opens or `timeout`
    // passes; packets that arrive meanwhile wait for receive(). True once
    // open.
    auto wait_open(std::chrono::milliseconds timeout) -> bool;

    // Frames waiting and hellos due, without waiting (for a poll loop).
    auto poll() -> void { _binding.poll(); }
    [[nodiscard]] auto fd() const noexcept -> int { return _link->fd(); }
    [[nodiscard]] auto binding() noexcept -> EthernetSidebandBinding& { return _binding; }

private:
    EthernetSideband(std::unique_ptr<PacketLink> link, sideband_frame::Role role, std::uint8_t slot,
                     SidebandKeyPair key, EthernetSidebandBinding::AcceptPeer accept_peer,
                     std::chrono::milliseconds hello_interval);

    std::unique_ptr<PacketLink> _link;  // before _binding, which points at it
    EthernetSidebandBinding _binding;
};

// The key in `path`, or a new one written there. An error names the step.
[[nodiscard]] auto load_sideband_key(const std::filesystem::path& path)
    -> std::expected<SidebandKeyPair, std::string>;

class FilePin {
public:
    explicit FilePin(std::filesystem::path path) : _path{std::move(path)} {}

    // True for the pinned key, or for the first key while none is pinned
    // (which pins it). A file that is not 32 bytes refuses every key.
    auto accept(const sideband_frame::PublicKey& key) -> bool;
    [[nodiscard]] auto pinned() const -> std::optional<sideband_frame::PublicKey>;

private:
    std::filesystem::path _path;
};

}  // namespace ak::helm
