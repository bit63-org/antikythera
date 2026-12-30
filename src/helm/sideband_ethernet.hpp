// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EthernetSidebandBinding: OarLink's binding between a control card and a
// data card in the split placement (.kiro/specs/bluefield2-control-card/
// Requirement 7.4, design "Combined and split placement"; task 9). It
// moves the same SMBus packets SocketBinding does, as sideband frames
// (helm/sideband_frame.hpp) on a FrameLink: an AF_PACKET socket on the
// card port the direct cable joins, which carries nothing else.
//
// Session. Each end has a static X25519 key and draws a fresh nonce for
// every session it starts. It sends a hello (its role, key and nonce) at
// start, again every hello_interval until it holds the peer's, and once
// more whenever a hello brings a nonce it has not seen (so a peer that
// restarted learns the current nonce). With both hellos, both ends derive
// one key per direction:
//
//   HKDF-SHA256(ikm  = X25519(own static, peer static),
//               salt = control nonce | data nonce,
//               info = "ak sideband v1" | slot | direction | control key
//                      | data key)
//
// where direction is 1 for control to data and 2 for data to control.
// Data frames are numbered from 1 in each session and tagged with
// AES-256-GCM (no plaintext; the frame as additional data).
//
// Authentication. The hello itself proves nothing. The peer's static key
// is pinned: `accept_peer` decides, and helm's answer is the key it kept
// from the data role's enrollment over this sideband (refusing any other
// until the controller enrolls the role again), so a cable moved to
// another card or tapped carries nothing either end takes.
//
// Ordering. A data frame must carry the next number. An older or repeated
// one is a replay and is dropped; a newer one means frames were lost: the
// receiver closes the session, draws a new nonce and says hello, and both
// ends re-key from 1 ("a gap closes and reopens the sideband"). OarLink
// resends a request whose answer is lost, as on any other binding. While
// no session is open, send() refuses with timed_out.
//
// One thread per binding, like SocketBinding.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <vector>

#include "helm/frame_link.hpp"
#include "helm/sideband_binding.hpp"
#include "helm/sideband_frame.hpp"

namespace ak::helm {

struct SidebandKeyPair {
    std::array<std::byte, sideband_frame::key_size> private_key{};
    sideband_frame::PublicKey public_key{};
};

// A fresh static key pair, or from 32 bytes of key material (the private
// key, clamped as X25519 does). nullopt if OpenSSL refuses.
[[nodiscard]] auto make_sideband_key() -> std::optional<SidebandKeyPair>;
[[nodiscard]] auto sideband_key_from(std::span<const std::byte, sideband_frame::key_size> secret)
    -> std::optional<SidebandKeyPair>;

struct SidebandStats {
    std::uint64_t frames_in{0};
    std::uint64_t bad_frames{0};     // did not decode
    std::uint64_t not_sideband{0};   // another magic (the mailbox's, on the host port)
    std::uint64_t other_slot{0};     // decoded, for another slot
    std::uint64_t wrong_role{0};     // a hello from our own role
    std::uint64_t peers_refused{0};  // hellos whose key accept_peer refused
    std::uint64_t sessions{0};       // sessions opened (keys derived)
    std::uint64_t bad_tags{0};
    std::uint64_t replays{0};    // older or repeated sequence numbers
    std::uint64_t gaps{0};       // newer: the session was reopened
    std::uint64_t oversized{0};  // frames larger than any sideband frame
    std::uint64_t send_failures{0};
};

class EthernetSidebandBinding final : public Binding {
public:
    using Clock = std::chrono::steady_clock;
    using AcceptPeer = std::function<bool(const sideband_frame::PublicKey&)>;
    static constexpr std::chrono::milliseconds default_hello_interval{200};

    // `link` outlives the binding. `role` is this end's; the peer must be
    // the other. `accept_peer` empty: every key is refused.
    EthernetSidebandBinding(FrameLink& link, sideband_frame::Role role, std::uint8_t slot,
                            SidebandKeyPair key, AcceptPeer accept_peer,
                            std::chrono::milliseconds hello_interval = default_hello_interval,
                            std::function<Clock::time_point()> clock = {});

    // Binding. send() refuses with timed_out while no session is open.
    auto send(std::span<const std::byte> packet) -> std::expected<void, BindingError> override;
    auto receive(std::chrono::milliseconds timeout)
        -> std::expected<std::vector<std::byte>, BindingError> override;

    // Reads every waiting frame and resends the hello if due, without
    // waiting. receive() does this too.
    auto poll() -> void;

    [[nodiscard]] auto open() const noexcept -> bool { return _keys.has_value(); }
    [[nodiscard]] auto peer_key() const noexcept
        -> const std::optional<sideband_frame::PublicKey>& {
        return _peer_key;
    }
    [[nodiscard]] auto stats() const noexcept -> const SidebandStats& { return _stats; }

private:
    struct Keys {
        std::array<std::byte, 32> send{};
        std::array<std::byte, 32> receive{};
    };

    [[nodiscard]] auto now() const -> Clock::time_point;
    auto restart() -> void;  // a new nonce, no session, hello now
    auto send_hello() -> void;
    auto take_hello(const sideband_frame::Hello& h) -> void;
    // A packet when the frame was the next data frame; nullopt otherwise.
    auto take_data(sideband_frame::Data d) -> std::optional<std::vector<std::byte>>;
    auto read_one() -> std::optional<std::optional<std::vector<std::byte>>>;

    FrameLink* _link;
    sideband_frame::Role _role;
    std::uint8_t _slot;
    SidebandKeyPair _key;
    AcceptPeer _accept_peer;
    std::chrono::milliseconds _hello_interval;
    std::function<Clock::time_point()> _clock;

    sideband_frame::Nonce _nonce{};
    std::optional<sideband_frame::PublicKey> _peer_key;
    std::optional<sideband_frame::Nonce> _peer_nonce;
    std::optional<Keys> _keys;
    std::uint32_t _send_seq{1};
    std::uint32_t _receive_seq{1};
    std::optional<Clock::time_point> _last_hello;
    std::vector<std::vector<std::byte>> _ready;  // packets read by poll()
    SidebandStats _stats;
};

}  // namespace ak::helm
