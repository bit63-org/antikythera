// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/sideband_ethernet.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <poll.h>

#include <algorithm>
#include <memory>
#include <string_view>
#include <thread>
#include <utility>

namespace ak::helm {

namespace sf = sideband_frame;

namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

constexpr std::string_view hkdf_label = "ak sideband v1";

auto as_uchar(std::span<const std::byte> b) -> const unsigned char* {
    return reinterpret_cast<const unsigned char*>(b.data());
}

auto x25519(std::span<const std::byte, 32> private_key, const sf::PublicKey& peer)
    -> std::optional<std::array<std::byte, 32>> {
    PkeyPtr own{EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, as_uchar(private_key), 32),
                &EVP_PKEY_free};
    PkeyPtr theirs{EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, as_uchar(peer), 32),
                   &EVP_PKEY_free};
    if (!own || !theirs) {
        return std::nullopt;
    }
    PkeyCtxPtr ctx{EVP_PKEY_CTX_new(own.get(), nullptr), &EVP_PKEY_CTX_free};
    std::array<std::byte, 32> out{};
    std::size_t len = out.size();
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(ctx.get(), theirs.get()) != 1 ||
        EVP_PKEY_derive(ctx.get(), reinterpret_cast<unsigned char*>(out.data()), &len) != 1 ||
        len != out.size()) {
        return std::nullopt;
    }
    // An all-zero result is a low-order peer key: never a session.
    if (std::ranges::all_of(out, [](std::byte b) { return b == std::byte{0}; })) {
        return std::nullopt;
    }
    return out;
}

auto hkdf(std::span<const std::byte> ikm, std::span<const std::byte> salt,
          std::span<const std::byte> info) -> std::optional<std::array<std::byte, 32>> {
    PkeyCtxPtr ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), &EVP_PKEY_CTX_free};
    std::array<std::byte, 32> out{};
    std::size_t len = out.size();
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) != 1 ||
        EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), as_uchar(salt), static_cast<int>(salt.size())) !=
            1 ||
        EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), as_uchar(ikm), static_cast<int>(ikm.size())) != 1 ||
        EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), as_uchar(info), static_cast<int>(info.size())) !=
            1 ||
        EVP_PKEY_derive(ctx.get(), reinterpret_cast<unsigned char*>(out.data()), &len) != 1) {
        return std::nullopt;
    }
    return out;
}

// The GCM tag over `aad` with no plaintext (GMAC).
auto gmac(std::span<const std::byte, 32> key, std::span<const std::byte, 12> nonce,
          std::span<const std::byte> aad) -> std::optional<sf::Tag> {
    CipherCtxPtr ctx{EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free};
    int len = 0;
    sf::Tag tag{};
    if (!ctx ||
        EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, as_uchar(key), as_uchar(nonce)) !=
            1 ||
        EVP_EncryptUpdate(ctx.get(), nullptr, &len, as_uchar(aad), static_cast<int>(aad.size())) !=
            1 ||
        EVP_EncryptFinal_ex(ctx.get(), nullptr, &len) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()),
                            tag.data()) != 1) {
        return std::nullopt;
    }
    return tag;
}

auto direction_key(std::span<const std::byte, 32> shared, const sf::Nonce& control_nonce,
                   const sf::Nonce& data_nonce, std::uint8_t slot, sf::Role sender,
                   const sf::PublicKey& control_key, const sf::PublicKey& data_key)
    -> std::optional<std::array<std::byte, 32>> {
    std::vector<std::byte> salt(control_nonce.begin(), control_nonce.end());
    salt.insert(salt.end(), data_nonce.begin(), data_nonce.end());
    std::vector<std::byte> info;
    for (const char c : hkdf_label) {
        info.push_back(static_cast<std::byte>(c));
    }
    info.push_back(std::byte{slot});
    info.push_back(static_cast<std::byte>(sender));
    info.insert(info.end(), control_key.begin(), control_key.end());
    info.insert(info.end(), data_key.begin(), data_key.end());
    return hkdf(shared, salt, info);
}

auto other(sf::Role r) -> sf::Role {
    return r == sf::Role::control ? sf::Role::data : sf::Role::control;
}

}  // namespace

auto sideband_key_from(std::span<const std::byte, sf::key_size> secret)
    -> std::optional<SidebandKeyPair> {
    PkeyPtr k{EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, as_uchar(secret), 32),
              &EVP_PKEY_free};
    SidebandKeyPair out;
    std::size_t len = out.public_key.size();
    if (!k || EVP_PKEY_get_raw_public_key(
                  k.get(), reinterpret_cast<unsigned char*>(out.public_key.data()), &len) != 1) {
        return std::nullopt;
    }
    std::ranges::copy(secret, out.private_key.begin());
    return out;
}

auto make_sideband_key() -> std::optional<SidebandKeyPair> {
    std::array<std::byte, sf::key_size> secret{};
    if (RAND_bytes(reinterpret_cast<unsigned char*>(secret.data()),
                   static_cast<int>(secret.size())) != 1) {
        return std::nullopt;
    }
    auto k = sideband_key_from(secret);
    OPENSSL_cleanse(secret.data(), secret.size());
    return k;
}

EthernetSidebandBinding::EthernetSidebandBinding(FrameLink& link, sf::Role role, std::uint8_t slot,
                                                 SidebandKeyPair key, AcceptPeer accept_peer,
                                                 std::chrono::milliseconds hello_interval,
                                                 std::function<Clock::time_point()> clock)
    : _link{&link},
      _role{role},
      _slot{slot},
      _key{key},
      _accept_peer{std::move(accept_peer)},
      _hello_interval{hello_interval},
      _clock{std::move(clock)} {
    restart();
}

auto EthernetSidebandBinding::now() const -> Clock::time_point {
    return _clock ? _clock() : Clock::now();
}

auto EthernetSidebandBinding::restart() -> void {
    (void)RAND_bytes(reinterpret_cast<unsigned char*>(_nonce.data()),
                     static_cast<int>(_nonce.size()));
    _keys.reset();
    _send_seq = 1;
    _receive_seq = 1;
    if (_peer_key && _peer_nonce) {
        // The peer's nonce is known: derive now; it derives on our hello.
        sf::Hello h{.role = other(_role), .public_key = *_peer_key, .nonce = *_peer_nonce};
        _peer_nonce.reset();
        take_hello(h);
        return;
    }
    send_hello();
}

auto EthernetSidebandBinding::send_hello() -> void {
    const sf::Frame f{
        .slot = _slot,
        .body = sf::Hello{.role = _role, .public_key = _key.public_key, .nonce = _nonce}};
    const auto bytes = sf::encode(f);
    if (!bytes || !_link->send(*bytes)) {
        ++_stats.send_failures;
    }
    _last_hello = now();
}

auto EthernetSidebandBinding::take_hello(const sf::Hello& h) -> void {
    if (h.role == _role) {
        ++_stats.wrong_role;
        return;
    }
    if (!_accept_peer || !_accept_peer(h.public_key)) {
        ++_stats.peers_refused;
        return;
    }
    const bool fresh =
        !_peer_nonce || *_peer_nonce != h.nonce || !_peer_key || *_peer_key != h.public_key;
    if (!fresh) {
        // The peer is still saying hello, so it lacks ours: answer, at
        // most once an interval.
        if (!_last_hello || now() - *_last_hello >= _hello_interval) {
            send_hello();
        }
        return;
    }
    const auto shared = x25519(_key.private_key, h.public_key);
    if (!shared) {
        ++_stats.peers_refused;
        return;
    }
    const bool control = _role == sf::Role::control;
    const auto& cn = control ? _nonce : h.nonce;
    const auto& dn = control ? h.nonce : _nonce;
    const auto& ck = control ? _key.public_key : h.public_key;
    const auto& dk = control ? h.public_key : _key.public_key;
    auto send_key = direction_key(*shared, cn, dn, _slot, _role, ck, dk);
    auto receive_key = direction_key(*shared, cn, dn, _slot, h.role, ck, dk);
    if (!send_key || !receive_key) {
        ++_stats.peers_refused;
        return;
    }
    _peer_key = h.public_key;
    _peer_nonce = h.nonce;
    _keys = Keys{.send = *send_key, .receive = *receive_key};
    _send_seq = 1;
    _receive_seq = 1;
    ++_stats.sessions;
    send_hello();  // the peer may not have our nonce yet
}

auto EthernetSidebandBinding::take_data(sf::Data d) -> std::optional<std::vector<std::byte>> {
    if (!_keys) {
        return std::nullopt;  // no session: nothing it says can be checked
    }
    const sf::Frame f{.slot = _slot, .body = sf::Data{.seq = d.seq, .packet = d.packet, .tag = {}}};
    const auto bytes = sf::encode(f);
    const auto nonce = sf::gcm_nonce(d.seq, _slot, other(_role));
    const auto tag = bytes ? gmac(_keys->receive, nonce, sf::tag_input(*bytes)) : std::nullopt;
    if (!tag || CRYPTO_memcmp(tag->data(), d.tag.data(), tag->size()) != 0) {
        ++_stats.bad_tags;
        return std::nullopt;
    }
    if (d.seq < _receive_seq) {
        ++_stats.replays;
        return std::nullopt;
    }
    if (d.seq > _receive_seq) {
        ++_stats.gaps;
        restart();
        return std::nullopt;
    }
    ++_receive_seq;
    return std::move(d.packet);
}

auto EthernetSidebandBinding::read_one() -> std::optional<std::optional<std::vector<std::byte>>> {
    std::array<std::byte, sf::max_frame_size + 1> buf{};
    const auto got = _link->receive(buf);
    if (!got) {
        return std::nullopt;
    }
    ++_stats.frames_in;
    if (*got > sf::max_frame_size) {
        ++_stats.oversized;
        return std::optional<std::vector<std::byte>>{};
    }
    if (!sf::has_magic(std::span{buf}.first(*got))) {
        ++_stats.not_sideband;  // the mailbox's, on the host port
        return std::optional<std::vector<std::byte>>{};
    }
    auto frame = sf::decode(std::span{buf}.first(*got));
    if (!frame) {
        ++_stats.bad_frames;
        return std::optional<std::vector<std::byte>>{};
    }
    if (frame->slot != _slot) {
        ++_stats.other_slot;
        return std::optional<std::vector<std::byte>>{};
    }
    if (const auto* h = std::get_if<sf::Hello>(&frame->body)) {
        take_hello(*h);
        return std::optional<std::vector<std::byte>>{};
    }
    return take_data(std::get<sf::Data>(std::move(frame->body)));
}

auto EthernetSidebandBinding::poll() -> void {
    while (auto r = read_one()) {
        if (*r) {
            _ready.push_back(std::move(**r));
        }
    }
    if (!_keys && (!_last_hello || now() - *_last_hello >= _hello_interval)) {
        send_hello();
    }
}

auto EthernetSidebandBinding::send(std::span<const std::byte> packet)
    -> std::expected<void, BindingError> {
    if (packet.size() > mctp::max_packet_size) {
        return std::unexpected(BindingError::oversized);
    }
    poll();
    if (!_keys) {
        return std::unexpected(BindingError::timed_out);
    }
    sf::Frame f{
        .slot = _slot,
        .body = sf::Data{.seq = _send_seq, .packet = {packet.begin(), packet.end()}, .tag = {}}};
    auto bytes = sf::encode(f);
    if (!bytes) {
        return std::unexpected(BindingError::oversized);
    }
    const auto tag =
        gmac(_keys->send, sf::gcm_nonce(_send_seq, _slot, _role), sf::tag_input(*bytes));
    if (!tag) {
        return std::unexpected(BindingError::io);
    }
    std::ranges::copy(*tag, bytes->end() - static_cast<std::ptrdiff_t>(sf::tag_size));
    if (!_link->send(*bytes)) {
        ++_stats.send_failures;
        return std::unexpected(BindingError::io);
    }
    // A session never wraps: re-key before the number repeats.
    if (++_send_seq == 0) {
        restart();
    }
    return {};
}

auto EthernetSidebandBinding::receive(std::chrono::milliseconds timeout)
    -> std::expected<std::vector<std::byte>, BindingError> {
    const auto deadline = Clock::now() + timeout;
    for (;;) {
        poll();
        if (!_ready.empty()) {
            auto p = std::move(_ready.front());
            _ready.erase(_ready.begin());
            return p;
        }
        const auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
        if (left.count() <= 0) {
            return std::unexpected(BindingError::timed_out);
        }
        // Wake for a frame, or for the next hello while none is open.
        auto wait = left;
        if (!_keys) {
            wait = std::min(wait, _hello_interval);
        }
        if (const int fd = _link->fd(); fd >= 0) {
            pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
            (void)::poll(&p, 1, static_cast<int>(wait.count()));
        } else {
            std::this_thread::sleep_for(std::min(wait, std::chrono::milliseconds{1}));
        }
    }
}

}  // namespace ak::helm
