// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/target_credentials.hpp"

#include "helm/redfish.hpp"
#include "helm/scoped_key.hpp"

#include <sys/random.h>

#include <array>
#include <cerrno>
#include <format>
#include <utility>
#include <vector>

namespace ak::helm {

namespace {

constexpr std::size_t dhchap_key_size = 32;
constexpr std::size_t chap_secret_size = 16;

auto wipe_string(std::string& s) noexcept -> void {
    secure_zero(std::as_writable_bytes(std::span{s}));
    s.clear();
}

auto system_random(std::span<std::byte> out) -> bool {
    while (!out.empty()) {
        const auto got = ::getrandom(out.data(), out.size(), 0);
        if (got <= 0) {
            if (got < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        out = out.subspan(static_cast<std::size_t>(got));
    }
    return true;
}

// The standard (reflected, 0xEDB88320) CRC-32 the NVMe secret form uses.
auto crc32(std::span<const std::byte> bytes) noexcept -> std::uint32_t {
    std::uint32_t crc = 0xFFFF'FFFFU;
    for (const auto b : bytes) {
        crc ^= std::to_integer<std::uint32_t>(b);
        for (int i = 0; i < 8; ++i) {
            crc = (crc >> 1U) ^ (0xEDB8'8320U & (0U - (crc & 1U)));
        }
    }
    return ~crc;
}

auto draw_dhchap(const TargetCredentials::Random& random) -> std::expected<std::string, bool> {
    std::array<std::byte, dhchap_key_size> key{};
    if (!random(key)) {
        return std::unexpected(false);
    }
    auto secret = dhchap_secret(key);
    secure_zero(key);
    return secret;
}

// Rejection sampling keeps every character equally likely.
auto draw_chap(const TargetCredentials::Random& random) -> std::expected<std::string, bool> {
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    constexpr unsigned limit = 256U - (256U % alphabet.size());
    std::string out;
    out.reserve(chap_secret_size);
    std::array<std::byte, chap_secret_size> pool{};
    while (out.size() < chap_secret_size) {
        if (!random(pool)) {
            secure_zero(pool);
            wipe_string(out);
            return std::unexpected(false);
        }
        for (const auto b : pool) {
            const auto v = std::to_integer<unsigned>(b);
            if (v < limit && out.size() < chap_secret_size) {
                out.push_back(alphabet[v % alphabet.size()]);
            }
        }
    }
    secure_zero(pool);
    return out;
}

}  // namespace

auto host_nqn(std::uint64_t vm_id) -> std::string {
    return std::format("nqn.2026-12.org.bit63.kythira:host:vm-{:016x}", vm_id);
}

auto initiator_name(std::uint64_t vm_id) -> std::string {
    return std::format("iqn.2026-12.org.bit63.kythira:vm-{:016x}", vm_id);
}

auto dhchap_secret(std::span<const std::byte> key) -> std::string {
    std::vector<std::byte> body(key.begin(), key.end());
    const auto crc = crc32(key);
    for (unsigned i = 0; i < 4; ++i) {
        body.push_back(static_cast<std::byte>((crc >> (8U * i)) & 0xFFU));
    }
    auto encoded = base64_encode(body);
    secure_zero(body);
    std::string out = "DHHC-1:00:";
    out += encoded;
    out += ':';
    wipe_string(encoded);
    return out;
}

auto TargetCredentials::draw(proto::GuestBlockInterface interface, std::uint64_t vm_id,
                             const Random& random) -> std::expected<TargetCredentials, bool> {
    const Random& source = random ? random : Random{system_random};
    TargetCredentials c;
    c._interface = interface;
    if (interface == proto::GuestBlockInterface::nvme_tcp) {
        auto host = draw_dhchap(source);
        auto ctrl = host ? draw_dhchap(source) : std::expected<std::string, bool>{};
        if (!host || !ctrl) {
            return std::unexpected(false);
        }
        c._name = host_nqn(vm_id);
        c._secret = std::move(*host);
        c._peer_secret = std::move(*ctrl);
        return c;
    }
    if (interface == proto::GuestBlockInterface::iscsi) {
        auto mine = draw_chap(source);
        auto theirs = mine ? draw_chap(source) : std::expected<std::string, bool>{};
        if (!mine || !theirs) {
            return std::unexpected(false);
        }
        c._name = initiator_name(vm_id);
        c._user = c._name;
        c._secret = std::move(*mine);
        c._peer_user = std::string{target_chap_name};
        c._peer_secret = std::move(*theirs);
        return c;
    }
    return std::unexpected(false);
}

TargetCredentials::TargetCredentials(TargetCredentials&& other) noexcept
    : _interface{other._interface},
      _name{std::move(other._name)},
      _user{std::move(other._user)},
      _secret{std::move(other._secret)},
      _peer_user{std::move(other._peer_user)},
      _peer_secret{std::move(other._peer_secret)} {
    other.wipe();
}

auto TargetCredentials::operator=(TargetCredentials&& other) noexcept -> TargetCredentials& {
    if (this != &other) {
        wipe();
        _interface = other._interface;
        _name = std::move(other._name);
        _user = std::move(other._user);
        _secret = std::move(other._secret);
        _peer_user = std::move(other._peer_user);
        _peer_secret = std::move(other._peer_secret);
        other.wipe();
    }
    return *this;
}

TargetCredentials::~TargetCredentials() {
    wipe();
}

auto TargetCredentials::wipe() noexcept -> void {
    // Every secret is longer than a small-string buffer, so a move hands
    // over its heap buffer and leaves nothing behind in the source.
    wipe_string(_secret);
    wipe_string(_peer_secret);
    _name.clear();
    _user.clear();
    _peer_user.clear();
}

auto TargetCredentials::access(oar::FunctionNumber fn) const noexcept -> oar::TargetAccess {
    return {.fn = fn,
            .interface = _interface,
            .name = _name,
            .user = _user,
            .secret = _secret,
            .peer_user = _peer_user,
            .peer_secret = _peer_secret};
}

}  // namespace ak::helm
