// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/sideband_port.hpp"

#include <fcntl.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iterator>
#include <system_error>
#include <utility>
#include <vector>

namespace ak::helm {

namespace sf = sideband_frame;

namespace {

// The whole of a small file, or nullopt if it cannot be read.
auto read_file(const std::filesystem::path& path) -> std::optional<std::vector<std::byte>> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    std::vector<char> raw{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    std::vector<std::byte> out(raw.size());
    std::ranges::transform(raw, out.begin(), [](char c) { return static_cast<std::byte>(c); });
    OPENSSL_cleanse(raw.data(), raw.size());
    return out;
}

// Writes `data` to `path` (0600) whole: a temporary beside it, fsynced,
// then renamed over it. An error names the step.
auto write_file(const std::filesystem::path& path, std::span<const std::byte> data)
    -> std::expected<void, std::string> {
    auto tmp = path;
    tmp += ".new";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return std::unexpected("open " + tmp.string() + ": " + std::strerror(errno));
    }
    std::size_t done = 0;
    while (done < data.size()) {
        const auto n = ::write(fd, data.data() + done, data.size() - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            const int err = errno;
            ::close(fd);
            return std::unexpected("write " + tmp.string() + ": " + std::strerror(err));
        }
        done += static_cast<std::size_t>(n);
    }
    if (::fsync(fd) != 0) {
        const int err = errno;
        ::close(fd);
        return std::unexpected("fsync " + tmp.string() + ": " + std::strerror(err));
    }
    ::close(fd);
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        return std::unexpected("rename " + tmp.string() + ": " + ec.message());
    }
    return {};
}

}  // namespace

EthernetSideband::EthernetSideband(std::unique_ptr<PacketLink> link, sf::Role role,
                                   std::uint8_t slot, SidebandKeyPair key,
                                   EthernetSidebandBinding::AcceptPeer accept_peer,
                                   std::chrono::milliseconds hello_interval)
    : _link{std::move(link)},
      _binding{*_link, role, slot, key, std::move(accept_peer), hello_interval} {}

auto EthernetSideband::open(const std::string& interface, sf::Role role, std::uint8_t slot,
                            SidebandKeyPair key, EthernetSidebandBinding::AcceptPeer accept_peer,
                            std::chrono::milliseconds hello_interval)
    -> std::expected<std::unique_ptr<EthernetSideband>, PacketLinkError> {
    auto link = PacketLink::open(interface);
    if (!link) {
        return std::unexpected(link.error());
    }
    return std::unique_ptr<EthernetSideband>{new EthernetSideband{
        std::move(*link), role, slot, key, std::move(accept_peer), hello_interval}};
}

auto EthernetSideband::wait_open(std::chrono::milliseconds timeout) -> bool {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        _binding.poll();
        if (_binding.open()) {
            return true;
        }
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0) {
            return false;
        }
        // Wake for a frame, or in time for the next hello.
        const auto wait = std::min(left, EthernetSidebandBinding::default_hello_interval);
        pollfd p{.fd = _link->fd(), .events = POLLIN, .revents = 0};
        (void)::poll(&p, 1, static_cast<int>(wait.count()));
    }
}

auto load_sideband_key(const std::filesystem::path& path)
    -> std::expected<SidebandKeyPair, std::string> {
    if (auto data = read_file(path); data) {
        if (data->size() != sf::key_size) {
            OPENSSL_cleanse(data->data(), data->size());
            return std::unexpected(path.string() + ": not a 32-byte key");
        }
        std::array<std::byte, sf::key_size> secret{};
        std::ranges::copy(*data, secret.begin());
        OPENSSL_cleanse(data->data(), data->size());
        auto k = sideband_key_from(secret);
        OPENSSL_cleanse(secret.data(), secret.size());
        if (!k) {
            return std::unexpected(path.string() + ": OpenSSL refused the key");
        }
        return *k;
    }
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) {
        return std::unexpected(path.string() + ": cannot be read");
    }
    auto k = make_sideband_key();
    if (!k) {
        return std::unexpected("no key: OpenSSL refused");
    }
    if (auto w = write_file(path, k->private_key); !w) {
        return std::unexpected(w.error());
    }
    return *k;
}

auto FilePin::pinned() const -> std::optional<sf::PublicKey> {
    const auto data = read_file(_path);
    if (!data || data->size() != sf::key_size) {
        return std::nullopt;
    }
    sf::PublicKey k{};
    std::ranges::copy(*data, k.begin());
    return k;
}

auto FilePin::accept(const sf::PublicKey& key) -> bool {
    std::error_code ec;
    if (std::filesystem::exists(_path, ec)) {
        const auto pin = pinned();
        return pin && *pin == key;
    }
    return write_file(_path, key).has_value();
}

}  // namespace ak::helm
