// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/net_setup.hpp"

#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <optional>
#include <thread>

namespace ak::card {

namespace {

namespace fs = std::filesystem;

class Socket {
public:
    Socket() : _fd{::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)} {}
    Socket(const Socket&) = delete;
    auto operator=(const Socket&) -> Socket& = delete;
    Socket(Socket&&) = delete;
    auto operator=(Socket&&) -> Socket& = delete;
    ~Socket() {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }
    [[nodiscard]] auto fd() const noexcept -> int { return _fd; }

private:
    int _fd;
};

auto request_for(const std::string& name) -> ifreq {
    ifreq r{};
    std::memcpy(r.ifr_name, name.data(), std::min(name.size(), std::size_t{IFNAMSIZ - 1}));
    return r;
}

auto sockaddr_of(const std::array<std::uint8_t, 4>& a) -> sockaddr_in {
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    std::memcpy(&sa.sin_addr, a.data(), a.size());
    return sa;
}

auto error(const std::string& what) -> std::string {
    return what + ": " + std::strerror(errno);
}

auto set_up(int fd, const std::string& name) -> std::optional<std::string> {
    auto r = request_for(name);
    if (::ioctl(fd, SIOCGIFFLAGS, &r) != 0) {
        return error(name + ": flags");
    }
    if ((r.ifr_flags & IFF_UP) == 0) {
        r.ifr_flags = static_cast<short>(r.ifr_flags | IFF_UP);
        if (::ioctl(fd, SIOCSIFFLAGS, &r) != 0) {
            return error(name + ": up");
        }
    }
    return std::nullopt;
}

auto set_down(int fd, const std::string& name) -> std::optional<std::string> {
    auto r = request_for(name);
    if (::ioctl(fd, SIOCGIFFLAGS, &r) != 0) {
        return error(name + ": flags");
    }
    r.ifr_flags = static_cast<short>(r.ifr_flags & ~IFF_UP);
    if (::ioctl(fd, SIOCSIFFLAGS, &r) != 0) {
        return error(name + ": down");
    }
    return std::nullopt;
}

auto mac_text(const std::array<std::uint8_t, 6>& mac) -> std::string {
    std::array<char, 18> buf{};
    (void)std::snprintf(buf.data(), buf.size(), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
                        mac[2], mac[3], mac[4], mac[5]);
    return {buf.data()};
}

// The interface whose address file reads `mac`.
auto find_by_mac(const fs::path& sysfs, const std::string& mac) -> std::optional<std::string> {
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(sysfs / "class" / "net", ec)) {
        std::ifstream in{e.path() / "address"};
        std::string text;
        std::getline(in, text);
        if (text == mac) {
            return e.path().filename().string();
        }
    }
    return std::nullopt;
}

}  // namespace

auto missing_links(const InitConfig& config, const fs::path& sysfs) -> std::size_t {
    return static_cast<std::size_t>(std::ranges::count_if(
        config.links, [&](const NetLink& l) { return !find_by_mac(sysfs, mac_text(l.mac)); }));
}

auto configure_network(const InitConfig& config, const fs::path& sysfs,
                       std::chrono::milliseconds wait) -> std::vector<std::string> {
    std::vector<std::string> problems;
    const Socket sock;
    if (sock.fd() < 0) {
        problems.push_back(error("socket"));
        return problems;
    }
    if (auto p = set_up(sock.fd(), "lo")) {
        problems.push_back(*p);
    }
    for (const auto& link : config.links) {
        const auto mac = mac_text(link.mac);
        // Built-in drivers have probed by the time init runs, but a
        // device can still be finishing; wait a little for it.
        auto current = find_by_mac(sysfs, mac);
        const auto give_up = std::chrono::steady_clock::now() + wait;
        while (!current && std::chrono::steady_clock::now() < give_up) {
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
            current = find_by_mac(sysfs, mac);
        }
        if (!current) {
            problems.push_back("link " + link.name + ": no interface with MAC " + mac);
            continue;
        }
        if (*current != link.name) {
            if (auto p = set_down(sock.fd(), *current)) {
                problems.push_back(*p);
                continue;
            }
            auto r = request_for(*current);
            std::memcpy(r.ifr_newname, link.name.data(),
                        std::min(link.name.size(), std::size_t{IFNAMSIZ - 1}));
            if (::ioctl(sock.fd(), SIOCSIFNAME, &r) != 0) {
                problems.push_back(error("link " + *current + " -> " + link.name));
                continue;
            }
        }
        if (auto p = set_up(sock.fd(), link.name)) {
            problems.push_back(*p);
        }
    }
    for (const auto& a : config.addresses) {
        auto r = request_for(a.interface);
        auto sa = sockaddr_of(a.address);
        std::memcpy(&r.ifr_addr, &sa, sizeof(sa));
        if (::ioctl(sock.fd(), SIOCSIFADDR, &r) != 0) {
            problems.push_back(error("address " + a.interface));
            continue;
        }
        const std::uint32_t mask_bits = a.prefix == 0 ? 0U : ~std::uint32_t{0} << (32U - a.prefix);
        const std::array<std::uint8_t, 4> mask{static_cast<std::uint8_t>(mask_bits >> 24U),
                                               static_cast<std::uint8_t>(mask_bits >> 16U),
                                               static_cast<std::uint8_t>(mask_bits >> 8U),
                                               static_cast<std::uint8_t>(mask_bits)};
        auto sm = sockaddr_of(mask);
        std::memcpy(&r.ifr_netmask, &sm, sizeof(sm));
        if (::ioctl(sock.fd(), SIOCSIFNETMASK, &r) != 0) {
            problems.push_back(error("netmask " + a.interface));
            continue;
        }
        if (auto p = set_up(sock.fd(), a.interface)) {
            problems.push_back(*p);
            continue;
        }
        if (a.gateway) {
            rtentry route{};
            auto dst = sockaddr_of({0, 0, 0, 0});
            auto gw = sockaddr_of(*a.gateway);
            auto any = sockaddr_of({0, 0, 0, 0});
            std::memcpy(&route.rt_dst, &dst, sizeof(dst));
            std::memcpy(&route.rt_gateway, &gw, sizeof(gw));
            std::memcpy(&route.rt_genmask, &any, sizeof(any));
            route.rt_flags = RTF_UP | RTF_GATEWAY;
            std::string dev = a.interface;
            route.rt_dev = dev.data();
            if (::ioctl(sock.fd(), SIOCADDRT, &route) != 0 && errno != EEXIST) {
                problems.push_back(error("route via " + a.interface));
            }
        }
    }
    return problems;
}

}  // namespace ak::card
