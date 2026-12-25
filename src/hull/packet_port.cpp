// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/packet_port.hpp"

#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string_view>
#include <system_error>

namespace ak::hull {

namespace {

namespace fs = std::filesystem;

auto fail(std::string step, std::string detail, int err = 0) -> std::unexpected<PacketPortError> {
    return std::unexpected(
        PacketPortError{.step = std::move(step), .detail = std::move(detail), .sys_errno = err});
}

auto write_sysctl(const fs::path& file, std::string_view value) -> int {
    const int fd = ::open(file.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) {
        return errno;
    }
    ssize_t n = -1;
    do {
        n = ::write(fd, value.data(), value.size());
    } while (n < 0 && errno == EINTR);
    const int err = n == static_cast<ssize_t>(value.size()) ? 0 : (n < 0 ? errno : EIO);
    ::close(fd);
    return err;
}

}  // namespace

auto prepare_packet_port(const std::string& interface, const fs::path& procfs)
    -> std::expected<void, PacketPortError> {
    if (interface.empty() || interface.size() >= IFNAMSIZ ||
        interface.find('/') != std::string::npos) {
        return fail("up", "bad interface name '" + interface + "'", EINVAL);
    }
    const auto net = procfs / "sys" / "net";
    // A kernel without IPv6 has no such file, which is the better answer.
    std::error_code ec;
    if (const auto v6 = net / "ipv6" / "conf" / interface / "disable_ipv6"; fs::exists(v6, ec)) {
        if (const int err = write_sysctl(v6, "1\n"); err != 0) {
            return fail("sysctl", v6.string(), err);
        }
    }
    if (const auto arp = net / "ipv4" / "conf" / interface / "arp_ignore";
        const int err = write_sysctl(arp, "8\n")) {
        return fail("sysctl", arp.string(), err);
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return fail("up", "socket", errno);
    }
    ifreq req{};
    std::memcpy(req.ifr_name, interface.data(), interface.size());
    // EADDRNOTAVAIL: no IPv4 address, as it must be.
    if (::ioctl(fd, SIOCGIFADDR, &req) == 0) {
        ::close(fd);
        return fail("address", interface + " has an IPv4 address");
    }
    if (errno != EADDRNOTAVAIL) {
        const int err = errno;
        ::close(fd);
        return fail("address", interface, err);
    }
    if (::ioctl(fd, SIOCGIFFLAGS, &req) != 0) {
        const int err = errno;
        ::close(fd);
        return fail("up", interface, err);
    }
    if ((req.ifr_flags & IFF_UP) == 0) {
        req.ifr_flags = static_cast<short>(req.ifr_flags | IFF_UP);
        if (::ioctl(fd, SIOCSIFFLAGS, &req) != 0) {
            const int err = errno;
            ::close(fd);
            return fail("up", interface, err);
        }
    }
    ::close(fd);
    return {};
}

}  // namespace ak::hull
