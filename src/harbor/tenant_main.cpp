// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-harbor-tenant: the whole of a tenant guest in harbor's bluefield2
// mode (bluefield2-control-card task 11, guests). hull-agent boots it as
// /init of a kernel payload's initramfs, one per VM, on the guest NIC
// function the controller attached.
//
// It takes its address from its NIC's MAC, 10.0.0.<last byte>/24, so the
// one image serves every guest: harbor's host functions have fixed MACs
// (harbor/bf2/vm.sh: 52:54:bf:01:00:02 is 10.0.0.2, :03 is 10.0.0.3).
// Then it pings its peer, the address whose last byte differs in bit 0,
// twice a second, forever. Nothing is printed: a tenant has no serial.
// harbor sees the traffic on L0, in the pcap QEMU's filter-dump writes
// for each host function (harbor/bluefield2.sh guests), and the peer's
// kernel answers each echo.
//
// It never exits: as PID 1 that would panic the guest. No argument is
// read and no received frame is parsed.

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>

namespace {

struct Nic {
    std::string name;
    std::array<std::uint8_t, 6> mac{};
};

auto set_flags(int fd, const std::string& name, short flags) -> bool {
    ifreq req{};
    std::memcpy(static_cast<char*>(req.ifr_name), name.data(), name.size());
    if (::ioctl(fd, SIOCGIFFLAGS, &req) != 0) {
        return false;
    }
    req.ifr_flags = static_cast<short>(req.ifr_flags | flags);
    return ::ioctl(fd, SIOCSIFFLAGS, &req) == 0;
}

auto set_ipv4(int fd, const std::string& name, unsigned long request, in_addr_t address) -> bool {
    ifreq req{};
    std::memcpy(static_cast<char*>(req.ifr_name), name.data(), name.size());
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = address;
    std::memcpy(&req.ifr_addr, &sin, sizeof sin);
    return ::ioctl(fd, request, &req) == 0;
}

// The first interface other than lo with an Ethernet address.
auto find_nic(int fd) -> std::optional<Nic> {
    struct if_nameindex* names = ::if_nameindex();
    if (names == nullptr) {
        return std::nullopt;
    }
    std::optional<Nic> out;
    for (auto* n = names; n->if_index != 0 && !out; ++n) {
        const std::string name{n->if_name};
        if (name == "lo" || name.size() >= IFNAMSIZ) {
            continue;
        }
        ifreq req{};
        std::memcpy(static_cast<char*>(req.ifr_name), name.data(), name.size());
        if (::ioctl(fd, SIOCGIFHWADDR, &req) != 0) {
            continue;
        }
        Nic nic{.name = name};
        std::memcpy(nic.mac.data(), static_cast<const void*>(req.ifr_hwaddr.sa_data),
                    nic.mac.size());
        out = nic;
    }
    ::if_freenameindex(names);
    return out;
}

auto checksum(const std::uint8_t* data, std::size_t len) -> std::uint16_t {
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i + 1 < len; i += 2) {
        sum += static_cast<std::uint32_t>(data[i] << 8U | data[i + 1]);
    }
    if (len % 2 != 0) {
        sum += static_cast<std::uint32_t>(data[len - 1] << 8U);
    }
    while (sum >> 16U != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(~sum);
}

[[noreturn]] void idle() {
    for (;;) {
        ::pause();
    }
}

}  // namespace

auto main() -> int {
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        idle();
    }
    (void)set_flags(fd, "lo", IFF_UP);
    // The NIC is cold-plugged before boot, but its driver may bind a
    // moment after init starts.
    std::optional<Nic> nic;
    for (int i = 0; i < 100 && !nic; ++i) {
        nic = find_nic(fd);
        if (!nic) {
            ::usleep(100'000);
        }
    }
    if (!nic) {
        idle();
    }
    const std::uint8_t self = nic->mac[5];
    const auto address = htonl(0x0A000000U | self);
    const auto peer = htonl(0x0A000000U | (self ^ 1U));
    if (!set_ipv4(fd, nic->name, SIOCSIFADDR, address) ||
        !set_ipv4(fd, nic->name, SIOCSIFNETMASK, htonl(0xFFFFFF00U)) ||
        !set_flags(fd, nic->name, IFF_UP)) {
        idle();
    }
    ::close(fd);

    const int icmp = ::socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (icmp < 0) {
        idle();
    }
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = peer;
    for (std::uint16_t seq = 0;; ++seq) {
        std::array<std::uint8_t, 64> packet{};
        packet[0] = ICMP_ECHO;
        packet[4] = 0xA4;  // identifier: 0xA4, then the sender's last MAC byte
        packet[5] = self;
        packet[6] = static_cast<std::uint8_t>(seq >> 8U);
        packet[7] = static_cast<std::uint8_t>(seq);
        const auto sum = checksum(packet.data(), packet.size());
        packet[2] = static_cast<std::uint8_t>(sum >> 8U);
        packet[3] = static_cast<std::uint8_t>(sum);
        // A send fails until the peer answers ARP; the next one retries.
        (void)::sendto(icmp, packet.data(), packet.size(), 0,
                       reinterpret_cast<const sockaddr*>(&to), sizeof to);
        ::usleep(500'000);
    }
}
