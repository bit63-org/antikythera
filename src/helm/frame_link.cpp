// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/frame_link.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>

#include "helm/mailbox_frame.hpp"

namespace ak::helm {

namespace {

constexpr int broadcast_len = 6;

auto link_address(int ifindex) -> sockaddr_ll {
    sockaddr_ll a{};
    a.sll_family = AF_PACKET;
    a.sll_protocol = htons(mailbox_frame::ethertype);
    a.sll_ifindex = ifindex;
    return a;
}

}  // namespace

auto to_string(const PacketLinkError& e) -> std::string {
    return e.step + ": " + std::strerror(e.error);
}

auto PacketLink::open(const std::string& interface)
    -> std::expected<std::unique_ptr<PacketLink>, PacketLinkError> {
    const unsigned ifindex = ::if_nametoindex(interface.c_str());
    if (ifindex == 0) {
        return std::unexpected(
            PacketLinkError{.step = "if_nametoindex " + interface, .error = errno});
    }
    const int fd = ::socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                            htons(mailbox_frame::ethertype));
    if (fd < 0) {
        return std::unexpected(PacketLinkError{.step = "socket", .error = errno});
    }
    const auto addr = link_address(static_cast<int>(ifindex));
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        const int err = errno;
        ::close(fd);
        return std::unexpected(PacketLinkError{.step = "bind " + interface, .error = err});
    }
    return std::unique_ptr<PacketLink>{new PacketLink{fd, static_cast<int>(ifindex)}};
}

PacketLink::~PacketLink() {
    ::close(_fd);
}

auto PacketLink::send(std::span<const std::byte> payload) -> bool {
    auto addr = link_address(_ifindex);
    addr.sll_halen = broadcast_len;
    std::memset(addr.sll_addr, 0xFF, broadcast_len);
    const auto n = ::sendto(_fd, payload.data(), payload.size(), MSG_DONTWAIT,
                            // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
                            reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    return n == static_cast<ssize_t>(payload.size());
}

auto PacketLink::receive(std::span<std::byte> buffer) -> std::optional<std::size_t> {
    for (;;) {
        sockaddr_ll from{};
        socklen_t len = sizeof(from);
        const auto n = ::recvfrom(_fd, buffer.data(), buffer.size(), MSG_DONTWAIT | MSG_TRUNC,
                                  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
                                  reinterpret_cast<sockaddr*>(&from), &len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::nullopt;
        }
        // Our own transmissions come back on a packet socket; skip them.
        if (from.sll_pkttype == PACKET_OUTGOING) {
            continue;
        }
        return static_cast<std::size_t>(n);
    }
}

}  // namespace ak::helm
