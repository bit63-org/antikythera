// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/xdp_endpoint.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <format>

#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "oar/net/packet.hpp"

namespace ak::oar::net {

namespace {

constexpr std::size_t eth_size = 14;
constexpr std::size_t ipv6_size = 40;
constexpr std::size_t udp_size = 8;
constexpr std::size_t headers = eth_size + ipv6_size + udp_size;
constexpr std::uint8_t ipproto_udp = 17;
constexpr std::uint8_t hop_limit = 64;
constexpr std::uint32_t flow_label_mask = 0xFFFFF;
constexpr int netlink_timeout_us = 100'000;

auto put16(std::span<std::byte> p, std::size_t at, std::uint16_t v) -> void {
    p[at] = static_cast<std::byte>(v >> 8U);
    p[at + 1] = static_cast<std::byte>(v & 0xFFU);
}

auto get16(std::span<const std::byte> p, std::size_t at) -> std::uint16_t {
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(p[at]) << 8U) |
                                      std::to_integer<unsigned>(p[at + 1]));
}

auto add_words(std::span<const std::byte> data, std::uint64_t sum) -> std::uint64_t {
    std::size_t i = 0;
    for (; i + 1 < data.size(); i += 2) {
        sum += get16(data, i);
    }
    if (i < data.size()) {
        sum += std::to_integer<unsigned>(data[i]) << 8U;
    }
    return sum;
}

// The UDP checksum over the IPv6 pseudo-header and `udp` (whose checksum
// field is part of the sum: zero when computing, as sent when checking).
auto udp6_sum(std::span<const std::byte> src, std::span<const std::byte> dst,
              std::span<const std::byte> udp) -> std::uint16_t {
    std::uint64_t sum = add_words(src, 0);
    sum = add_words(dst, sum);
    sum += static_cast<std::uint64_t>(udp.size());
    sum += ipproto_udp;
    sum = add_words(udp, sum);
    while ((sum >> 16U) != 0) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

auto fail(std::string_view step) -> std::string {
    return std::format("{}: {}", step, std::strerror(errno));
}

constexpr std::size_t nl_align(std::size_t n) {
    return (n + 3U) & ~std::size_t{3};
}
constexpr std::size_t nl_header = nl_align(sizeof(nlmsghdr));
constexpr std::size_t attr_header = nl_align(sizeof(rtattr));

// Appends one rtattr carrying `data`.
auto add_attr(std::vector<std::byte>& msg, std::uint16_t type, std::span<const std::byte> data)
    -> void {
    rtattr a{};
    a.rta_type = type;
    a.rta_len = static_cast<std::uint16_t>(attr_header + data.size());
    const auto at = msg.size();
    msg.resize(at + nl_align(attr_header + data.size()));
    std::memcpy(msg.data() + at, &a, sizeof a);
    std::memcpy(msg.data() + at + attr_header, data.data(), data.size());
}

// A request: header, then a fixed body of `body` bytes.
auto request(std::uint16_t type, std::size_t body) -> std::vector<std::byte> {
    std::vector<std::byte> msg(nl_header + nl_align(body));
    nlmsghdr h{};
    h.nlmsg_type = type;
    h.nlmsg_flags = NLM_F_REQUEST;
    std::memcpy(msg.data(), &h, sizeof h);
    return msg;
}

// Calls `visit(type, value)` for each attribute after a fixed body of
// `body` bytes in a reply.
template<typename Visit>
auto each_attr(std::span<const std::byte> reply, std::size_t body, Visit visit) -> void {
    std::size_t at = nl_header + nl_align(body);
    while (at + sizeof(rtattr) <= reply.size()) {
        rtattr a{};
        std::memcpy(&a, reply.data() + at, sizeof a);
        if (a.rta_len < sizeof(rtattr) || at + a.rta_len > reply.size()) {
            return;
        }
        visit(a.rta_type, reply.subspan(at + attr_header, a.rta_len - attr_header));
        at += nl_align(a.rta_len);
    }
}

}  // namespace

auto XdpEndpoint::create(const XdpEndpointConfig& config, std::unique_ptr<UdpEndpoint> fallback)
    -> std::expected<std::unique_ptr<XdpEndpoint>, std::string> {
    if (std::uint32_t{config.source_port_base} + config.source_ports > UINT16_MAX + 1U ||
        (config.source_ports > 0 && config.source_port_base == 0) || config.port == 0) {
        return std::unexpected("bad ports");
    }
    auto socket = XdpSocket::create({.interface = config.interface,
                                     .queue = config.queue,
                                     .frame_size = config.frame_size,
                                     .frames = config.frames,
                                     .mode = config.mode});
    if (!socket) {
        return std::unexpected(socket.error());
    }
    auto program = XdpProgram::attach_underlay((*socket)->ifindex(), config.vtep, config.port);
    if (!program) {
        return std::unexpected(program.error());
    }
    if (auto bound = (*program)->bind(**socket); !bound) {
        return std::unexpected(bound.error());
    }
    std::unique_ptr<XdpEndpoint> e{new XdpEndpoint{}};
    e->_config = config;
    e->_socket = std::move(*socket);
    e->_program = std::move(*program);
    e->_fallback = std::move(fallback);
    e->_frame.resize(config.frame_size);

    ifreq ifr{};
    std::memcpy(ifr.ifr_name, config.interface.data(), config.interface.size());
    const int probe = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    const int probe4 = probe >= 0 ? probe : ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (probe4 >= 0 && ::ioctl(probe4, SIOCGIFMTU, &ifr) == 0) {
        e->_mtu = static_cast<std::size_t>(ifr.ifr_mtu);
    }
    if (probe4 >= 0) {
        ::close(probe4);
    }

    e->_netlink = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (e->_netlink < 0) {
        return std::unexpected(fail("netlink"));
    }
    timeval tv{.tv_sec = 0, .tv_usec = netlink_timeout_us};
    static_cast<void>(::setsockopt(e->_netlink, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv));

    e->_epoll = ::epoll_create1(EPOLL_CLOEXEC);
    if (e->_epoll < 0) {
        return std::unexpected(fail("epoll_create1"));
    }
    for (const int fd : {e->_socket->fd(), e->_fallback ? e->_fallback->poll_fd() : -1}) {
        if (fd < 0) {
            continue;
        }
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = fd;
        if (::epoll_ctl(e->_epoll, EPOLL_CTL_ADD, fd, &ev) != 0) {
            return std::unexpected(fail("epoll_ctl"));
        }
    }
    return e;
}

XdpEndpoint::~XdpEndpoint() {
    for (const int fd : {_epoll, _netlink}) {
        if (fd >= 0) {
            ::close(fd);
        }
    }
}

// The kernel's next hop for `dst` on this netdev and its link-layer
// address, if it has a usable one.
auto XdpEndpoint::ask_kernel(const Ipv6Address& dst) -> std::optional<MacAddress> {
    ++_counters.neighbor_lookups;
    const auto exchange = [this](std::vector<std::byte>& msg,
                                 std::uint16_t want) -> std::optional<std::vector<std::byte>> {
        nlmsghdr h{};
        std::memcpy(&h, msg.data(), sizeof h);
        h.nlmsg_len = static_cast<std::uint32_t>(msg.size());
        h.nlmsg_seq = ++_netlink_seq;
        std::memcpy(msg.data(), &h, sizeof h);
        sockaddr_nl kernel{};
        kernel.nl_family = AF_NETLINK;
        if (::sendto(_netlink, msg.data(), msg.size(), 0, reinterpret_cast<sockaddr*>(&kernel),
                     sizeof kernel) < 0) {
            return std::nullopt;
        }
        std::vector<std::byte> reply(8192);
        for (;;) {
            const ssize_t n = ::recv(_netlink, reply.data(), reply.size(), 0);
            if (n < static_cast<ssize_t>(sizeof(nlmsghdr))) {
                return std::nullopt;
            }
            nlmsghdr r{};
            std::memcpy(&r, reply.data(), sizeof r);
            if (r.nlmsg_seq != _netlink_seq) {
                continue;  // a late answer to an earlier question
            }
            if (r.nlmsg_type != want) {
                return std::nullopt;  // NLMSG_ERROR: no route, no neighbor
            }
            reply.resize(static_cast<std::size_t>(n));
            return reply;
        }
    };

    // The route: output interface and gateway.
    auto msg = request(RTM_GETROUTE, sizeof(rtmsg));
    rtmsg rt{};
    rt.rtm_family = AF_INET6;
    rt.rtm_dst_len = 128;
    std::memcpy(msg.data() + nl_header, &rt, sizeof rt);
    add_attr(msg, RTA_DST, dst);
    auto reply = exchange(msg, RTM_NEWROUTE);
    if (!reply) {
        return std::nullopt;
    }
    Ipv6Address next_hop = dst;
    int oif = 0;
    each_attr(*reply, sizeof(rtmsg), [&](std::uint16_t type, std::span<const std::byte> v) {
        if (type == RTA_OIF && v.size() == sizeof(int)) {
            std::memcpy(&oif, v.data(), sizeof oif);
        } else if (type == RTA_GATEWAY && v.size() == next_hop.size()) {
            std::memcpy(next_hop.data(), v.data(), next_hop.size());
        }
    });
    if (oif != _socket->ifindex()) {
        return std::nullopt;  // through another netdev: the kernel's job
    }

    // The neighbor.
    msg = request(RTM_GETNEIGH, sizeof(ndmsg));
    ndmsg nd{};
    nd.ndm_family = AF_INET6;
    nd.ndm_ifindex = oif;
    std::memcpy(msg.data() + nl_header, &nd, sizeof nd);
    add_attr(msg, NDA_DST, next_hop);
    reply = exchange(msg, RTM_NEWNEIGH);
    if (!reply || reply->size() < nl_header + sizeof(ndmsg)) {
        return std::nullopt;
    }
    ndmsg got{};
    std::memcpy(&got, reply->data() + nl_header, sizeof got);
    constexpr unsigned usable =
        NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT | NUD_NOARP;
    if ((got.ndm_state & usable) == 0) {
        return std::nullopt;
    }
    std::optional<MacAddress> mac;
    each_attr(*reply, sizeof(ndmsg), [&](std::uint16_t type, std::span<const std::byte> v) {
        if (type == NDA_LLADDR && v.size() == sizeof(MacAddress)) {
            MacAddress m{};
            std::memcpy(m.data(), v.data(), m.size());
            mac = m;
        }
    });
    return mac;
}

auto XdpEndpoint::next_hop_mac(const Ipv6Address& dst) -> std::optional<MacAddress> {
    if (const auto it = _config.static_neighbors.find(dst); it != _config.static_neighbors.end()) {
        return it->second;
    }
    const auto now = std::chrono::steady_clock::now();
    auto& n = _neighbors[dst];
    if (n.expires <= now) {
        n.mac = ask_kernel(dst);
        n.expires = now + _config.neighbor_ttl;
    }
    return n.mac;
}

auto XdpEndpoint::send_to(const Ipv6Address& dst, std::uint16_t dst_port, std::uint16_t flow_port,
                          std::span<const std::byte> payload) -> bool {
    const std::size_t ip_size = ipv6_size + udp_size + payload.size();
    if (ip_size > _mtu || eth_size + ip_size > _frame.size()) {
        ++_counters.tx_too_big;
        return false;
    }
    const auto mac = next_hop_mac(dst);
    if (!mac) {
        if (_fallback && _fallback->send_to(dst, dst_port, flow_port, payload)) {
            ++_counters.tx_fallback;
            return true;
        }
        ++_counters.tx_failed;
        return false;
    }
    const std::uint16_t source_port =
        _config.source_ports == 0 ? _config.port
                                  : static_cast<std::uint16_t>(_config.source_port_base +
                                                               (flow_port % _config.source_ports));
    auto f = std::span{_frame}.first(eth_size + ip_size);
    std::ranges::copy(*mac, f.begin());
    std::ranges::copy(_socket->mac(), f.begin() + 6);
    put16(f, 12, 0x86DD);
    auto ip = f.subspan(eth_size);
    // Version 6, traffic class 0, the flow's label so ECMP can spread it.
    const std::uint32_t label = flow_port & flow_label_mask;
    ip[0] = std::byte{0x60};
    ip[1] = static_cast<std::byte>(label >> 16U);
    put16(ip, 2, static_cast<std::uint16_t>(label & 0xFFFFU));
    put16(ip, 4, static_cast<std::uint16_t>(udp_size + payload.size()));
    ip[6] = std::byte{ipproto_udp};
    ip[7] = std::byte{hop_limit};
    std::ranges::copy(_config.vtep, ip.begin() + 8);
    std::ranges::copy(dst, ip.begin() + 24);
    auto udp = ip.subspan(ipv6_size);
    put16(udp, 0, source_port);
    put16(udp, 2, dst_port);
    put16(udp, 4, static_cast<std::uint16_t>(udp_size + payload.size()));
    put16(udp, 6, 0);
    std::ranges::copy(payload, udp.begin() + udp_size);
    const auto sum = udp6_sum(ip.subspan(8, 16), ip.subspan(24, 16), udp);
    put16(udp, 6, sum == 0 ? 0xFFFF : sum);  // zero means none, not allowed in IPv6
    if (!_socket->send(f)) {
        ++_counters.tx_failed;
        return false;
    }
    ++_counters.tx_xdp;
    return true;
}

auto XdpEndpoint::receive(std::span<std::byte> buffer) -> std::optional<Datagram> {
    std::optional<Datagram> out;
    // One frame at a time: the pump calls back until nothing is left, and
    // a frame that fails its checks is consumed and the next one tried.
    for (;;) {
        bool any = false;
        _socket->receive(1, [&](std::span<std::byte> f) {
            any = true;
            if (f.size() < headers || get16(f, 12) != 0x86DD) {
                ++_counters.rx_malformed;
                return;
            }
            const auto ip = f.subspan(eth_size);
            const std::size_t payload_length = get16(ip, 4);
            if ((std::to_integer<unsigned>(ip[0]) >> 4U) != 6 ||
                std::to_integer<std::uint8_t>(ip[6]) != ipproto_udp ||
                ipv6_size + payload_length > ip.size() || payload_length < udp_size) {
                ++_counters.rx_malformed;
                return;
            }
            const auto udp = ip.subspan(ipv6_size, payload_length);
            if (get16(udp, 4) != payload_length) {
                ++_counters.rx_malformed;
                return;
            }
            if (get16(udp, 6) == 0) {
                ++_counters.rx_checksum;
                return;
            }
            if (udp6_sum(ip.subspan(8, 16), ip.subspan(24, 16), udp) != 0) {
                // Copy mode: a local sender over a veth or bridge leaves the
                // checksum for the "NIC" to finish (see finish_partial_checksum).
                if (_socket->zero_copy() || !packet::finish_partial_checksum(f)) {
                    ++_counters.rx_checksum;
                    return;
                }
                ++_counters.rx_checksum_finished;
            }
            const auto data = udp.subspan(udp_size);
            Datagram d;
            d.truncated = data.size() > buffer.size();
            d.size = std::min(data.size(), buffer.size());
            std::memcpy(buffer.data(), data.data(), d.size);
            std::memcpy(d.source.data(), ip.data() + 8, d.source.size());
            d.source_port = get16(udp, 0);
            ++_counters.rx_xdp;
            out = d;
        });
        if (out || !any) {
            break;
        }
    }
    if (!out && _fallback) {
        out = _fallback->receive(buffer);
        if (out) {
            ++_counters.rx_fallback;
        }
    }
    return out;
}

}  // namespace ak::oar::net
