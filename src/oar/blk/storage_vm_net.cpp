// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/storage_vm_net.hpp"

#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <format>
#include <fstream>
#include <system_error>
#include <vector>

namespace ak::oar::blk {

namespace {

constexpr int arphrd_ether = 1;  // <sysfs>/class/net/<if>/type

auto nl_align(std::size_t n) -> std::size_t {
    return (n + NLMSG_ALIGNTO - 1) & ~std::size_t{NLMSG_ALIGNTO - 1};
}

// One rtnetlink request under construction: the header, the family
// message, then attributes.
class Request {
public:
    Request(std::uint16_t type, std::uint16_t flags, const void* body, std::size_t body_size)
        : _bytes(nl_align(sizeof(nlmsghdr)) + nl_align(body_size), 0) {
        nlmsghdr h{};
        h.nlmsg_type = type;
        h.nlmsg_flags = static_cast<std::uint16_t>(NLM_F_REQUEST | NLM_F_ACK | flags);
        std::memcpy(_bytes.data(), &h, sizeof(h));
        std::memcpy(_bytes.data() + nl_align(sizeof(nlmsghdr)), body, body_size);
    }

    auto attr(std::uint16_t type, const void* data, std::size_t size) -> void {
        rtattr a{};
        a.rta_type = type;
        a.rta_len = static_cast<std::uint16_t>(RTA_LENGTH(size));
        const std::size_t at = _bytes.size();
        _bytes.resize(at + RTA_SPACE(size), 0);
        std::memcpy(_bytes.data() + at, &a, sizeof(a));
        std::memcpy(_bytes.data() + at + RTA_LENGTH(0), data, size);
    }

    // The finished message, its length and sequence number set.
    auto finish(std::uint32_t seq) -> std::span<const std::uint8_t> {
        nlmsghdr h{};
        std::memcpy(&h, _bytes.data(), sizeof(h));
        h.nlmsg_len = static_cast<std::uint32_t>(_bytes.size());
        h.nlmsg_seq = seq;
        std::memcpy(_bytes.data(), &h, sizeof(h));
        return _bytes;
    }

private:
    std::vector<std::uint8_t> _bytes;
};

class Netlink {
public:
    Netlink() : _fd{::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)} {}
    Netlink(const Netlink&) = delete;
    auto operator=(const Netlink&) -> Netlink& = delete;
    Netlink(Netlink&&) = delete;
    auto operator=(Netlink&&) -> Netlink& = delete;
    ~Netlink() {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }

    [[nodiscard]] auto ok() const noexcept -> bool { return _fd >= 0; }

    // Sends `r` and waits for its acknowledgement: 0 or the error number.
    // EEXIST counts as done when `exists_ok`.
    auto call(Request& r, bool exists_ok) -> int {
        const auto msg = r.finish(++_seq);
        sockaddr_nl kernel{};
        kernel.nl_family = AF_NETLINK;
        if (::sendto(_fd, msg.data(), msg.size(), 0, reinterpret_cast<sockaddr*>(&kernel),
                     sizeof(kernel)) < 0) {
            return errno;
        }
        std::array<std::uint8_t, 8192> buf{};
        for (;;) {
            const auto n = ::recv(_fd, buf.data(), buf.size(), 0);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return errno;
            }
            std::size_t at = 0;
            while (at + sizeof(nlmsghdr) <= static_cast<std::size_t>(n)) {
                nlmsghdr h{};
                std::memcpy(&h, buf.data() + at, sizeof(h));
                if (h.nlmsg_len < sizeof(nlmsghdr) ||
                    at + h.nlmsg_len > static_cast<std::size_t>(n)) {
                    return EPROTO;
                }
                if (h.nlmsg_seq == _seq && h.nlmsg_type == NLMSG_ERROR) {
                    nlmsgerr e{};
                    if (h.nlmsg_len < NLMSG_LENGTH(sizeof(e))) {
                        return EPROTO;
                    }
                    std::memcpy(&e, buf.data() + at + nl_align(sizeof(nlmsghdr)), sizeof(e));
                    const int err = -e.error;
                    return err == EEXIST && exists_ok ? 0 : err;
                }
                at += nl_align(h.nlmsg_len);
            }
        }
    }

private:
    int _fd;
    std::uint32_t _seq{0};
};

auto set_up(Netlink& nl, unsigned index) -> int {
    ifinfomsg m{};
    m.ifi_family = AF_UNSPEC;
    m.ifi_index = static_cast<int>(index);
    m.ifi_flags = IFF_UP;
    m.ifi_change = IFF_UP;
    Request r{RTM_NEWLINK, 0, &m, sizeof(m)};
    return nl.call(r, false);
}

auto address_size(int family) -> std::size_t {
    return family == AF_INET ? 4 : 16;
}

auto add_address(Netlink& nl, unsigned index, const proto::StorageVmIp& ip, bool nodad = false)
    -> int {
    ifaddrmsg m{};
    m.ifa_family = static_cast<std::uint8_t>(ip.family);
    m.ifa_prefixlen = ip.prefix;
    m.ifa_scope = RT_SCOPE_UNIVERSE;
    m.ifa_index = index;
    Request r{RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &m, sizeof(m)};
    r.attr(IFA_LOCAL, ip.addr.data(), address_size(ip.family));
    r.attr(IFA_ADDRESS, ip.addr.data(), address_size(ip.family));
    if (nodad) {
        // Usable at once: a tentative address cannot be bound, and the
        // target's listeners start as soon as the role does.
        const std::uint32_t flags = IFA_F_NODAD;
        r.attr(IFA_FLAGS, &flags, sizeof(flags));
    }
    return nl.call(r, true);
}

// `prefix`/`length` on-link through `index`: its neighbors are resolved
// there (oar-net answers for the alias addresses on a storage VM's port).
auto add_link_route(Netlink& nl, unsigned index, int family,
                    const std::array<std::uint8_t, 16>& prefix, std::uint8_t length) -> int {
    rtmsg m{};
    m.rtm_family = static_cast<std::uint8_t>(family);
    m.rtm_dst_len = length;
    m.rtm_table = RT_TABLE_MAIN;
    m.rtm_protocol = RTPROT_STATIC;
    m.rtm_scope = RT_SCOPE_LINK;
    m.rtm_type = RTN_UNICAST;
    Request r{RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &m, sizeof(m)};
    r.attr(RTA_DST, prefix.data(), address_size(family));
    const std::uint32_t oif = index;
    r.attr(RTA_OIF, &oif, sizeof(oif));
    return nl.call(r, true);
}

auto add_default_route(Netlink& nl, unsigned index, const proto::StorageVmIp& ip) -> int {
    rtmsg m{};
    m.rtm_family = static_cast<std::uint8_t>(ip.family);
    m.rtm_dst_len = 0;
    m.rtm_table = RT_TABLE_MAIN;
    m.rtm_protocol = RTPROT_STATIC;
    m.rtm_scope = RT_SCOPE_UNIVERSE;
    m.rtm_type = RTN_UNICAST;
    Request r{RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &m, sizeof(m)};
    r.attr(RTA_GATEWAY, ip.gateway->data(), address_size(ip.family));
    const std::uint32_t oif = index;
    r.attr(RTA_OIF, &oif, sizeof(oif));
    return nl.call(r, true);
}

}  // namespace

auto storage_interface(const std::filesystem::path& sysfs) -> std::optional<std::string> {
    std::error_code ec;
    std::optional<std::string> found;
    for (const auto& e : std::filesystem::directory_iterator(sysfs / "class/net", ec)) {
        const auto name = e.path().filename().string();
        std::ifstream in{e.path() / "type"};
        int type = 0;
        if (name == "lo" || !(in >> type) || type != arphrd_ether) {
            continue;
        }
        if (found) {
            return std::nullopt;  // more than one: not the storage VM's shape
        }
        found = name;
    }
    return found;
}

auto configure_storage_network(const std::string& ifname, std::span<const proto::StorageVmIp> ips)
    -> std::expected<void, std::string> {
    const unsigned index = ::if_nametoindex(ifname.c_str());
    const unsigned lo = ::if_nametoindex("lo");
    if (index == 0 || lo == 0) {
        return std::unexpected(std::format("{}: no such interface", index == 0 ? ifname : "lo"));
    }
    Netlink nl;
    if (!nl.ok()) {
        return std::unexpected(std::format("rtnetlink: {}", std::strerror(errno)));
    }
    const auto fail = [](std::string what, int err) {
        return std::unexpected(std::format("{}: {}", what, std::strerror(err)));
    };
    if (const int e = set_up(nl, lo); e != 0) {
        return fail("lo up", e);
    }
    if (const int e = set_up(nl, index); e != 0) {
        return fail(ifname + " up", e);
    }
    for (const auto& ip : ips) {
        if (const int e = add_address(nl, index, ip); e != 0) {
            return fail(std::format("{} address {}", ifname, proto::storage_vm_ip_text(ip)), e);
        }
    }
    for (const auto& ip : ips) {
        if (!ip.gateway) {
            continue;
        }
        if (const int e = add_default_route(nl, index, ip); e != 0) {
            return fail(std::format("{} default route", ifname), e);
        }
    }
    return {};
}

auto configure_storage_target(const std::string& ifname)
    -> std::expected<StorageTargetAddresses, std::string> {
    const unsigned index = ::if_nametoindex(ifname.c_str());
    if (index == 0) {
        return std::unexpected(std::format("{}: no such interface", ifname));
    }
    Netlink nl;
    if (!nl.ok()) {
        return std::unexpected(std::format("rtnetlink: {}", std::strerror(errno)));
    }
    if (const int e = add_address(nl, index, proto::storage_target_ip); e != 0) {
        return std::unexpected(std::format("{} address {}: {}", ifname,
                                           proto::storage_target_ip_text, std::strerror(e)));
    }
    if (const int e =
            add_link_route(nl, index, AF_INET, storage_alias4_prefix, storage_alias4_length);
        e != 0) {
        return std::unexpected(std::format("{} alias route: {}", ifname, std::strerror(e)));
    }
    // IPv6 may be off in the kernel: the target is then IPv4 only.
    StorageTargetAddresses out;
    out.ipv6 =
        add_address(nl, index, proto::storage_target_ip6, true) == 0 &&
        add_link_route(nl, index, AF_INET6, storage_alias6_prefix, storage_alias6_length) == 0;
    return out;
}

}  // namespace ak::oar::blk
