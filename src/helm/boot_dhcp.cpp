// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/boot_dhcp.hpp"

#include <algorithm>
#include <bitset>

#include "common/wire.hpp"

namespace ak::helm {

auto to_string(BootDhcpError e) noexcept -> const char* {
    switch (e) {
        case BootDhcpError::truncated:
            return "truncated";
        case BootDhcpError::not_request:
            return "not a request";
        case BootDhcpError::bad_hardware:
            return "not Ethernet";
        case BootDhcpError::bad_cookie:
            return "bad magic cookie";
        case BootDhcpError::options_too_long:
            return "options too long";
        case BootDhcpError::missing_type:
            return "no message type";
        case BootDhcpError::bad_option:
            return "bad option";
        case BootDhcpError::duplicate_option:
            return "duplicate option";
        case BootDhcpError::unknown_type:
            return "unknown message type";
    }
    return "unknown";
}

namespace {

constexpr std::array<std::byte, 4> magic_cookie{std::byte{99}, std::byte{130}, std::byte{83},
                                                std::byte{99}};

enum Option : std::uint8_t {
    pad = 0,
    subnet_mask = 1,
    requested_ip = 50,
    lease_time = 51,
    message_type = 53,
    server_id = 54,
    vendor_class = 60,
    bootfile_name = 67,
    client_arch = 93,
    end = 255,
};

auto read_ipv4(std::span<const std::byte> v) -> Ipv4Address {
    return {std::to_integer<std::uint8_t>(v[0]), std::to_integer<std::uint8_t>(v[1]),
            std::to_integer<std::uint8_t>(v[2]), std::to_integer<std::uint8_t>(v[3])};
}

auto write_ipv4(wire::Writer& w, const Ipv4Address& a) -> void {
    for (const auto b : a) {
        w.u8(b);
    }
}

}  // namespace

auto parse_boot_request(std::span<const std::byte> payload)
    -> std::expected<BootDhcpRequest, BootDhcpError> {
    if (payload.size() < dhcp_fixed_size + magic_cookie.size()) {
        return std::unexpected(BootDhcpError::truncated);
    }
    wire::Reader r{payload};
    BootDhcpRequest m;
    const auto op = r.u8().value_or(0);
    const auto htype = r.u8().value_or(0);
    const auto hlen = r.u8().value_or(0);
    (void)r.u8();  // hops
    m.xid = r.be32().value_or(0);
    (void)r.be16();  // secs
    m.flags = r.be16().value_or(0);
    if (op != 1) {
        return std::unexpected(BootDhcpError::not_request);
    }
    if (htype != 1 || hlen != 6) {
        return std::unexpected(BootDhcpError::bad_hardware);
    }
    const auto ciaddr = r.bytes(4);
    (void)r.skip(12);  // yiaddr, siaddr, giaddr
    const auto chaddr = r.bytes(16);
    (void)r.skip(64 + dhcp_file_size);  // sname, file
    const auto cookie = r.bytes(magic_cookie.size());
    if (!ciaddr || !chaddr || !cookie) {
        return std::unexpected(BootDhcpError::truncated);
    }
    m.ciaddr = read_ipv4(*ciaddr);
    for (std::size_t i = 0; i < m.chaddr.size(); ++i) {
        m.chaddr[i] = std::to_integer<std::uint8_t>((*chaddr)[i]);
    }
    if (!std::ranges::equal(*cookie, magic_cookie)) {
        return std::unexpected(BootDhcpError::bad_cookie);
    }
    if (r.remaining() > max_boot_options) {
        return std::unexpected(BootDhcpError::options_too_long);
    }

    std::bitset<256> seen;
    std::optional<std::uint8_t> type;
    while (r.remaining() > 0) {
        const auto code = *r.u8();
        if (code == Option::pad) {
            continue;
        }
        if (code == Option::end) {
            break;
        }
        const auto len = r.u8();
        if (!len) {
            return std::unexpected(BootDhcpError::truncated);
        }
        const auto value = r.bytes(*len);
        if (!value) {
            return std::unexpected(BootDhcpError::truncated);
        }
        const bool read = code == Option::message_type || code == Option::requested_ip ||
                          code == Option::server_id || code == Option::vendor_class ||
                          code == Option::client_arch;
        if (!read) {
            continue;
        }
        if (seen.test(code)) {
            return std::unexpected(BootDhcpError::duplicate_option);
        }
        seen.set(code);
        switch (code) {
            case Option::message_type:
                if (*len != 1) {
                    return std::unexpected(BootDhcpError::bad_option);
                }
                type = std::to_integer<std::uint8_t>((*value)[0]);
                break;
            case Option::requested_ip:
            case Option::server_id:
                if (*len != 4) {
                    return std::unexpected(BootDhcpError::bad_option);
                }
                (code == Option::requested_ip ? m.requested_ip : m.server_id) = read_ipv4(*value);
                break;
            case Option::vendor_class:
                if (*len == 0) {
                    return std::unexpected(BootDhcpError::bad_option);
                }
                m.vendor_class = std::string{reinterpret_cast<const char*>(value->data()), *len};
                break;
            case Option::client_arch:
                if (*len == 0 || *len % 2 != 0) {
                    return std::unexpected(BootDhcpError::bad_option);
                }
                m.client_arch =
                    static_cast<std::uint16_t>((std::to_integer<unsigned>((*value)[0]) << 8U) |
                                               std::to_integer<unsigned>((*value)[1]));
                break;
            default:
                break;
        }
    }
    if (!type) {
        return std::unexpected(BootDhcpError::missing_type);
    }
    switch (static_cast<DhcpType>(*type)) {
        case DhcpType::discover:
        case DhcpType::request:
        case DhcpType::decline:
        case DhcpType::release:
        case DhcpType::inform:
            m.type = static_cast<DhcpType>(*type);
            return m;
        default:
            return std::unexpected(BootDhcpError::unknown_type);
    }
}

auto build_boot_reply(const BootDhcpRequest& request, const BootDhcpReply& reply)
    -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(dhcp_min_message + reply.boot_url.size());
    wire::Writer w{out};
    w.u8(2);  // BOOTREPLY
    w.u8(1);  // Ethernet
    w.u8(6);
    w.u8(0);  // hops
    w.be32(request.xid);
    w.be16(0);  // secs
    w.be16(request.flags);
    write_ipv4(w, Ipv4Address{});  // ciaddr
    write_ipv4(w, reply.yiaddr);
    write_ipv4(w, reply.type == DhcpType::nak ? Ipv4Address{} : reply.server);  // siaddr
    write_ipv4(w, Ipv4Address{});                                               // giaddr
    for (const auto b : request.chaddr) {
        w.u8(b);
    }
    for (std::size_t i = request.chaddr.size(); i < 16; ++i) {
        w.u8(0);
    }
    for (std::size_t i = 0; i < 64; ++i) {
        w.u8(0);  // sname
    }
    const bool file_fits = reply.type != DhcpType::nak && reply.boot_url.size() < dhcp_file_size;
    for (std::size_t i = 0; i < dhcp_file_size; ++i) {
        w.u8(file_fits && i < reply.boot_url.size() ? static_cast<std::uint8_t>(reply.boot_url[i])
                                                    : 0);
    }
    w.bytes(magic_cookie);

    w.u8(Option::message_type);
    w.u8(1);
    w.u8(static_cast<std::uint8_t>(reply.type));
    w.u8(Option::server_id);
    w.u8(4);
    write_ipv4(w, reply.server);
    if (reply.type != DhcpType::nak) {
        w.u8(Option::lease_time);
        w.u8(4);
        w.be32(reply.lease_seconds);
        w.u8(Option::subnet_mask);
        w.u8(4);
        write_ipv4(w, reply.subnet_mask);
        w.u8(Option::vendor_class);
        w.u8(static_cast<std::uint8_t>(http_client_class.size()));
        w.bytes(std::as_bytes(std::span{http_client_class}));
        if (!reply.boot_url.empty() && reply.boot_url.size() <= 255) {
            w.u8(Option::bootfile_name);
            w.u8(static_cast<std::uint8_t>(reply.boot_url.size()));
            w.bytes(std::as_bytes(std::span{reply.boot_url}));
        }
    }
    w.u8(Option::end);
    while (out.size() < dhcp_min_message) {
        w.u8(0);
    }
    return out;
}

}  // namespace ak::helm
