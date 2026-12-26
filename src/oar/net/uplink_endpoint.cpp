// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/uplink_endpoint.hpp"

#include <algorithm>
#include <cstring>
#include <format>
#include <utility>

#include "oar/net/packet.hpp"

namespace ak::oar::net {

namespace {

constexpr std::size_t eth_size = 14;
constexpr std::size_t ipv6_size = 40;
constexpr std::size_t udp_size = 8;
constexpr std::uint16_t ethertype_ipv6 = 0x86DD;
constexpr std::uint8_t ipproto_udp = 17;
constexpr auto tick_interval = std::chrono::milliseconds{100};

auto get16(std::span<const std::byte> b, std::size_t at) -> std::uint16_t {
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(b[at]) << 8U) |
                                      std::to_integer<unsigned>(b[at + 1]));
}

}  // namespace

auto UplinkEndpoint::create(std::unique_ptr<UplinkPort> port, const UplinkEndpointConfig& config)
    -> std::expected<std::unique_ptr<UplinkEndpoint>, std::string> {
    if (!port) {
        return std::unexpected("no uplink port");
    }
    if (config.prefix == 0 || config.prefix > 128) {
        return std::unexpected("the uplink prefix is 1 to 128 bits");
    }
    if (std::uint32_t{config.source_port_base} + config.source_ports > UINT16_MAX + 1U ||
        (config.source_ports > 0 && config.source_port_base == 0)) {
        return std::unexpected("source ports run past 65535");
    }
    if (config.mtu < 1280) {
        return std::unexpected("an IPv6 link's MTU is at least 1280");
    }
    if (config.gateway) {
        // The link learns on-link neighbors only.
        for (unsigned bit = 0; bit < config.prefix; ++bit) {
            const auto byte = bit / 8U;
            const auto mask = 0x80U >> (bit % 8U);
            if ((std::to_integer<unsigned>((*config.gateway)[byte]) & mask) !=
                (std::to_integer<unsigned>(config.vtep[byte]) & mask)) {
                return std::unexpected("the gateway is not inside the uplink prefix");
            }
        }
    }
    return std::unique_ptr<UplinkEndpoint>{new UplinkEndpoint(std::move(port), config)};
}

UplinkEndpoint::UplinkEndpoint(std::unique_ptr<UplinkPort> port, const UplinkEndpointConfig& config)
    : _config{config}, _port{std::move(port)} {
    edge::OutsideLinkConfig link{};
    link.mode = edge::EdgeMode::on_link;
    link.mac = _port->mac();
    link.outside6 = config.vtep;
    link.prefix6 = config.prefix;
    link.next_hop6 = config.gateway;
    link.self_vtep = config.vtep;
    link.ipv4 = false;
    link.reachable = config.reachable;
    link.stale = config.stale;
    link.retry = config.retry;
    const auto now = edge::LinkClock::now();
    _link = std::make_unique<edge::OutsideLink>(*_port, link, nullptr, nullptr, now);
    _last_tick = now;
    _link->tick(now);  // ask for the gateway at once
}

UplinkEndpoint::~UplinkEndpoint() = default;

auto UplinkEndpoint::tick(edge::LinkClock::time_point now) -> void {
    _last_tick = now;
    _link->tick(now);
    _port->flush();  // the solicitations it sent
}

auto UplinkEndpoint::maybe_tick() -> void {
    const auto now = edge::LinkClock::now();
    if (now - _last_tick >= tick_interval) {
        tick(now);
    }
}

auto UplinkEndpoint::send_to(const Ipv6Address& dst, std::uint16_t dst_port,
                             std::uint16_t flow_port, std::span<const std::byte> payload) -> bool {
    maybe_tick();
    if (ipv6_size + udp_size + payload.size() > _config.mtu) {
        ++_counters.tx_too_big;
        return false;
    }
    const auto source_port = _config.source_ports == 0
                                 ? _config.port
                                 : static_cast<std::uint16_t>(_config.source_port_base +
                                                              flow_port % _config.source_ports);
    // The link fills in the destination MAC.
    const auto frame = packet::build_ipv6_udp(MacAddress{}, _port->mac(), _config.vtep, dst,
                                              source_port, dst_port, payload);
    const auto before = _link->counters().unresolved + _link->counters().no_route6;
    if (!_link->send(frame)) {
        if (_link->counters().unresolved + _link->counters().no_route6 != before) {
            ++_counters.tx_unresolved;
            _port->flush();  // the solicitation
        }
        return false;
    }
    ++_counters.tx;
    return true;
}

auto UplinkEndpoint::set_vlan_tap(std::uint16_t vid, std::function<void(std::span<std::byte>)> tap)
    -> void {
    clear_vlan_tap(vid);
    _taps.emplace_back(vid, std::move(tap));
}

auto UplinkEndpoint::clear_vlan_tap(std::uint16_t vid) -> void {
    std::erase_if(_taps, [vid](const auto& t) { return t.first == vid; });
}

auto UplinkEndpoint::send_frame(std::span<const std::byte> frame) -> bool {
    if (!_port->send(frame)) {
        return false;
    }
    _port->flush();
    ++_counters.tx_frames;
    return true;
}

auto UplinkEndpoint::receive(std::span<std::byte> buffer) -> std::optional<Datagram> {
    maybe_tick();
    std::optional<Datagram> out;
    const auto now = edge::LinkClock::now();
    const auto neighbor_before = _counters.rx_neighbor;
    // One frame at a time, until a datagram or nothing is left.
    for (;;) {
        const auto got = _port->receive(1, [&](std::span<std::byte> f) {
            if (!_taps.empty() && f.size() >= eth_size + 4 && get16(f, 12) == 0x8100) {
                const auto vid = static_cast<std::uint16_t>(get16(f, 14) & 0x0FFFU);
                // A few VLANs at most (helm's and the storage VMs'): a scan.
                for (const auto& [v, tap] : _taps) {
                    if (v == vid) {
                        ++_counters.rx_vlan;
                        tap(f);
                        return;
                    }
                }
            }
            if (_link->receive(f, now)) {
                ++_counters.rx_neighbor;
                return;
            }
            if (f.size() < eth_size + ipv6_size + udp_size || get16(f, 12) != ethertype_ipv6) {
                ++_counters.rx_other;
                return;
            }
            const auto ip = f.subspan(eth_size);
            const std::size_t length = get16(ip, 4);
            Ipv6Address src{};
            Ipv6Address dst{};
            std::ranges::copy(ip.subspan(8, 16), src.begin());
            std::ranges::copy(ip.subspan(24, 16), dst.begin());
            if ((std::to_integer<unsigned>(ip[0]) >> 4U) != 6 ||
                std::to_integer<std::uint8_t>(ip[6]) != ipproto_udp || length < udp_size ||
                ipv6_size + length > ip.size() || dst != _config.vtep) {
                ++_counters.rx_other;
                return;
            }
            const auto udp = ip.subspan(ipv6_size, length);
            if (get16(udp, 4) != length || get16(udp, 2) != _config.port) {
                ++_counters.rx_other;
                return;
            }
            if (get16(udp, 6) == 0 ||
                packet::ipv6_transport_checksum(src, dst, ipproto_udp, udp) != 0) {
                ++_counters.rx_checksum;
                return;
            }
            const auto data = udp.subspan(udp_size);
            Datagram d;
            d.truncated = data.size() > buffer.size();
            d.size = std::min(data.size(), buffer.size());
            std::memcpy(buffer.data(), data.data(), d.size);
            d.source = src;
            d.source_port = get16(udp, 0);
            ++_counters.rx;
            out = d;
        });
        if (out || got == 0) {
            break;
        }
    }
    // Answers the link queued go now, not at the role's next send.
    if (_counters.rx_neighbor != neighbor_before) {
        _port->flush();
    }
    return out;
}

}  // namespace ak::oar::net
