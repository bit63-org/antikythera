// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// EdgeConfig: the local operator file `ak-oar-net --edge CONFIG` reads
// (.kiro/specs/vpc-internet-gateways/ design "The edge role", task 6).
//
// One setting per line, `key value...`; blank lines and lines starting
// with `#` are ignored:
//
//   interface NAME           the outside netdev (required)
//   outside4 A.B.C.D/LEN     the role's outside IPv4 address and the
//                            outside LAN's prefix length (required)
//   outside6 ADDR/LEN        the same for IPv6 (optional)
//   mode routed|on-link      routed (default): everything goes to the next
//                            hop; on-link: destinations on the outside LAN
//                            directly, the rest through the next hop, and
//                            the role answers ARP and NS for the public
//                            addresses it wins among the LAN's edges
//   next-hop4 A.B.C.D        the upstream router on the LAN (required)
//   next-hop6 ADDR           and for IPv6 (required with outside6)
//   mtu N                    the outside MTU, 1280-9000 (default 1500)
//   lan-edge ADDR            an edge VTEP on the same outside LAN (on-link;
//                            repeatable, this role's own VTEP included or not)
//   bogon PREFIX             an operator bogon, IPv4 or IPv6 (repeatable)
//   inbound-rate RATE BURST  per-public-address inbound limit in packets
//                            per second (default unlimited)
//   capacity N               edge table entries (default 1,048,576)
//   gateway-mac MAC          inner MACs of frames sent to hosts (default
//                            02:00:00:00:00:01; hosts rewrite them)
//   io auto|packet|xdp       the outside port: AF_XDP (xdp), AF_PACKET
//                            (packet), or auto (default): AF_XDP when the
//                            build has it and it attaches, else AF_PACKET
//   queue N                  the outside netdev's queue AF_XDP binds,
//                            0-63 (default 0)
//
// The file is the operator's, on the board's own storage, so the parser
// is strict (unknown keys, repeats of single settings, malformed values
// and out-of-range numbers are errors naming the line) but not hostile
// input.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "oar/net/edge/edge_forwarder.hpp"

namespace ak::oar::net::edge {

enum class EdgeMode : std::uint8_t {
    routed,
    on_link,
};

enum class EdgeIo : std::uint8_t {
    automatic,
    packet,
    xdp,
};

inline constexpr std::size_t min_outside_mtu = 1280;
inline constexpr std::size_t max_outside_mtu = 9000;

struct EdgeConfig {
    std::string interface;
    Ipv4Address outside4{};
    std::uint8_t prefix4{0};
    std::optional<Ipv6Address> outside6;
    std::uint8_t prefix6{0};
    EdgeMode mode{EdgeMode::routed};
    Ipv4Address next_hop4{};
    std::optional<Ipv6Address> next_hop6;
    std::size_t mtu{1500};
    std::vector<Ipv6Address> lan_edges;  // ascending, unique
    std::vector<Ipv4Prefix> bogons4;
    std::vector<Ipv6Prefix> bogons6;
    RateLimit inbound{};
    std::size_t capacity{default_edge_capacity};
    MacAddress gateway_mac{std::byte{0x02}, std::byte{0}, std::byte{0},
                           std::byte{0},    std::byte{0}, std::byte{0x01}};
    EdgeIo io{EdgeIo::automatic};
    std::uint32_t queue{0};
};

// Parses the file's text. The error names the line and what is wrong.
[[nodiscard]] auto parse_edge_config(std::string_view text)
    -> std::expected<EdgeConfig, std::string>;

// Reads and parses the file at `path`.
[[nodiscard]] auto load_edge_config(const std::string& path)
    -> std::expected<EdgeConfig, std::string>;

}  // namespace ak::oar::net::edge
