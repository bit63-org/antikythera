// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Packet rewriting for the edge role (.kiro/specs/vpc-internet-gateways/
// Requirements 4.3-4.5 and 9, design "The edge role", task 5).
//
// Pure functions over one untagged Ethernet frame, with no table or
// policy: the forwarder decides, these change bytes.
//
// - translate_ipv4() replaces the IPv4 source or destination and fixes
//   every checksum the address feeds, incrementally (RFC 1624) so a bad
//   checksum stays bad for the receiving stack to drop: the IPv4 header;
//   TCP and UDP (their pseudo-header) when the packet holds its L4 header,
//   that is unfragmented or a first fragment (a first fragment carries the
//   checksum of the whole datagram, so the same delta applies); and for an
//   ICMP error, the quoted packet's address on the other side, the quoted
//   IP header checksum, the quoted TCP or UDP checksum where the quote
//   reaches it, and the ICMP checksum over every quoted byte changed. So
//   path MTU discovery and traceroute work through 1:1 translation
//   (Requirement 4.5). A UDP checksum of zero (none, IPv4 only) stays zero,
//   and one that computes to zero is sent as 0xFFFF (RFC 768).
// - decrement_hop_limit() lowers the IPv4 TTL (fixing the header checksum)
//   or the IPv6 hop limit, refusing a packet that would reach zero.
// - fragment_ipv4() splits an IPv4 packet without DF to fit an MTU; later
//   fragments keep only the options whose copied flag is set (RFC 791).
// - The builders make the replies the edge sends itself: ICMP
//   "fragmentation needed" and time exceeded, ICMPv6 packet too big and
//   time exceeded (quoting as much of the packet as RFC 1812 and RFC 4443
//   allow), and echo replies for the role's own addresses.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "oar/net/packet.hpp"

namespace ak::oar::net::edge {

using packet::Ipv4Address;

enum class Side : std::uint8_t {
    source,
    destination,
};

// Rewrites the IPv4 `side` address of the packet in `frame` to `to`, with
// every checksum it feeds (see above). False, and `frame` unchanged, if
// the frame is not a well-formed IPv4 packet.
auto translate_ipv4(std::span<std::byte> frame, Side side, const Ipv4Address& to) -> bool;

// translate_ipv4() plus the port on the same side, for NAT
// (vpc-internet-gateways Requirement 5, task 8): the TCP or UDP source or
// destination port, or an ICMP echo request's or reply's identifier
// (which stands for both ports), with the L4 checksum fixed; for an ICMP
// error, the quoted packet's port on the other side (its identifier for a
// quoted echo), with the quoted L4 checksum where the quote reaches it and
// the ICMP checksum. A non-first fragment has no port and only its address
// changes. False, and `frame` unchanged, if the frame is not a
// well-formed IPv4 packet.
auto translate_ipv4_endpoint(std::span<std::byte> frame, Side side, const Ipv4Address& to,
                             std::uint16_t port) -> bool;

// Lowers the TTL or hop limit by one. False, and `frame` unchanged, if it
// is 1 or less (the caller answers time exceeded) or the frame is not IP.
auto decrement_hop_limit(std::span<std::byte> frame) -> bool;

// The IP packet size of `frame` (the IP header through the end of the IP
// packet), or 0 if it is not IP.
[[nodiscard]] auto ip_size(std::span<const std::byte> frame) -> std::size_t;

// Whether the IPv4 packet in `frame` has DF set (false for IPv6 or not IP).
[[nodiscard]] auto ipv4_dont_fragment(std::span<const std::byte> frame) -> bool;

// Splits the IPv4 packet in `frame` (DF clear) into frames whose IP packets
// are at most `mtu` bytes, each with `frame`'s Ethernet header. Empty if
// the packet is not IPv4, has DF set, fits already, has malformed options,
// is a fragment whose data runs past byte 65,535 of its datagram, or `mtu`
// leaves no room for eight bytes of payload after its header or for the
// whole L4 header in the first fragment (RFC 1858).
[[nodiscard]] auto fragment_ipv4(std::span<const std::byte> frame, std::size_t mtu)
    -> std::vector<std::vector<std::byte>>;

// Largest packets the error builders send: RFC 1812 4.3.2.3 (576) and
// RFC 4443 2.4 (1280).
inline constexpr std::size_t max_icmp4_error_size = 576;
inline constexpr std::size_t max_icmp6_error_size = 1280;

inline constexpr std::uint8_t icmp_code_fragmentation_needed = 4;
inline constexpr std::uint8_t icmp_code_ttl_exceeded = 0;

struct ReplyAddresses {
    MacAddress dst_mac{};
    MacAddress src_mac{};
};

// An ICMP error from `src` to the source of the IPv4 packet in `original`,
// quoting it: type, code and the four bytes after the checksum (`rest`,
// e.g. the next-hop MTU in its low 16 bits for fragmentation needed).
// Empty if `original` is not IPv4 or is itself an ICMP error.
[[nodiscard]] auto icmp4_error(const ReplyAddresses& macs, const Ipv4Address& src,
                               std::span<const std::byte> original, std::uint8_t type,
                               std::uint8_t code, std::uint32_t rest) -> std::vector<std::byte>;

// The same for IPv6 (packet too big carries the MTU in `rest`).
[[nodiscard]] auto icmp6_error(const ReplyAddresses& macs, const Ipv6Address& src,
                               std::span<const std::byte> original, std::uint8_t type,
                               std::uint8_t code, std::uint32_t rest) -> std::vector<std::byte>;

// The echo reply to an ICMP or ICMPv6 echo request in `request`, from its
// destination back to its source with the MACs swapped; nothing if it is
// not an unfragmented echo request.
[[nodiscard]] auto echo_reply(std::span<const std::byte> request)
    -> std::optional<std::vector<std::byte>>;

}  // namespace ak::oar::net::edge
