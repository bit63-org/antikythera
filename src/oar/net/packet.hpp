// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The L3/L4 parser every guest IP frame goes through
// (.kiro/specs/oar-net-data-plane/ Requirement 11.2, design "IP awareness",
// task 15).
//
// Guests write these bytes, so the parser is bounds-checked through
// ak::wire and returns std::expected. It reads one untagged Ethernet frame
// carrying IPv4 or IPv6 and finds:
//   - the addresses, protocol and TTL/hop limit;
//   - whether the packet is a fragment, and whether it is the first one;
//   - the TCP or UDP ports, or the ICMP/ICMPv6 type and code, in an
//     unfragmented packet or a first fragment.
//
// IPv4: version 4, IHL >= 5, total length covering the header and within
// the frame; Ethernet padding past the total length is ignored. The header
// checksum is not verified: the receiving stack does that, and a packet
// with a bad checksum cannot pass the source check any more easily than a
// good one.
//
// IPv6: version 6, payload length within the frame. At most
// max_extension_headers extension headers are walked: hop-by-hop (only
// first), routing, fragment, destination options and AH. A fragment header
// with a non-zero offset ends the walk with no L4 header. ESP, "no next
// header" and every other value are the upper-layer protocol.
//
// L4 headers: TCP needs a data offset of at least 5 words, within the
// packet; UDP 8 bytes and, unfragmented, a length between 8 and the rest
// of the IP payload; ICMP and ICMPv6 four bytes. A first fragment too short
// to hold its L4 header is refused (RFC 1858: tiny fragments are how port
// filters are evaded).
//
// Security groups (.kiro/specs/vpc-security-groups/ task 1) also need the
// TCP flags, the fragment identification and offset (the fragment cache
// keys on them), and the packet an ICMP or ICMPv6 error quotes
// (parse_quoted, for related-ICMP tracking and path MTU discovery).

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

#include "oar/net/neighbor.hpp"
#include "oar/net/vtep_policy.hpp"

namespace ak::oar::net::packet {

using neighbor::Ipv4Address;

inline constexpr std::uint8_t ipproto_icmp = 1;
inline constexpr std::uint8_t ipproto_tcp = 6;
inline constexpr std::uint8_t ipproto_udp = 17;
inline constexpr std::uint8_t ipproto_icmpv6 = 58;
inline constexpr std::uint8_t ipproto_hop_by_hop = 0;
inline constexpr std::uint8_t ipproto_routing = 43;
inline constexpr std::uint8_t ipproto_fragment = 44;
inline constexpr std::uint8_t ipproto_esp = 50;
inline constexpr std::uint8_t ipproto_ah = 51;
inline constexpr std::uint8_t ipproto_none = 59;
inline constexpr std::uint8_t ipproto_destination_options = 60;

inline constexpr std::size_t ipv4_min_header_size = 20;
inline constexpr std::size_t ipv6_header_size = 40;
inline constexpr std::size_t tcp_min_header_size = 20;
inline constexpr std::size_t udp_header_size = 8;
inline constexpr std::size_t icmp_header_size = 4;
inline constexpr std::size_t max_extension_headers = 8;

enum class IpFamily : std::uint8_t {
    ipv4,
    ipv6,
};

enum class PacketError : std::uint8_t {
    not_ip,               // EtherType is neither IPv4 nor IPv6 (VLAN tags included)
    truncated,            // a header runs past the frame or the IP length
    bad_version,          // IP version does not match the EtherType
    bad_header_length,    // IPv4 IHL < 5, or past the total length
    bad_total_length,     // IPv4 total length < IHL, or past the frame
    bad_extension_order,  // IPv6 hop-by-hop header not first
    too_many_extensions,  // more than max_extension_headers
    bad_l4_header,        // TCP data offset < 5 or past the packet; UDP length wrong
    tiny_fragment,        // a first fragment without its whole L4 header
    not_icmp_error,       // parse_quoted: the packet is not an ICMP or ICMPv6 error
};

[[nodiscard]] auto to_string(PacketError e) noexcept -> const char*;

inline constexpr std::uint8_t tcp_fin = 0x01;
inline constexpr std::uint8_t tcp_syn = 0x02;
inline constexpr std::uint8_t tcp_rst = 0x04;
inline constexpr std::uint8_t tcp_ack = 0x10;

// ICMP and ICMPv6 message types the security engine tells apart.
inline constexpr std::uint8_t icmp_echo_reply = 0;
inline constexpr std::uint8_t icmp_destination_unreachable = 3;
inline constexpr std::uint8_t icmp_echo_request = 8;
inline constexpr std::uint8_t icmp_time_exceeded = 11;
inline constexpr std::uint8_t icmp_parameter_problem = 12;
inline constexpr std::uint8_t icmpv6_destination_unreachable = 1;
inline constexpr std::uint8_t icmpv6_packet_too_big = 2;
inline constexpr std::uint8_t icmpv6_time_exceeded = 3;
inline constexpr std::uint8_t icmpv6_parameter_problem = 4;
inline constexpr std::uint8_t icmpv6_echo_request = 128;
inline constexpr std::uint8_t icmpv6_echo_reply = 129;

// An ICMP or ICMPv6 error: four bytes of type, code and checksum, four
// more (unused, MTU or pointer), then the quoted packet.
inline constexpr std::size_t icmp_error_header_size = 8;
// The quoted L4 bytes an error must carry: RFC 792 promises the first 64
// bits, which hold the TCP and UDP ports and the ICMP echo identifier.
inline constexpr std::size_t quoted_l4_size = 8;

// Ports for TCP and UDP; type and code for ICMP and ICMPv6.
struct L4Header {
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    std::uint8_t icmp_type{0};
    std::uint8_t icmp_code{0};
    // ICMP and ICMPv6 bytes 4-5: the echo identifier in an echo request or
    // reply. Zero when the message is shorter than six bytes.
    std::uint16_t icmp_id{0};
    // TCP flags (byte 13: FIN, SYN, RST, PSH, ACK, URG, ECE, CWR). Zero in
    // a quoted TCP header, which stops after eight bytes.
    std::uint8_t tcp_flags{0};
};

struct ParsedPacket {
    IpFamily family{IpFamily::ipv4};
    // IPv4 addresses are in src4/dst4, IPv6 ones in src6/dst6; the other
    // pair is zero.
    Ipv4Address src4{};
    Ipv4Address dst4{};
    Ipv6Address src6{};
    Ipv6Address dst6{};
    std::uint8_t protocol{0};    // IPv4 protocol, or the IPv6 upper-layer next header
    std::uint8_t hop_limit{0};   // TTL for IPv4
    bool fragment{false};        // part of a fragmented packet
    bool first_fragment{false};  // fragment offset 0 (true for unfragmented packets)
    // A fragment's identification (IPv4: 16 bits; IPv6: the fragment
    // header's 32 bits) and offset in 8-byte units. Zero when unfragmented.
    std::uint32_t fragment_id{0};
    std::uint16_t fragment_offset{0};
    std::optional<L4Header> l4;          // TCP, UDP, ICMP or ICMPv6 when present
    std::span<const std::byte> ip;       // the IP header through the end of the IP packet
    std::span<const std::byte> l4_data;  // the L4 header onward (empty without one)
    std::span<const std::byte> payload;  // after the L4 header (UDP: bounded by its length)
};

// Parses an untagged Ethernet frame carrying IPv4 or IPv6.
[[nodiscard]] auto parse(std::span<const std::byte> frame)
    -> std::expected<ParsedPacket, PacketError>;

// Whether `p` is an ICMP error that quotes a packet: ICMP destination
// unreachable, time exceeded or parameter problem in IPv4, ICMPv6
// destination unreachable, packet too big, time exceeded or parameter
// problem in IPv6, and not a fragment past the first.
[[nodiscard]] auto is_icmp_error(const ParsedPacket& p) noexcept -> bool;

// The packet an ICMP or ICMPv6 error quotes. The error's sender saw the
// quoted packet travel the other way, so its addresses are the error's
// reversed. The quote is usually cut short, so the IP length may run past
// it: every view is bounded by the error's own payload (`ip` is what was
// quoted, never more), the quoted packet must be of the error's family,
// and a quoted first fragment must hold quoted_l4_size bytes of TCP, UDP,
// ICMP or ICMPv6. Fragment fields, protocol and extension headers are read
// as parse() reads them; the TCP flags stay zero.
[[nodiscard]] auto parse_quoted(const ParsedPacket& error)
    -> std::expected<ParsedPacket, PacketError>;

// Computes the TCP or UDP checksum of an unfragmented packet in `frame`
// from scratch and writes it. For frames the kernel hands over with the
// checksum left for the NIC to finish (AF_PACKET's TP_STATUS_CSUMNOTREADY:
// a packet sent by a local socket over a veth or bridge), whose checksum
// field holds only the pseudo-header sum; incremental rewrites (RFC 1624)
// of such a field leave a checksum no receiver accepts. A UDP result of
// zero is sent as 0xFFFF. False, and `frame` unchanged, for anything that
// is not unfragmented TCP or UDP.
auto fill_transport_checksum(std::span<std::byte> frame) -> bool;

// fill_transport_checksum() only where the checksum field holds exactly
// that pseudo-header sum, for receive paths that cannot tell (AF_XDP in
// copy mode: a veth hands XDP the same unfinished frames, with no status
// bit). A damaged packet whose field happens to equal that value (one in
// 65,536 of damaged packets) would be passed as good; the kernel's own
// checksum offload on such links takes the same risk. True if it filled.
auto finish_partial_checksum(std::span<std::byte> frame) -> bool;

// The frame's EtherType (bytes 12-13); 0 for frames shorter than that.
[[nodiscard]] auto ethertype(std::span<const std::byte> frame) noexcept -> std::uint16_t;

// Frames oar-net builds itself (DHCP and router replies, the metadata
// path). Checksums are always filled: IPv4 header, UDP (mandatory for
// IPv6, and some IPv4 DHCP clients check it too) and ICMPv6.
inline constexpr std::uint8_t reply_hop_limit = 64;

[[nodiscard]] auto build_ipv4_udp(const MacAddress& dst_mac, const MacAddress& src_mac,
                                  const Ipv4Address& src, const Ipv4Address& dst,
                                  std::uint16_t src_port, std::uint16_t dst_port,
                                  std::span<const std::byte> payload) -> std::vector<std::byte>;

// The TCP, UDP or ICMPv6 checksum of `l4` (its checksum field included)
// over the IPv6 pseudo-header: 0 when `l4` carries a correct checksum.
[[nodiscard]] auto ipv6_transport_checksum(const Ipv6Address& src, const Ipv6Address& dst,
                                           std::uint8_t protocol,
                                           std::span<const std::byte> l4) noexcept -> std::uint16_t;

[[nodiscard]] auto build_ipv6_udp(const MacAddress& dst_mac, const MacAddress& src_mac,
                                  const Ipv6Address& src, const Ipv6Address& dst,
                                  std::uint16_t src_port, std::uint16_t dst_port,
                                  std::span<const std::byte> payload) -> std::vector<std::byte>;

// An ICMPv6 message (type, code, then `body`) with its checksum filled.
[[nodiscard]] auto build_icmpv6(const MacAddress& dst_mac, const MacAddress& src_mac,
                                const Ipv6Address& src, const Ipv6Address& dst, std::uint8_t type,
                                std::uint8_t code, std::span<const std::byte> body,
                                std::uint8_t hop_limit) -> std::vector<std::byte>;

// Wraps an IP packet (IPv4 or IPv6, by its version nibble) in Ethernet.
[[nodiscard]] auto build_ethernet(const MacAddress& dst_mac, const MacAddress& src_mac,
                                  std::span<const std::byte> ip_packet) -> std::vector<std::byte>;

[[nodiscard]] auto is_ipv4_multicast(const Ipv4Address& a) noexcept -> bool;   // 224/4
[[nodiscard]] auto is_ipv6_multicast(const Ipv6Address& a) noexcept -> bool;   // ff00::/8
[[nodiscard]] auto is_ipv6_link_local(const Ipv6Address& a) noexcept -> bool;  // fe80::/10
[[nodiscard]] auto is_unspecified(std::span<const std::byte> a) noexcept -> bool;

}  // namespace ak::oar::net::packet
