// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// DHCPv4 for UEFI HTTP Boot on a BlueField-2's host port
// (.kiro/specs/dpu-profiles/ Requirement 4, design "Host power and boot on
// a BlueField-2"; task 5). HttpBootServer (http_boot.hpp) answers one
// client, the host port's MAC, with a /30 lease and the boot file's URL.
//
// parse_boot_request reads a client message (a UDP payload). The host's
// firmware writes these bytes before anything on the host is trusted, so
// it is bounds-checked through ak::wire, returns std::expected, and is
// fuzzed (fuzz/fuzz_http_boot.cpp):
//
//   - op must be BOOTREQUEST, htype Ethernet with hlen 6, and the magic
//     cookie 99.130.83.99;
//   - options are read up to End (or the end of the payload), at most
//     max_boot_options bytes, and an option running past the end fails;
//   - the options helm reads (53 type, 50 requested address, 54 server
//     identifier, 60 vendor class, 93 client architecture) may each appear
//     once only, so two readers cannot disagree on them; option overload
//     (52) is not honoured, so sname and file stay opaque.
//
// build_boot_reply writes the OFFER, ACK or NAK. An HTTP Boot client is
// told it is talking to an HTTP Boot server by option 60 "HTTPClient" and
// finds the URL in option 67 (and in `file` when it fits, for firmware
// that reads only the BOOTP field). Replies are padded to the 300-byte
// BOOTP minimum.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ak::helm {

using Ipv4Address = std::array<std::uint8_t, 4>;
using MacAddress = std::array<std::uint8_t, 6>;

inline constexpr std::uint16_t dhcp_server_port = 67;
inline constexpr std::uint16_t dhcp_client_port = 68;
inline constexpr std::size_t dhcp_fixed_size = 236;  // op .. file
inline constexpr std::size_t dhcp_min_message = 300;
inline constexpr std::size_t max_boot_options = 1500;
inline constexpr std::size_t dhcp_file_size = 128;

// The vendor class prefix UEFI HTTP Boot clients send (UEFI 2.10 24.7.2),
// and the one the server must answer with.
inline constexpr std::string_view http_client_class = "HTTPClient";

enum class DhcpType : std::uint8_t {
    discover = 1,
    offer = 2,
    request = 3,
    decline = 4,
    ack = 5,
    nak = 6,
    release = 7,
    inform = 8,
};

enum class BootDhcpError : std::uint8_t {
    truncated,  // shorter than the fixed header and cookie, or an option runs past the end
    not_request,
    bad_hardware,  // not Ethernet with a 6-byte address
    bad_cookie,
    options_too_long,
    missing_type,      // no option 53
    bad_option,        // a fixed-size option with the wrong length, or an empty vendor class
    duplicate_option,  // an option helm reads appears twice
    unknown_type,      // option 53 outside 1..8, or a server-only type
};

[[nodiscard]] auto to_string(BootDhcpError e) noexcept -> const char*;

struct BootDhcpRequest {
    DhcpType type{DhcpType::discover};
    std::uint32_t xid{0};
    std::uint16_t flags{0};
    Ipv4Address ciaddr{};
    MacAddress chaddr{};
    std::optional<Ipv4Address> requested_ip;   // option 50
    std::optional<Ipv4Address> server_id;      // option 54
    std::optional<std::string> vendor_class;   // option 60
    std::optional<std::uint16_t> client_arch;  // option 93, the first entry
};

[[nodiscard]] auto parse_boot_request(std::span<const std::byte> payload)
    -> std::expected<BootDhcpRequest, BootDhcpError>;

struct BootDhcpReply {
    DhcpType type{DhcpType::offer};  // offer, ack or nak
    Ipv4Address yiaddr{};            // zero for a nak
    Ipv4Address server{};            // option 54, and siaddr
    Ipv4Address subnet_mask{};       // option 1 (not in a nak)
    std::uint32_t lease_seconds{0};  // option 51 (not in a nak)
    std::string boot_url;            // option 67 and `file` (not in a nak)
};

[[nodiscard]] auto build_boot_reply(const BootDhcpRequest& request, const BootDhcpReply& reply)
    -> std::vector<std::byte>;

}  // namespace ak::helm
