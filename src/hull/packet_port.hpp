// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The host port as hull's AF_PACKET mailbox (.kiro/specs/dpu-profiles/
// Requirement 2, design "Ethernet mailbox", fallback): a BlueField-2
// without the virtio-net emulation gives hull only the ConnectX host port,
// which hull opens through the kernel's mlx5 driver. mlx5's Ethernet
// driver needs CONFIG_INET, so that kernel (harbor/kernel/
// hull-packet.config) carries IPv4 code; hull keeps it from doing
// anything:
//
//   - the port gets no address, and prepare_packet_port refuses one that
//     has an IPv4 address (an IP packet then has no local destination);
//   - IPv6 is not built (hull-packet.config), and where a kernel has it,
//     disable_ipv6 is set, so there is no link-local address and no
//     autoconfiguration;
//   - arp_ignore 8: the port answers no ARP request;
//   - the link is brought up, since frames flow only on an up link.
//
// The design asked for an nftables ruleset dropping every IP frame. The
// hull image has no nft and its kernel no netfilter, which is less code
// than a ruleset over code that has nothing to deliver to; the frames
// helm cares about are the mailbox ethertype, which the PacketLink alone
// receives.

#include <expected>
#include <filesystem>
#include <string>

namespace ak::hull {

struct PacketPortError {
    std::string step;  // "sysctl", "up", "address"
    std::string detail;
    int sys_errno{0};
};

[[nodiscard]] auto prepare_packet_port(const std::string& interface,
                                       const std::filesystem::path& procfs = "/proc")
    -> std::expected<void, PacketPortError>;

}  // namespace ak::hull
