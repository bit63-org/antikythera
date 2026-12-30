// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What hull tells a storage VM when it boots it (.kiro/specs/
// storage-vm-nvme/ task 6, design "The storage VM image"): the kernel
// command line hull appends to the image's own, which ak-storage-vm
// --boot reads from /proc/cmdline. The image is the same on every host;
// the line carries what hull.conf says about this storage VM.
//
//   ak.storage_vm=N    the storage VM's number, 1..8
//   ak.slot=S          its hull.conf slot, 0..254: the sideband's
//                      addresses, as for a board in slot S
//   ak.functions=F     how many functions it serves, 1..64
//   ak.queues=Q        optional, the per-controller queue cap, 1..64
//   ak.server_id=N     optional (task 10), this server's ID, decimal, not
//                      0: the server the controller's ReplicaConfigs and
//                      VolumeLayouts must name. Without it the storage VM
//                      takes no network volumes.
//   ak.ip=ADDR/LEN     optional, at most one IPv4 and one IPv6: the storage
//                      network function's address (hull.conf's
//                      storage-vm-net `address`); IPv6 also autoconfigures
//                      from router advertisements without one
//   ak.gw=ADDR         optional, at most one per family, each with an
//                      ak.ip of its family: the default route
//   ak.format_blank=1  optional (harbor and the bench): a drive found with
//                      no ak-volumes store (SPDK's -EILSEQ at load) gets a
//                      new one, as if the controller had assigned it; a
//                      drive with a store is loaded as without it, so a
//                      restart keeps its volumes. hull.conf's storage-vm
//                      `blank-drives format`
//   ak.target=1        optional (task 17): this storage VM serves the
//                      host's storage target (NVMe/TCP and iSCSI target
//                      functions). oar-net hands guests' target traffic
//                      to one storage VM only, the one hull names in its
//                      --storage-target-port, so hull sets this on that
//                      one and no other; without it the storage VM offers
//                      no target functions.
//   ak.sideband=ether  optional (Requirement 19): the host is a BlueField-2
//                      whose helm is on its card, and the sideband on vsock
//                      2050 carries helm's authenticated Ethernet sideband
//                      frames (helm/sideband_frame.hpp, slot byte N), which
//                      hull copies to and from the host port, instead of
//                      bare OarLink packets from a helm guest. The storage
//                      VM runs the session's data end itself
//   hugepages=P        the kernel's own: 2 MiB pages for SPDK, half of
//                      the storage VM's memory
//
// Tokens outside the `ak.` namespace are the kernel's and ignored; an
// unknown or repeated `ak.` key is refused, so a hull and an image that
// disagree stop the storage VM instead of half-configuring it. The line
// is not untrusted input in this design's sense (hull is the storage VM's
// hypervisor and could do anything to it), but it is parsed strictly.
//
// The sideband is helm's oar-blk sideband, addressed as a board's is in
// helm.conf (`slot S <socket> HELM_ADDR BOARD_ADDR HELM_EID BOARD_EID`):
// helm 0x08 / EID 8, the storage VM 0x10 + S / EID 16 + S (S <= 0x6F so
// both fit their fields). helm.conf's line for storage VM N is
// `slot S vsock:<1040 + N> 0x08 <0x10 + S> 8 <16 + S>`.

#include <arpa/inet.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <expected>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ak::proto {

inline constexpr std::uint8_t max_storage_vm_number = 8;
inline constexpr std::uint8_t max_storage_vm_slot = 0x6F;
inline constexpr std::uint16_t max_storage_vm_queue_cap = 64;
inline constexpr std::uint16_t max_storage_vm_boot_functions = 64;
inline constexpr std::uint64_t storage_vm_hugepage_size = std::uint64_t{2} << 20;

inline constexpr std::uint8_t storage_vm_helm_addr = 0x08;
inline constexpr std::uint8_t storage_vm_helm_eid = 8;
inline constexpr std::uint8_t storage_vm_board_addr_base = 0x10;
inline constexpr std::uint8_t storage_vm_board_eid_base = 16;

// One address of the storage network function, and the default route of
// its family.
struct StorageVmIp {
    int family{AF_INET};                  // AF_INET or AF_INET6
    std::array<std::uint8_t, 16> addr{};  // network order; IPv4 in the first 4
    std::uint8_t prefix{0};
    std::optional<std::array<std::uint8_t, 16>> gateway{};
    friend auto operator==(const StorageVmIp&, const StorageVmIp&) -> bool = default;
};

// The storage target (task 17, Requirement 14.3): the address a guest
// reaches its NVMe/TCP and iSCSI attachments at, the same on every server
// (oar/net/vswitch.hpp's storage_target_ipv4 / _ipv6, which oar-net routes
// to the storage VM). The storage VM holds it on its storage interface,
// as a host address beside hull's.
inline constexpr StorageVmIp storage_target_ip{
    .family = AF_INET, .addr = {169, 254, 169, 252}, .prefix = 32, .gateway = {}};
inline constexpr StorageVmIp storage_target_ip6{
    .family = AF_INET6,
    .addr = {0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x52},
    .prefix = 128,
    .gateway = {}};
inline constexpr std::string_view storage_target_ip_text = "169.254.169.252";
inline constexpr std::string_view storage_target_ip6_text = "fd00:ec2::252";
// Target functions a storage VM offers (oar::target_function_bit | t).
inline constexpr std::uint16_t storage_vm_targets = 64;

struct StorageVmBoot {
    std::uint8_t number{0};
    std::uint8_t slot{0};
    std::uint16_t functions{0};
    std::optional<std::uint16_t> queues{};
    std::optional<std::uint64_t> server_id{};
    std::vector<StorageVmIp> ips{};  // at most one per family
    bool format_blank{false};
    bool target{false};          // ak.target=1
    bool ether_sideband{false};  // ak.sideband=ether
    friend auto operator==(const StorageVmBoot&, const StorageVmBoot&) -> bool = default;
};

namespace detail {

// An address of either family; its family.
[[nodiscard]] inline auto boot_address(std::string_view s, std::array<std::uint8_t, 16>& out)
    -> std::optional<int> {
    const std::string text{s};
    out = {};
    if (::inet_pton(AF_INET, text.c_str(), out.data()) == 1) {
        return AF_INET;
    }
    if (::inet_pton(AF_INET6, text.c_str(), out.data()) == 1) {
        return AF_INET6;
    }
    return std::nullopt;
}

[[nodiscard]] inline auto boot_address_text(int family, const std::array<std::uint8_t, 16>& a)
    -> std::string {
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (::inet_ntop(family, a.data(), buf.data(), static_cast<socklen_t>(buf.size())) == nullptr) {
        return {};
    }
    return std::string{buf.data()};
}

}  // namespace detail

// ADDR/LEN (hull.conf's and ak.ip's form), with no gateway.
[[nodiscard]] inline auto parse_storage_vm_ip(std::string_view s) -> std::optional<StorageVmIp> {
    const auto slash = s.find('/');
    if (slash == std::string_view::npos) {
        return std::nullopt;
    }
    StorageVmIp ip;
    const auto family = detail::boot_address(s.substr(0, slash), ip.addr);
    const auto len = s.substr(slash + 1);
    unsigned prefix = 0;
    const auto [end, ec] = std::from_chars(len.data(), len.data() + len.size(), prefix);
    if (!family || len.empty() || (len.size() > 1 && len.front() == '0') || ec != std::errc{} ||
        end != len.data() + len.size() || prefix == 0 ||
        prefix > (*family == AF_INET ? 32U : 128U)) {
        return std::nullopt;
    }
    ip.family = *family;
    ip.prefix = static_cast<std::uint8_t>(prefix);
    return ip;
}

// A gateway for `ip` (same family); false if `s` is not one.
[[nodiscard]] inline auto set_storage_vm_gateway(StorageVmIp& ip, std::string_view s) -> bool {
    std::array<std::uint8_t, 16> gw{};
    const auto family = detail::boot_address(s, gw);
    if (!family || *family != ip.family) {
        return false;
    }
    ip.gateway = gw;
    return true;
}

[[nodiscard]] inline auto storage_vm_ip_text(const StorageVmIp& ip) -> std::string {
    return std::format("{}/{}", detail::boot_address_text(ip.family, ip.addr), ip.prefix);
}

struct SidebandAddress {
    std::uint8_t addr{0};
    std::uint8_t helm_addr{storage_vm_helm_addr};
    std::uint8_t eid{0};
    std::uint8_t helm_eid{storage_vm_helm_eid};
    friend auto operator==(const SidebandAddress&, const SidebandAddress&) -> bool = default;
};

[[nodiscard]] constexpr auto storage_vm_sideband_address(std::uint8_t slot) noexcept
    -> SidebandAddress {
    return SidebandAddress{.addr = static_cast<std::uint8_t>(storage_vm_board_addr_base + slot),
                           .helm_addr = storage_vm_helm_addr,
                           .eid = static_cast<std::uint8_t>(storage_vm_board_eid_base + slot),
                           .helm_eid = storage_vm_helm_eid};
}

// 2 MiB pages for half of `memory_mib`.
[[nodiscard]] constexpr auto storage_vm_hugepages(std::uint32_t memory_mib) noexcept
    -> std::uint32_t {
    return memory_mib / 4;
}

// hull's half: the `ak.` keys and the page count, space-separated.
[[nodiscard]] inline auto format_storage_vm_cmdline(const StorageVmBoot& boot,
                                                    std::uint32_t memory_mib) -> std::string {
    auto line = std::format("ak.storage_vm={} ak.slot={} ak.functions={}", boot.number, boot.slot,
                            boot.functions);
    if (boot.queues) {
        line += std::format(" ak.queues={}", *boot.queues);
    }
    if (boot.server_id) {
        line += std::format(" ak.server_id={}", *boot.server_id);
    }
    for (const auto& ip : boot.ips) {
        line += " ak.ip=" + storage_vm_ip_text(ip);
    }
    for (const auto& ip : boot.ips) {
        if (ip.gateway) {
            line += " ak.gw=" + detail::boot_address_text(ip.family, *ip.gateway);
        }
    }
    if (boot.format_blank) {
        line += " ak.format_blank=1";
    }
    if (boot.target) {
        line += " ak.target=1";
    }
    if (boot.ether_sideband) {
        line += " ak.sideband=ether";
    }
    line += std::format(" hugepages={}", storage_vm_hugepages(memory_mib));
    return line;
}

namespace detail {

[[nodiscard]] inline auto boot_number(std::string_view s, unsigned min, unsigned max)
    -> std::optional<unsigned> {
    // Decimal only, no sign, no leading zeros but "0" itself.
    if (s.empty() || s.size() > 3 || (s.size() > 1 && s.front() == '0')) {
        return std::nullopt;
    }
    unsigned v = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size() || v < min || v > max) {
        return std::nullopt;
    }
    return v;
}

}  // namespace detail

// The storage VM's half: /proc/cmdline as the kernel shows it (the image's
// built-in line, then hull's). What is wrong, for the log.
[[nodiscard]] inline auto parse_storage_vm_cmdline(std::string_view line)
    -> std::expected<StorageVmBoot, std::string> {
    StorageVmBoot boot;
    bool have_number = false;
    bool have_slot = false;
    bool have_functions = false;
    std::vector<std::pair<int, std::array<std::uint8_t, 16>>> gateways;
    constexpr std::string_view separators = " \t\n";
    while (!line.empty()) {
        const auto start = line.find_first_not_of(separators);
        if (start == std::string_view::npos) {
            break;
        }
        line.remove_prefix(start);
        const auto end = std::min(line.find_first_of(separators), line.size());
        const auto token = line.substr(0, end);
        line.remove_prefix(end);
        if (!token.starts_with("ak.")) {
            continue;
        }
        const auto eq = token.find('=');
        if (eq == std::string_view::npos) {
            return std::unexpected(std::format("{}: no value", token));
        }
        const auto key = token.substr(0, eq);
        const auto value = token.substr(eq + 1);
        if (key == "ak.storage_vm" && !have_number) {
            const auto n = detail::boot_number(value, 1, max_storage_vm_number);
            if (!n) {
                return std::unexpected(
                    std::format("ak.storage_vm is 1 to {}", max_storage_vm_number));
            }
            boot.number = static_cast<std::uint8_t>(*n);
            have_number = true;
        } else if (key == "ak.slot" && !have_slot) {
            const auto n = detail::boot_number(value, 0, max_storage_vm_slot);
            if (!n) {
                return std::unexpected(std::format("ak.slot is 0 to {}", max_storage_vm_slot));
            }
            boot.slot = static_cast<std::uint8_t>(*n);
            have_slot = true;
        } else if (key == "ak.functions" && !have_functions) {
            const auto n = detail::boot_number(value, 1, max_storage_vm_boot_functions);
            if (!n) {
                return std::unexpected(
                    std::format("ak.functions is 1 to {}", max_storage_vm_boot_functions));
            }
            boot.functions = static_cast<std::uint16_t>(*n);
            have_functions = true;
        } else if (key == "ak.queues" && !boot.queues) {
            const auto n = detail::boot_number(value, 1, max_storage_vm_queue_cap);
            if (!n) {
                return std::unexpected(
                    std::format("ak.queues is 1 to {}", max_storage_vm_queue_cap));
            }
            boot.queues = static_cast<std::uint16_t>(*n);
        } else if (key == "ak.server_id" && !boot.server_id) {
            std::uint64_t id = 0;
            const auto [e, ec] = std::from_chars(value.data(), value.data() + value.size(), id);
            if (value.empty() || value.front() == '0' || ec != std::errc{} ||
                e != value.data() + value.size()) {
                return std::unexpected(std::string{"ak.server_id is a decimal number, not 0"});
            }
            boot.server_id = id;
        } else if (key == "ak.ip") {
            auto ip = parse_storage_vm_ip(value);
            if (!ip) {
                return std::unexpected(std::format("ak.ip={}: not ADDR/LEN", value));
            }
            if (std::ranges::any_of(boot.ips,
                                    [&](const StorageVmIp& i) { return i.family == ip->family; })) {
                return std::unexpected(std::string{"ak.ip: one per family"});
            }
            boot.ips.push_back(*ip);
        } else if (key == "ak.format_blank" && !boot.format_blank) {
            if (value != "1") {
                return std::unexpected(std::string{"ak.format_blank is 1"});
            }
            boot.format_blank = true;
        } else if (key == "ak.gw") {
            std::array<std::uint8_t, 16> gw{};
            const auto family = detail::boot_address(value, gw);
            if (!family ||
                std::ranges::any_of(gateways, [&](const auto& g) { return g.first == *family; })) {
                return std::unexpected(std::format("ak.gw={}: bad or repeated", value));
            }
            gateways.emplace_back(*family, gw);
        } else if (key == "ak.target" && !boot.target) {
            if (value != "1") {
                return std::unexpected(std::string{"ak.target is 1"});
            }
            boot.target = true;
        } else if (key == "ak.sideband" && !boot.ether_sideband) {
            if (value != "ether") {
                return std::unexpected(std::string{"ak.sideband is ether"});
            }
            boot.ether_sideband = true;
        } else {
            return std::unexpected(std::format("{}: unknown or repeated", key));
        }
    }
    if (!have_number || !have_slot || !have_functions) {
        return std::unexpected("ak.storage_vm, ak.slot and ak.functions are required");
    }
    for (const auto& [family, gw] : gateways) {
        const auto ip = std::ranges::find(boot.ips, family, &StorageVmIp::family);
        if (ip == boot.ips.end()) {
            return std::unexpected(std::string{"ak.gw without an ak.ip of its family"});
        }
        ip->gateway = gw;
    }
    return boot;
}

}  // namespace ak::proto
