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

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <expected>
#include <format>
#include <optional>
#include <string>
#include <string_view>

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

struct StorageVmBoot {
    std::uint8_t number{0};
    std::uint8_t slot{0};
    std::uint16_t functions{0};
    std::optional<std::uint16_t> queues{};
    friend auto operator==(const StorageVmBoot&, const StorageVmBoot&) -> bool = default;
};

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
        } else {
            return std::unexpected(std::format("{}: unknown or repeated", key));
        }
    }
    if (!have_number || !have_slot || !have_functions) {
        return std::unexpected("ak.storage_vm, ak.slot and ak.functions are required");
    }
    return boot;
}

}  // namespace ak::proto
