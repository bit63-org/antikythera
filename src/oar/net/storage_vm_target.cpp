// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/storage_vm_target.hpp"

#include <algorithm>
#include <cstddef>
#include <utility>

#include "oar/net/neighbor.hpp"
#include "oar/net/packet.hpp"

namespace ak::oar::net {

namespace {

constexpr std::size_t eth_size = 14;

[[nodiscard]] auto in_prefix(std::span<const std::byte> a, std::span<const std::byte> prefix,
                             std::uint8_t length) noexcept -> bool {
    const std::size_t whole = length / 8U;
    if (!std::equal(a.begin(), a.begin() + static_cast<std::ptrdiff_t>(whole), prefix.begin())) {
        return false;
    }
    const unsigned rest = length % 8U;
    if (rest == 0) {
        return true;
    }
    const auto mask = static_cast<unsigned>(0xFFU << (8U - rest)) & 0xFFU;
    return (std::to_integer<unsigned>(a[whole]) & mask) ==
           (std::to_integer<unsigned>(prefix[whole]) & mask);
}

[[nodiscard]] auto mac_at(std::span<const std::byte> frame, std::size_t at) -> MacAddress {
    MacAddress m{};
    std::copy_n(frame.begin() + static_cast<std::ptrdiff_t>(at), m.size(), m.begin());
    return m;
}

}  // namespace

auto storage_gateway_mac(const MacAddress& base) noexcept -> MacAddress {
    auto mac = base;
    mac[0] = std::byte{0x26};
    return mac;
}

StorageVmTarget::StorageVmTarget(const MacAddress& gateway, const MacAddress& storage_vm,
                                 AliasTable& aliases, Inject inject,
                                 std::function<Clock::time_point()> clock)
    : _gateway{gateway},
      _storage_vm{storage_vm},
      _aliases{&aliases},
      _inject{std::move(inject)},
      _clock{clock ? std::move(clock) : [] { return Clock::now(); }},
      _service{storage_service()} {}

auto StorageVmTarget::send(std::span<const std::byte> frame) -> bool {
    if (_function == nullptr || _function->deliver(frame) != RxResult::delivered) {
        ++_counters.not_ready;
        return false;
    }
    return true;
}

auto StorageVmTarget::deliver(geneve::NicId nic, std::span<const std::byte> ip_packet) -> void {
    const auto out = to_kernel(nic, ip_packet, *_aliases, _clock(), _service);
    if (!out) {
        ++_counters.dropped_out;
        return;
    }
    if (send(packet::build_ethernet(_storage_vm, _gateway, *out))) {
        ++_counters.to_storage_vm;
    }
}

auto StorageVmTarget::from_storage_vm(std::span<const std::byte> frame) -> bool {
    if (frame.size() < eth_size) {
        return false;
    }
    const auto type = packet::ethertype(frame);
    if (type == neighbor::ethertype_arp) {
        const auto arp = neighbor::parse_arp(frame);
        if (!arp || arp->op != neighbor::arp_op_request ||
            !in_prefix(arp->target_ip, alias4_prefix, alias4_length)) {
            return false;
        }
        if (send(neighbor::build_arp_reply(*arp, _gateway))) {
            ++_counters.neighbor_answers;
        }
        return true;
    }
    if (type == neighbor::ethertype_ipv6) {
        // A solicitation for an alias goes to its solicited-node group,
        // not the gateway MAC, so look before the destination check.
        if (const auto ns = neighbor::parse_neighbor_solicitation(frame);
            ns && in_prefix(ns->target_ip, alias6_prefix, alias6_length)) {
            if (!packet::is_unspecified(ns->source_ip) &&
                send(neighbor::build_neighbor_advertisement(*ns, _gateway))) {
                ++_counters.neighbor_answers;
            }
            return true;
        }
    }
    if (mac_at(frame, 0) != _gateway) {
        return false;
    }
    if (type != neighbor::ethertype_ipv4 && type != neighbor::ethertype_ipv6) {
        ++_counters.dropped_in;
        return true;
    }
    auto in = to_guest(frame.subspan(eth_size), *_aliases, _service);
    if (!in) {
        ++_counters.dropped_in;
        return true;
    }
    if (!_inject || !_inject(in->nic, in->packet)) {
        ++_counters.inject_refused;
        return true;
    }
    ++_counters.to_guest;
    return true;
}

}  // namespace ak::oar::net
