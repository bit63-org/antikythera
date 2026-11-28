// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Ingress policy for a receiving VTEP: decides whether a structurally valid
// Geneve packet is believable given the controller's mappings. VTEPs never
// learn addresses from traffic; every binding comes from the controller.
//
// Checks, in order (any failure drops the packet):
//   1. source NIC exists, is in the packet's VNI, and is owned by the VTEP
//      the packet came from (outer IPv6 source)         -- anti-spoofing
//   2. inner Ethernet source MAC == the source NIC's assigned MAC
//   3. destination is a NIC local to this VTEP in this VNI, or broadcast
//   4. unicast: inner destination MAC == destination NIC's MAC;
//      broadcast: inner destination MAC is a group address

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>

#include "oar/net/geneve.hpp"

namespace ak::oar::net {

using MacAddress = std::array<std::byte, 6>;
using Ipv6Address = std::array<std::byte, 16>;

struct NicBinding {
    std::uint32_t vni{0};
    MacAddress mac{};
    Ipv6Address owner_vtep{};
    // False when the mapping turns the NIC's source/destination check off
    // (MapUpdate v3 flag, oar-net Requirement 11.10).
    bool source_dest_check{true};
    // The NIC's subnet (MapUpdate v4); 0 when the mapping names none
    // (vpc-subnets-routing Requirement 2.6).
    std::uint64_t subnet_id{0};
    // True when the mapping enforces the NIC's security groups (MapUpdate
    // v4 flags bit 1, vpc-security-groups Requirement 6).
    bool security_groups_enforced{false};
};

// Read-only view of the controller-pushed mapping table.
class MappingView {
public:
    virtual ~MappingView() = default;
    [[nodiscard]] virtual auto lookup(geneve::NicId id) const -> std::optional<NicBinding> = 0;
    // True if the NIC is attached to a function on this VTEP.
    [[nodiscard]] virtual auto is_local(geneve::NicId id) const -> bool = 0;
    // The VNI's VPC gateway MAC, when this VTEP holds a VpcConfig for it:
    // a routed frame's inner source (vpc-subnets-routing Requirement 6.5).
    // The mapping alone knows none.
    [[nodiscard]] virtual auto gateway_mac(std::uint32_t /*vni*/) const
        -> std::optional<MacAddress> {
        return std::nullopt;
    }

protected:
    MappingView() = default;
    MappingView(const MappingView&) = default;
    auto operator=(const MappingView&) -> MappingView& = default;
    MappingView(MappingView&&) = default;
    auto operator=(MappingView&&) -> MappingView& = default;
};

enum class PolicyError : std::uint8_t {
    oam_not_data,  // OAM packets are handled by the VTEP, never delivered
    unknown_src,
    src_wrong_vni,
    src_wrong_vtep,
    src_mac_mismatch,  // neither the source NIC's MAC nor the VNI's gateway MAC
    unknown_dst,
    dst_not_local,
    dst_wrong_vni,
    dst_mac_mismatch,
    broadcast_not_group,  // broadcast NIC ID but unicast inner destination MAC
};

[[nodiscard]] auto to_string(PolicyError e) noexcept -> const char*;

// Returns the destination (a local NIC, or nic_broadcast) on success.
[[nodiscard]] auto check_ingress(const geneve::Packet& pkt, const Ipv6Address& outer_src,
                                 const MappingView& mappings)
    -> std::expected<geneve::NicId, PolicyError>;

}  // namespace ak::oar::net
