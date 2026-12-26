// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/vswitch.hpp"

#include "oar/net/vni_state.hpp"

#include <algorithm>
#include <cctype>
#include <functional>
#include <iterator>
#include <tuple>
#include <set>
#include <string_view>

#include "oar/net/dhcp4.hpp"
#include "oar/net/dhcp6.hpp"
#include "oar/net/siphash.hpp"
#include "proto/group_members.hpp"

namespace ak::oar::net {

namespace {

// Whole seconds on the steady clock, the flow table's time base.
auto seconds_since(std::chrono::steady_clock::time_point t) -> security::Seconds {
    return static_cast<security::Seconds>(
        std::chrono::duration_cast<std::chrono::seconds>(t.time_since_epoch()).count());
}

constexpr std::size_t dst_mac_offset = 0;
constexpr std::size_t src_mac_offset = 6;
constexpr std::byte group_bit{0x01};
constexpr std::byte ipv4_first_multicast{224};  // 224.0.0.0 and up: multicast, reserved, broadcast
constexpr std::byte ipv6_multicast_prefix{0xff};

constexpr std::uint64_t nano = 1'000'000'000;
constexpr std::byte ipv4_multicast_mac_0{0x01};
constexpr std::byte ipv4_multicast_mac_1{0x00};
constexpr std::byte ipv4_multicast_mac_2{0x5e};
constexpr std::byte ipv4_multicast_mac_3_reserved{0x80};
constexpr std::byte ipv6_multicast_mac_0{0x33};
constexpr std::byte ipv6_solicited_node_mac_2{0xff};

// Requirement 10.2: IPv4 multicast (01:00:5e, low half) and IPv6 multicast
// (33:33) other than solicited-node groups (33:33:ff), which belong to ND.
auto ip_multicast(const MacAddress& dst) noexcept -> bool {
    if (dst[0] == ipv4_multicast_mac_0 && dst[1] == ipv4_multicast_mac_1 &&
        dst[2] == ipv4_multicast_mac_2) {
        return (dst[3] & ipv4_multicast_mac_3_reserved) == std::byte{0};
    }
    return dst[0] == ipv6_multicast_mac_0 && dst[1] == ipv6_multicast_mac_0 &&
           dst[2] != ipv6_solicited_node_mac_2;
}

// A multicast policy's limits: all set, none above the bounds.
auto check_multicast(const GroupPolicy& policy) noexcept -> std::expected<void, GroupPolicyError> {
    if (policy.rate_frames == 0 || policy.burst_frames == 0 || policy.rate_bytes == 0 ||
        policy.burst_bytes == 0 || policy.max_remote_vteps == 0) {
        return std::unexpected(GroupPolicyError::missing_limit);
    }
    if (policy.rate_frames > group_rate_frames_max ||
        policy.burst_frames > group_burst_frames_max || policy.rate_bytes > group_rate_bytes_max ||
        policy.burst_bytes > group_burst_bytes_max ||
        policy.max_remote_vteps > group_max_remote_vteps_max ||
        policy.max_groups_per_nic > group_max_groups_per_nic_max) {
        return std::unexpected(GroupPolicyError::limit_too_large);
    }
    return {};
}

auto admits(const GroupPolicy& policy, const MacAddress& dst) noexcept -> bool {
    return policy.mode == GroupMode::multicast && ip_multicast(dst);
}

// Adds rate x elapsed to `tokens`, capped at burst (all scaled by `nano`).
// Elapsed is capped first, at the time a refill from empty takes, so the
// product cannot overflow: rate x cap <= burst x nano, which the policy
// bounds keep under 2^63.
auto refill(std::uint64_t tokens, std::uint64_t rate, std::uint64_t burst,
            std::uint64_t elapsed_ns) noexcept -> std::uint64_t {
    const std::uint64_t cap = burst * nano;
    const std::uint64_t full_ns = (cap + rate - 1) / rate;
    const std::uint64_t add = std::min(elapsed_ns, full_ns) * rate;
    return std::min(cap, tokens + add);
}

auto mac_at(std::span<const std::byte> frame, std::size_t offset) noexcept -> MacAddress {
    MacAddress mac{};
    std::copy_n(frame.begin() + static_cast<std::ptrdiff_t>(offset), mac.size(), mac.begin());
    return mac;
}

template<typename A> auto all_zero(const A& a) noexcept -> bool {
    return std::ranges::all_of(a, [](std::byte b) { return b == std::byte{0}; });
}

constexpr std::uint8_t icmp_redirect = 5;
constexpr std::uint8_t icmpv6_router_advertisement = 134;
constexpr std::uint8_t icmpv6_redirect = 137;
constexpr std::uint16_t dhcp4_server_port = 67;
constexpr std::uint16_t dhcp4_client_port = 68;
constexpr std::uint16_t dhcp6_server_port = 547;
constexpr std::size_t nd_target_offset = 8;  // in an NS or NA: type, code, checksum, flags

auto is_ipv6(const packet::ParsedPacket& p) noexcept -> bool {
    return p.family == packet::IpFamily::ipv6;
}

auto icmpv6_type(const packet::ParsedPacket& p) noexcept -> std::optional<std::uint8_t> {
    if (!is_ipv6(p) || p.protocol != packet::ipproto_icmpv6 || !p.l4) {
        return std::nullopt;
    }
    return p.l4->icmp_type;
}

auto udp_ports(const packet::ParsedPacket& p, std::uint16_t src, std::uint16_t dst) noexcept
    -> bool {
    return p.protocol == packet::ipproto_udp && p.l4 && p.l4->src_port == src &&
           p.l4->dst_port == dst;
}

// Requirement 11.7: messages only a router or an address server sends.
auto router_message(const packet::ParsedPacket& p) noexcept -> bool {
    if (!p.l4) {
        return false;
    }
    if (is_ipv6(p)) {
        const auto type = icmpv6_type(p);
        if (type == icmpv6_router_advertisement || type == icmpv6_redirect) {
            return true;
        }
        return p.protocol == packet::ipproto_udp && p.l4->src_port == dhcp6_server_port;
    }
    if (p.protocol == packet::ipproto_icmp && p.l4->icmp_type == icmp_redirect) {
        return true;
    }
    return p.protocol == packet::ipproto_udp && p.l4->src_port == dhcp4_server_port;
}

// Requirement 11.4: sources allowed only for traffic oar-net consumes. The
// responders that consume them come with the VPC gateway (tasks 17-18);
// until then these packets end at tx_drop_local_only unless the ND proxy
// answers them.
auto local_only_source(const packet::ParsedPacket& p) noexcept -> bool {
    if (is_ipv6(p)) {
        return packet::is_unspecified(p.src6) || packet::is_ipv6_link_local(p.src6);
    }
    // An IGMP report before the guest has an address comes from 0.0.0.0
    // (RFC 3376 4.2.13); snooping consumes it.
    return packet::is_unspecified(p.src4) &&
           (udp_ports(p, dhcp4_client_port, dhcp4_server_port) || p.protocol == igmp::ipproto_igmp);
}

auto ip_multicast_destination(const packet::ParsedPacket& p) noexcept -> bool {
    return is_ipv6(p) ? packet::is_ipv6_multicast(p.dst6) : packet::is_ipv4_multicast(p.dst4);
}

auto to_u32(const neighbor::Ipv4Address& a) noexcept -> std::uint32_t {
    std::uint32_t v = 0;
    for (const std::byte b : a) {
        v = (v << 8U) | std::to_integer<std::uint32_t>(b);
    }
    return v;
}

auto from_u32(std::uint32_t v) noexcept -> neighbor::Ipv4Address {
    neighbor::Ipv4Address a{};
    for (std::size_t i = a.size(); i-- > 0;) {
        a.at(i) = static_cast<std::byte>(v & 0xFFU);
        v >>= 8U;
    }
    return a;
}

auto prefix_mask(std::uint8_t length) noexcept -> std::uint32_t {
    return length == 0 ? 0 : ~std::uint32_t{0} << (32U - length);
}

constexpr neighbor::Ipv4Address ipv4_broadcast{std::byte{255}, std::byte{255}, std::byte{255},
                                               std::byte{255}};
constexpr std::size_t max_label_size = 63;
constexpr std::size_t ipv6_interface_id_offset = 8;
constexpr std::byte mac_local_bit{0x02};

// RFC 1035 preferred name syntax (letters, digits, hyphens; labels of 1-63
// bytes not starting or ending with a hyphen), as DHCP option 15 carries it.
auto valid_domain(const std::string& name) -> bool {
    if (name.empty()) {
        return true;
    }
    if (name.size() > max_domain_size) {
        return false;
    }
    std::size_t start = 0;
    while (start <= name.size()) {
        const std::size_t dot = std::min(name.find('.', start), name.size());
        const std::string_view label{name.data() + start, dot - start};
        if (label.empty() || label.size() > max_label_size || label.front() == '-' ||
            label.back() == '-') {
            return false;
        }
        for (const char c : label) {
            if (std::isalnum(static_cast<unsigned char>(c)) == 0 && c != '-') {
                return false;
            }
        }
        start = dot + 1;
    }
    return true;
}

auto valid_dns4(const neighbor::Ipv4Address& a) noexcept -> bool {
    return !all_zero(a) && !packet::is_ipv4_multicast(a) && a != ipv4_broadcast;
}

auto valid_dns6(const Ipv6Address& a) noexcept -> bool {
    return !packet::is_unspecified(a) && !packet::is_ipv6_multicast(a);
}

// No bit set past `length` in `prefix` (whose first `bytes` bytes are the
// address; the rest must be zero too).
auto host_bits_clear(const Ipv6Address& prefix, std::size_t length) noexcept -> bool {
    constexpr std::size_t byte_bits = 8;
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        const auto b = std::to_integer<unsigned>(prefix.at(i));
        const std::size_t first = i * byte_bits;
        const unsigned keep = first >= length ? 0U
                              : first + byte_bits <= length
                                  ? 0xFFU
                                  : (0xFFU << (byte_bits - (length - first))) & 0xFFU;
        if ((b & ~keep) != 0) {
            return false;
        }
    }
    return true;
}

auto valid_route(const VpcRoute& r) noexcept -> bool {
    constexpr std::size_t ipv4_bits = 32;
    constexpr std::size_t ipv6_bits = 128;
    const bool target_ok =
        r.local ? r.target == geneve::nic_invalid
                : r.target != geneve::nic_invalid && r.target != geneve::nic_broadcast;
    if (!target_ok) {
        return false;
    }
    return r.length <= (r.ipv6 ? ipv6_bits : ipv4_bits) && host_bits_clear(r.prefix, r.length);
}

// Whether the first `length` bits of `a` equal `prefix`'s.
auto matches(std::span<const std::byte> a, const Ipv6Address& prefix, std::size_t length) noexcept
    -> bool {
    constexpr std::size_t byte_bits = 8;
    for (std::size_t i = 0; i * byte_bits < length; ++i) {
        const std::size_t bits = std::min(byte_bits, length - (i * byte_bits));
        const unsigned mask = (0xFFU << (byte_bits - bits)) & 0xFFU;
        if (((std::to_integer<unsigned>(a[i]) ^ std::to_integer<unsigned>(prefix.at(i))) & mask) !=
            0) {
            return false;
        }
    }
    return true;
}

auto valid_ipv4_prefix(const Ipv4Prefix& p) noexcept -> bool {
    return p.length >= min_ipv4_prefix && p.length <= max_ipv4_prefix &&
           (to_u32(p.address) & ~prefix_mask(p.length)) == 0;
}

auto overlap(const Ipv4Prefix& a, const Ipv4Prefix& b) noexcept -> bool {
    const std::uint32_t mask = prefix_mask(std::min(a.length, b.length));
    return (to_u32(a.address) & mask) == (to_u32(b.address) & mask);
}

// A global or unique-local IPv6 prefix of `length` bits, no host bits.
auto valid_ipv6_prefix(const Ipv6Address& p, std::size_t length) noexcept -> bool {
    return host_bits_clear(p, length) && !packet::is_unspecified(p) &&
           !packet::is_ipv6_multicast(p) && !packet::is_ipv6_link_local(p);
}

auto validate_blocks(const VpcConfig& c) -> std::expected<void, VpcConfigError> {
    if (c.ipv4_blocks.empty() || c.ipv4_blocks.size() > max_vpc_ipv4_blocks) {
        return std::unexpected(VpcConfigError::bad_ipv4_prefix);
    }
    for (auto it = c.ipv4_blocks.begin(); it != c.ipv4_blocks.end(); ++it) {
        if (!valid_ipv4_prefix(*it) || std::any_of(c.ipv4_blocks.begin(), it, [&](const auto& b) {
                return overlap(b, *it);
            })) {
            return std::unexpected(VpcConfigError::bad_ipv4_prefix);
        }
    }
    if (c.ipv6_block && !valid_ipv6_prefix(*c.ipv6_block, ipv6_block_length)) {
        return std::unexpected(VpcConfigError::bad_ipv6_prefix);
    }
    return {};
}

auto validate_subnets(const VpcConfig& c) -> std::expected<void, VpcConfigError> {
    constexpr std::size_t ipv6_subnet_length = 64;
    if (c.subnets.empty() || c.subnets.size() > max_vpc_subnets) {
        return std::unexpected(VpcConfigError::bad_subnet);
    }
    for (auto it = c.subnets.begin(); it != c.subnets.end(); ++it) {
        const VpcSubnet& s = *it;
        const bool ordered = it == c.subnets.begin() || std::prev(it)->id < s.id;
        if (s.id == 0 || !ordered || !valid_ipv4_prefix(s.ipv4) ||
            std::ranges::none_of(c.ipv4_blocks,
                                 [&](const Ipv4Prefix& b) {
                                     return b.length <= s.ipv4.length && overlap(b, s.ipv4);
                                 }) ||
            std::any_of(c.subnets.begin(), it,
                        [&](const VpcSubnet& o) { return overlap(o.ipv4, s.ipv4); })) {
            return std::unexpected(VpcConfigError::bad_subnet);
        }
        const std::uint32_t host_mask = ~prefix_mask(s.ipv4.length);
        const std::uint32_t host = to_u32(s.gateway) & host_mask;
        if (!in_prefix(s.ipv4, s.gateway) || host == 0 || host == host_mask) {
            return std::unexpected(VpcConfigError::bad_ipv4_gateway);
        }
        if (s.ipv6_prefix &&
            (!c.ipv6_block || !valid_ipv6_prefix(*s.ipv6_prefix, ipv6_subnet_length) ||
             !matches(*s.ipv6_prefix, *c.ipv6_block, ipv6_block_length) ||
             std::any_of(c.subnets.begin(), it,
                         [&](const VpcSubnet& o) { return o.ipv6_prefix == s.ipv6_prefix; }))) {
            return std::unexpected(VpcConfigError::bad_ipv6_prefix);
        }
    }
    return {};
}

// A NAT gateway's own fields (Requirement 5.1): a listed subnet, 1..8
// unicast addresses inside it, none twice, and at most 16 owned blocks,
// strictly ascending, each naming a listed address and a block 0..62.
// Other gateways carry none of them.
auto nat_gateway_ok(const VpcConfig& c, const VpcGateway& g) -> bool {
    if (g.kind != GatewayKind::nat) {
        return g.subnet_id == 0 && g.addresses.empty() && g.blocks.empty();
    }
    const VpcSubnet* const subnet = find_subnet(c, g.subnet_id);
    if (subnet == nullptr || g.addresses.empty() || g.addresses.size() > nat::max_addresses ||
        g.blocks.size() > nat::max_blocks) {
        return false;
    }
    for (auto a = g.addresses.begin(); a != g.addresses.end(); ++a) {
        if (!in_prefix(subnet->ipv4, *a) || std::find(g.addresses.begin(), a, *a) != a) {
            return false;
        }
    }
    for (auto b = g.blocks.begin(); b != g.blocks.end(); ++b) {
        if (b->address_index >= g.addresses.size() || b->block > nat::max_block ||
            (b != g.blocks.begin() && !(*std::prev(b) < *b))) {
            return false;
        }
    }
    return true;
}

// Gateways (vpc-internet-gateways Requirements 3.1 and 5.1): valid IDs,
// strictly ascending, at most one igw and one eigw, at most 16 NAT
// gateways, each well formed.
auto validate_gateways(const VpcConfig& c) -> std::expected<void, VpcConfigError> {
    std::size_t nats = 0;
    for (auto it = c.gateways.begin(); it != c.gateways.end(); ++it) {
        const geneve::NicId id{it->id};
        const bool ordered = it == c.gateways.begin() || std::prev(it)->id < it->id;
        const bool unique = it->kind == GatewayKind::nat ||
                            std::none_of(c.gateways.begin(), it,
                                         [&](const VpcGateway& g) { return g.kind == it->kind; });
        if (it->kind == GatewayKind::nat) {
            ++nats;
        }
        if (id == geneve::nic_invalid || id == geneve::nic_broadcast || !ordered || !unique ||
            it->kind == GatewayKind::none || nats > max_vpc_nat_gateways ||
            !nat_gateway_ok(c, *it)) {
            return std::unexpected(VpcConfigError::bad_gateway);
        }
    }
    return {};
}

// A gateway route names a gateway the config lists, of the route's kind;
// eigw carries IPv6 only (Requirement 3.2). Other routes pass.
auto gateway_route_ok(const VpcConfig& c, const VpcRoute& r) -> bool {
    if (r.gateway == GatewayKind::none) {
        return true;
    }
    const VpcGateway* const g = c.gateway(r.target.value);
    return !r.local && g != nullptr && g->kind == r.gateway &&
           (r.gateway != GatewayKind::eigw || r.ipv6) && (r.gateway != GatewayKind::nat || !r.ipv6);
}

auto validate_tables(const VpcConfig& c) -> std::expected<void, VpcConfigError> {
    if (c.tables.empty() || c.tables.size() > max_vpc_tables ||
        std::ranges::count_if(c.tables, &VpcRouteTable::main) != 1 ||
        std::ranges::adjacent_find(c.tables, std::ranges::greater_equal{}, &VpcRouteTable::table) !=
            c.tables.end()) {
        return std::unexpected(VpcConfigError::bad_table);
    }
    std::size_t total = 0;
    for (const VpcRouteTable& t : c.tables) {
        total += t.routes.size();
        if (total > max_vpc_routes ||
            static_cast<std::size_t>(std::ranges::count_if(
                t.routes, [](const VpcRoute& r) { return !r.local; })) > max_vpc_nic_routes) {
            return std::unexpected(VpcConfigError::too_many_routes);
        }
        for (auto it = t.routes.begin(); it != t.routes.end(); ++it) {
            const bool twice = std::any_of(t.routes.begin(), it, [&](const VpcRoute& r) {
                return r.ipv6 == it->ipv6 && r.length == it->length && r.prefix == it->prefix;
            });
            if (!valid_route(*it) || twice || !gateway_route_ok(c, *it)) {
                return std::unexpected(VpcConfigError::bad_route);
            }
        }
    }
    for (const VpcSubnet& s : c.subnets) {
        if (!std::ranges::binary_search(c.tables, s.table, {}, &VpcRouteTable::table)) {
            return std::unexpected(VpcConfigError::bad_subnet);
        }
    }
    return {};
}

auto validate(const VpcConfig& c) -> std::expected<void, VpcConfigError> {
    const MacAddress& m = c.gateway_mac;
    if (all_zero(m) || (m[0] & group_bit) == group_bit || (m[0] & mac_local_bit) != mac_local_bit) {
        return std::unexpected(VpcConfigError::bad_gateway_mac);
    }
    if (auto ok = validate_blocks(c); !ok) {
        return ok;
    }
    if (auto ok = validate_subnets(c); !ok) {
        return ok;
    }
    if (c.dns4.size() > max_dns_servers || c.dns6.size() > max_dns_servers) {
        return std::unexpected(VpcConfigError::too_many_dns);
    }
    if (!std::ranges::all_of(c.dns4, valid_dns4) || !std::ranges::all_of(c.dns6, valid_dns6)) {
        return std::unexpected(VpcConfigError::bad_dns);
    }
    if (!valid_domain(c.domain)) {
        return std::unexpected(VpcConfigError::bad_domain);
    }
    if (c.lease_seconds < min_lease_seconds || c.lease_seconds > max_lease_seconds) {
        return std::unexpected(VpcConfigError::bad_lease);
    }
    if (auto ok = validate_gateways(c); !ok) {
        return ok;
    }
    return validate_tables(c);
}

// A DHCPv4 client message for this VNI's server (Requirement 12.3): UDP
// 68 -> 67, unfragmented, from 0.0.0.0 or to the broadcast address or the
// gateway. A client talking to some other host's port 67 is forwarded.
auto dhcp4_client_message(const packet::ParsedPacket& p, const VpcSubnet* subnet) noexcept -> bool {
    if (is_ipv6(p) || p.fragment || !udp_ports(p, dhcp4_client_port, dhcp4_server_port)) {
        return false;
    }
    return packet::is_unspecified(p.src4) || p.dst4 == ipv4_broadcast ||
           (subnet != nullptr && p.dst4 == subnet->gateway);
}

constexpr Ipv6Address all_nodes{std::byte{0xff}, std::byte{0x02}, std::byte{0}, std::byte{0},
                                std::byte{0},    std::byte{0},    std::byte{0}, std::byte{0},
                                std::byte{0},    std::byte{0},    std::byte{0}, std::byte{0},
                                std::byte{0},    std::byte{0},    std::byte{0}, std::byte{1}};

// A DHCPv6 client message for this VNI's server (Requirement 12.5): UDP
// 546 -> 547, unfragmented, to All_DHCP_Relay_Agents_and_Servers or the
// gateway's link-local address.
auto dhcp6_client_message(const packet::ParsedPacket& p, const VpcConfig* cfg) -> bool {
    if (!is_ipv6(p) || p.fragment || !udp_ports(p, dhcp6::client_port, dhcp6::server_port)) {
        return false;
    }
    return p.dst6 == dhcp6::all_servers ||
           (cfg != nullptr && p.dst6 == gateway_link_local(cfg->gateway_mac));
}

auto metadata_destination(const packet::ParsedPacket& p) noexcept -> bool {
    return is_ipv6(p) ? p.dst6 == metadata_ipv6 : p.dst4 == metadata_ipv4;
}

auto storage_destination(const packet::ParsedPacket& p) noexcept -> bool {
    return is_ipv6(p) ? p.dst6 == storage_target_ipv6 : p.dst4 == storage_target_ipv4;
}

// Lowers a routed packet's TTL or hop limit by one in `out`, a copy of the
// frame `p` was parsed from (RFC 1624 incremental checksum update).
auto lower_ttl(std::span<std::byte> out, std::span<const std::byte> frame,
               const packet::ParsedPacket& p) -> void {
    constexpr std::size_t ipv4_ttl_offset = 8;
    constexpr std::size_t ipv4_checksum_offset = 10;
    constexpr std::size_t ipv6_hop_limit_offset = 7;
    const auto ip_at = static_cast<std::size_t>(p.ip.data() - frame.data());
    if (is_ipv6(p)) {
        out[ip_at + ipv6_hop_limit_offset] = std::byte(p.hop_limit - 1);
        return;
    }
    // TTL is the high byte of its 16-bit word.
    out[ip_at + ipv4_ttl_offset] = std::byte(p.hop_limit - 1);
    const std::size_t c = ip_at + ipv4_checksum_offset;
    std::uint32_t sum =
        (std::to_integer<std::uint32_t>(out[c]) << 8U) | std::to_integer<std::uint32_t>(out[c + 1]);
    sum = (~sum & 0xFFFFU) + (~0x0100U & 0xFFFFU);  // HC' = ~(~HC + ~m + m'), m - m' = 0x0100
    sum = (sum & 0xFFFFU) + (sum >> 16U);
    sum = (sum & 0xFFFFU) + (sum >> 16U);
    const auto updated = static_cast<std::uint16_t>(~sum);
    out[c] = std::byte(updated >> 8U);
    out[c + 1] = std::byte(updated & 0xFFU);
}

// Whether a packet's source lies inside one of the VPC's blocks: an edge
// must never pose as a NIC of the VPC (vpc-internet-gateways Requirement
// 3.5).
auto source_inside(const VpcConfig& c, const packet::ParsedPacket& p) -> bool {
    if (is_ipv6(p)) {
        return c.ipv6_block && matches(p.src6, *c.ipv6_block, ipv6_block_length);
    }
    return std::ranges::any_of(c.ipv4_blocks,
                               [&](const Ipv4Prefix& b) { return in_prefix(b, p.src4); });
}

// A source no internet host can have: unspecified, multicast, link-local,
// loopback or limited broadcast. The edge drops these too.
auto bogus_source(const packet::ParsedPacket& p) -> bool {
    constexpr std::byte loopback4{127};
    if (is_ipv6(p)) {
        Ipv6Address loopback6{};
        loopback6.back() = std::byte{1};
        return packet::is_unspecified(p.src6) || packet::is_ipv6_multicast(p.src6) ||
               packet::is_ipv6_link_local(p.src6) || p.src6 == loopback6;
    }
    return p.src4[0] == std::byte{0} || p.src4[0] == loopback4 ||
           packet::is_ipv4_multicast(p.src4) || p.src4 == ipv4_broadcast;
}

// Not secret: the rendezvous choice only spreads load, and every edge
// takes any flow (vpc-internet-gateways Requirement 1.1).
constexpr SipKey edge_hash_key{0x6564'6765'2d72'656eULL, 0x6465'7a76'6f75'7321ULL};

// The mapping as check_ingress sees it on receive: the snapshot, plus the
// VNI's gateway MAC when this VTEP holds a config for it, so a routed
// frame's source passes (vpc-subnets-routing design "Receive").
class GatewayView final : public MappingView {
public:
    GatewayView(const MappingSnapshot& snap, std::uint32_t vni, const VpcConfig* cfg)
        : _snap{&snap}, _vni{vni}, _cfg{cfg} {}

    [[nodiscard]] auto lookup(geneve::NicId id) const -> std::optional<NicBinding> override {
        return _snap->lookup(id);
    }
    [[nodiscard]] auto is_local(geneve::NicId id) const -> bool override {
        return _snap->is_local(id);
    }
    [[nodiscard]] auto gateway_mac(std::uint32_t vni) const -> std::optional<MacAddress> override {
        if (_cfg == nullptr || vni != _vni) {
            return std::nullopt;
        }
        return _cfg->gateway_mac;
    }

private:
    const MappingSnapshot* _snap;
    std::uint32_t _vni;
    const VpcConfig* _cfg;
};

auto valid_nic(geneve::NicId id) noexcept -> bool {
    return id != geneve::nic_invalid && id != geneve::nic_broadcast;
}

// The NIC registered for `ip`, if it is still mapped in `vni`.
auto resolve(const MappingSnapshot& snap, std::uint32_t vni, std::optional<geneve::NicId> owner)
    -> std::optional<std::pair<geneve::NicId, NicBinding>> {
    if (!owner) {
        return std::nullopt;
    }
    const auto binding = snap.lookup(*owner);
    if (!binding || binding->vni != vni) {
        return std::nullopt;
    }
    return std::pair{*owner, *binding};
}

template<typename List, typename Valid>
auto check_neighbors(const List& list, Valid valid) -> std::expected<void, NeighborError> {
    std::set<decltype(list.front().ip)> seen;
    for (const auto& n : list) {
        if (!valid_nic(n.nic)) {
            return std::unexpected(NeighborError::invalid_nic_id);
        }
        if (!valid(n.ip)) {
            return std::unexpected(NeighborError::invalid_address);
        }
        if (!seen.insert(n.ip).second) {
            return std::unexpected(NeighborError::duplicate_address);
        }
    }
    return {};
}

}  // namespace

auto in_prefix(const Ipv4Prefix& prefix, const neighbor::Ipv4Address& address) noexcept -> bool {
    return (to_u32(address) & prefix_mask(prefix.length)) == to_u32(prefix.address);
}

auto in_prefix64(const Ipv6Address& prefix, const Ipv6Address& address) noexcept -> bool {
    return std::equal(prefix.begin(), prefix.begin() + ipv6_interface_id_offset, address.begin());
}

auto find_subnet(const VpcConfig& config, std::uint64_t id) noexcept -> const VpcSubnet* {
    const auto it = std::ranges::lower_bound(config.subnets, id, {}, &VpcSubnet::id);
    return it != config.subnets.end() && it->id == id && id != 0 ? &*it : nullptr;
}

auto VpcConfig::gateway(std::uint64_t id) const noexcept -> const VpcGateway* {
    const auto it = std::ranges::find(gateways, id, &VpcGateway::id);
    return it != gateways.end() ? &*it : nullptr;
}

auto to_string(NeighborError e) noexcept -> const char* {
    switch (e) {
        case NeighborError::vni_out_of_range:
            return "vni_out_of_range";
        case NeighborError::invalid_nic_id:
            return "invalid_nic_id";
        case NeighborError::invalid_address:
            return "invalid_address";
        case NeighborError::duplicate_address:
            return "duplicate_address";
    }
    return "unknown";
}

auto to_string(AttachError e) noexcept -> const char* {
    switch (e) {
        case AttachError::invalid_nic_id:
            return "invalid_nic_id";
        case AttachError::already_attached:
            return "already_attached";
    }
    return "unknown";
}

auto to_string(GroupPolicyError e) noexcept -> const char* {
    switch (e) {
        case GroupPolicyError::vni_out_of_range:
            return "vni_out_of_range";
        case GroupPolicyError::unknown_mode:
            return "unknown_mode";
        case GroupPolicyError::missing_limit:
            return "missing_limit";
        case GroupPolicyError::limit_too_large:
            return "limit_too_large";
        case GroupPolicyError::bad_subnet:
            return "bad_subnet";
        case GroupPolicyError::nonzero_limits:
            return "nonzero_limits";
    }
    return "unknown";
}

auto to_string(GroupMembersError e) noexcept -> const char* {
    switch (e) {
        case GroupMembersError::vni_out_of_range:
            return "vni_out_of_range";
        case GroupMembersError::too_many_groups:
            return "too_many_groups";
        case GroupMembersError::bad_group:
            return "bad_group";
        case GroupMembersError::bad_vteps:
            return "bad_vteps";
    }
    return "unknown";
}

auto to_string(VpcConfigError e) noexcept -> const char* {
    switch (e) {
        case VpcConfigError::vni_out_of_range:
            return "vni_out_of_range";
        case VpcConfigError::bad_gateway_mac:
            return "bad_gateway_mac";
        case VpcConfigError::bad_ipv4_prefix:
            return "bad_ipv4_prefix";
        case VpcConfigError::bad_ipv4_gateway:
            return "bad_ipv4_gateway";
        case VpcConfigError::bad_ipv6_prefix:
            return "bad_ipv6_prefix";
        case VpcConfigError::too_many_dns:
            return "too_many_dns";
        case VpcConfigError::bad_dns:
            return "bad_dns";
        case VpcConfigError::bad_domain:
            return "bad_domain";
        case VpcConfigError::bad_lease:
            return "bad_lease";
        case VpcConfigError::too_many_routes:
            return "too_many_routes";
        case VpcConfigError::bad_route:
            return "bad_route";
        case VpcConfigError::bad_gateway:
            return "bad_gateway";
        case VpcConfigError::bad_subnet:
            return "bad_subnet";
        case VpcConfigError::bad_table:
            return "bad_table";
    }
    return "unknown";
}

auto gateway_link_local(const MacAddress& gateway_mac) noexcept -> Ipv6Address {
    Ipv6Address a{};
    a[0] = std::byte{0xfe};
    a[1] = std::byte{0x80};
    a[8] = gateway_mac[0] ^ mac_local_bit;  // RFC 4291: the universal/local bit, inverted
    a[9] = gateway_mac[1];
    a[10] = gateway_mac[2];
    a[11] = std::byte{0xff};
    a[12] = std::byte{0xfe};
    a[13] = gateway_mac[3];
    a[14] = gateway_mac[4];
    a[15] = gateway_mac[5];
    return a;
}

auto check_vpc_config(const VpcConfig& config) -> std::expected<void, VpcConfigError> {
    return validate(config);
}

auto VSwitch::set_vpc_config(std::uint32_t vni, const VpcConfig& config)
    -> std::expected<void, VpcConfigError> {
    if (vni == 0 || vni > geneve::vni_max) {
        return std::unexpected(VpcConfigError::vni_out_of_range);
    }
    if (auto ok = validate(config); !ok) {
        return ok;
    }
    // validate() refused duplicate prefixes, so every insert succeeds.
    VpcState state{.config = config, .tables = {}};
    state.tables.reserve(config.tables.size());
    for (const VpcRouteTable& t : config.tables) {
        CompiledTable& compiled = state.tables.emplace_back();
        compiled.table = t.table;
        for (const VpcRoute& r : t.routes) {
            const RouteTrie::Target target{.local = r.local, .nic = r.target, .gateway = r.gateway};
            static_cast<void>(r.ipv6 ? compiled.ipv6.insert(r.prefix, r.length, target)
                                     : compiled.ipv4.insert(r.prefix, r.length, target));
        }
    }
    _vpc_configs.insert_or_assign(vni, std::move(state));
    push_nat(vni, &_vpc_configs.at(vni).config);
    return {};
}

auto VSwitch::clear_vpc_config(std::uint32_t vni) -> void {
    _vpc_configs.erase(vni);
    push_nat(vni, nullptr);
}

auto VSwitch::push_nat(std::uint32_t vni, const VpcConfig* config) -> void {
    std::vector<nat::NatGateway> gateways;
    if (config != nullptr) {
        for (const VpcGateway& g : config->gateways) {
            if (g.kind == GatewayKind::nat) {
                gateways.push_back({.id = g.id, .addresses = g.addresses, .blocks = g.blocks});
            }
        }
    }
    if (gateways.empty() && !_nat) {
        return;
    }
    if (!_nat) {
        const SipKey seed = security::random_sip_key();
        _nat = std::make_unique<nat::NatEngine>(engine(), seed[0] ^ seed[1]);
    }
    _nat->set_gateways(vni, gateways);
}

auto VSwitch::nat_usage() -> std::vector<nat::NatUsage> {
    return _nat ? _nat->usage() : std::vector<nat::NatUsage>{};
}

auto VSwitch::vpc_config(std::uint32_t vni) const -> const VpcConfig* {
    const VpcState* const state = vpc_state(vni);
    return state == nullptr ? nullptr : &state->config;
}

auto VSwitch::vpc_state(std::uint32_t vni) const -> const VpcState* {
    const auto it = _vpc_configs.find(vni);
    return it == _vpc_configs.end() ? nullptr : &it->second;
}

auto VSwitch::nic_addresses(std::uint32_t vni, geneve::NicId nic) const
    -> std::pair<std::vector<neighbor::Ipv4Address>, std::vector<Ipv6Address>> {
    std::pair<std::vector<neighbor::Ipv4Address>, std::vector<Ipv6Address>> out;
    if (const auto stream = stream_state(vni); stream) {
        if (const NicAddresses* const a = stream->addresses(nic.value); a != nullptr) {
            for (const auto& ip : a->ipv4) {
                if (owner4(vni, ip) == nic) {
                    out.first.push_back(ip);
                }
            }
            for (const auto& ip : a->ipv6) {
                if (owner6(vni, ip) == nic) {
                    out.second.push_back(ip);
                }
            }
        }
        return out;
    }
    const VpcNeighbors* const table = neighbors(vni);
    if (table == nullptr) {
        return out;
    }
    for (const auto& [ip, owner] : table->ipv4) {
        if (owner == nic) {
            out.first.push_back(ip);
        }
    }
    for (const auto& [ip, owner] : table->ipv6) {
        if (owner == nic) {
            out.second.push_back(ip);
        }
    }
    return out;
}

auto VSwitch::dhcp4_address(std::uint32_t vni, geneve::NicId nic, const Ipv4Prefix& prefix) const
    -> std::optional<neighbor::Ipv4Address> {
    if (stream_state(vni)) {
        // nic_addresses() is ascending, so the first match is the lowest.
        for (const auto& ip : nic_addresses(vni, nic).first) {
            if (in_prefix(prefix, ip)) {
                return ip;
            }
        }
        return std::nullopt;
    }
    const VpcNeighbors* const table = neighbors(vni);
    if (table == nullptr) {
        return std::nullopt;
    }
    // The map is ordered by address, so the first match is the lowest.
    for (const auto& [ip, owner] : table->ipv4) {
        if (owner == nic && in_prefix(prefix, ip)) {
            return ip;
        }
    }
    return std::nullopt;
}

auto VSwitch::handle_gateway_arp(geneve::NicId src, const NicBinding& binding,
                                 const neighbor::ArpPacket& arp, const MacAddress& dst_mac)
    -> bool {
    const VpcConfig* const cfg = vpc_config(binding.vni);
    if (cfg == nullptr || arp.op != neighbor::arp_op_request) {
        return false;
    }
    const bool to_gateway = (dst_mac[0] & group_bit) == group_bit || dst_mac == cfg->gateway_mac;
    if (!to_gateway) {
        return false;
    }
    // transmit() already dropped a NIC without a subnet in this VPC.
    const VpcSubnet* const subnet = find_subnet(*cfg, binding.subnet_id);
    // The storage target answers only a NIC that may reach it.
    const bool storage = arp.target_ip == storage_target_ipv4 && storage_access(src).any();
    if (arp.target_ip != metadata_ipv4 && !storage &&
        (subnet == nullptr || arp.target_ip != subnet->gateway)) {
        // Another subnet's gateway is not on this NIC's link (Requirement 3).
        if (std::ranges::any_of(cfg->subnets,
                                [&](const VpcSubnet& o) { return o.gateway == arp.target_ip; })) {
            ++_counters.tx_drop_arp_other_subnet;
            return true;
        }
        return false;
    }
    if (deliver(src, neighbor::build_arp_reply(arp, cfg->gateway_mac))) {
        ++_counters.arp_replies;
    }
    return true;
}

auto VSwitch::handle_gateway_nd(geneve::NicId src, const NicBinding& binding,
                                std::span<const std::byte> frame, const MacAddress& dst_mac)
    -> bool {
    const VpcConfig* const cfg = vpc_config(binding.vni);
    const VpcSubnet* const subnet = subnet_of(binding);
    if (cfg == nullptr || subnet == nullptr || !subnet->ipv6_prefix) {
        return false;
    }
    const bool to_gateway = (dst_mac[0] & group_bit) == group_bit || dst_mac == cfg->gateway_mac;
    if (!to_gateway) {
        return false;
    }
    const auto ns = neighbor::parse_neighbor_solicitation(frame);
    if (!ns || all_zero(ns->source_ip)) {
        return false;  // the proxy path counts spoofing; DAD is never answered
    }
    const bool storage = ns->target_ip == storage_target_ipv6 && storage_access(src).any();
    if (ns->target_ip != gateway_link_local(cfg->gateway_mac) && ns->target_ip != metadata_ipv6 &&
        !storage) {
        return false;
    }
    // The gateway's own address is a router's; the service addresses are not.
    const bool router = ns->target_ip == gateway_link_local(cfg->gateway_mac);
    if (deliver(src, neighbor::build_neighbor_advertisement(*ns, cfg->gateway_mac, router))) {
        ++_counters.nd_replies;
    }
    return true;
}

auto VSwitch::handle_dhcp4(geneve::NicId src, const NicBinding& binding,
                           const packet::ParsedPacket& p) -> bool {
    const VpcConfig* const cfg = vpc_config(binding.vni);
    if (cfg == nullptr) {
        ++_counters.dhcp4_no_config;
        return true;
    }
    const VpcSubnet* const subnet = find_subnet(*cfg, binding.subnet_id);
    if (subnet == nullptr) {
        ++_counters.dhcp4_no_address;  // unreachable: transmit() drops NICs without a subnet
        return true;
    }
    const auto msg = dhcp4::parse(p.payload);
    if (!msg || msg->chaddr != binding.mac) {
        ++_counters.dhcp4_bad;
        return true;
    }
    if (msg->type == dhcp4::MessageType::release || msg->type == dhcp4::MessageType::decline ||
        (msg->server_id && *msg->server_id != subnet->gateway)) {
        ++_counters.dhcp4_ignored;
        return true;
    }
    const auto mtu_it = _mtus.find(src);
    dhcp4::Reply reply{
        .type = dhcp4::MessageType::ack,
        .yiaddr = {},
        .server = subnet->gateway,
        .subnet_mask = from_u32(prefix_mask(subnet->ipv4.length)),
        .router = subnet->gateway,
        .dns = cfg->dns4,
        .domain = cfg->domain,
        .mtu = mtu_it == _mtus.end() ? std::uint16_t{0} : mtu_it->second,
        .lease_seconds = cfg->lease_seconds,
    };
    if (msg->type == dhcp4::MessageType::inform) {
        reply.lease_seconds = 0;  // RFC 2131 3.4: no lease, no yiaddr
    } else {
        const auto address = dhcp4_address(binding.vni, src, subnet->ipv4);
        if (!address) {
            ++_counters.dhcp4_no_address;
            return true;
        }
        if (msg->type == dhcp4::MessageType::discover) {
            reply.type = dhcp4::MessageType::offer;
            reply.yiaddr = *address;
        } else if (msg->requested_ip.value_or(msg->ciaddr) == *address) {  // request
            reply.yiaddr = *address;
        } else {
            reply.type = dhcp4::MessageType::nak;
        }
    }
    // RFC 2131 4.1: a NAK is broadcast; otherwise unicast to ciaddr if the
    // client has one, broadcast if it asked, else to the offered address.
    // The Ethernet destination is always the NIC, and only it gets a copy.
    const bool unicast_ciaddr = reply.type != dhcp4::MessageType::nak && !all_zero(msg->ciaddr);
    const bool broadcast =
        reply.type == dhcp4::MessageType::nak ||
        (!unicast_ciaddr && ((msg->flags & dhcp4::flag_broadcast) != 0 || all_zero(reply.yiaddr)));
    const neighbor::Ipv4Address dst = broadcast        ? ipv4_broadcast
                                      : unicast_ciaddr ? msg->ciaddr
                                                       : reply.yiaddr;
    const auto payload = dhcp4::build_reply(*msg, reply);
    const auto frame = packet::build_ipv4_udp(binding.mac, cfg->gateway_mac, subnet->gateway, dst,
                                              dhcp4::server_port, dhcp4::client_port, payload);
    if (deliver(src, frame)) {
        ++_counters.dhcp4_replies;
    }
    return true;
}

auto VSwitch::send_ra(geneve::NicId nic, const NicBinding& binding, const VpcConfig& cfg,
                      const Ipv6Address& prefix, const Ipv6Address& dst) -> void {
    const auto mtu_it = _mtus.find(nic);
    const auto body = dhcp6::build_router_advertisement_body({
        .gateway_mac = cfg.gateway_mac,
        .prefix = prefix,
        .mtu = mtu_it == _mtus.end() ? std::uint16_t{0} : mtu_it->second,
        .dns = cfg.dns6,
        .router_lifetime = ra_router_lifetime_seconds,
        .dns_lifetime = static_cast<std::uint32_t>(3 * ra_interval.count()),
    });
    const auto frame =
        packet::build_icmpv6(binding.mac, cfg.gateway_mac, gateway_link_local(cfg.gateway_mac), dst,
                             dhcp6::icmpv6_router_advertisement, 0, body, neighbor::nd_hop_limit);
    if (deliver(nic, frame)) {
        ++_counters.ra_sent;
    }
}

auto VSwitch::handle_rs(geneve::NicId src, const NicBinding& binding, const packet::ParsedPacket& p)
    -> void {
    const VpcConfig* const cfg = vpc_config(binding.vni);
    const VpcSubnet* const subnet = subnet_of(binding);
    if (cfg == nullptr || subnet == nullptr || !subnet->ipv6_prefix ||
        p.hop_limit != neighbor::nd_hop_limit) {
        ++_counters.rs_dropped;
        return;
    }
    // RFC 4861 6.2.6: to the solicitor's address, or all-nodes from ::.
    send_ra(src, binding, *cfg, *subnet->ipv6_prefix,
            packet::is_unspecified(p.src6) ? all_nodes : p.src6);
}

auto VSwitch::poll() -> void {
    const Clock::time_point now = _now();
    if (_security) {
        static_cast<void>(_security->poll(seconds_since(now)));
    }
    const auto snap = _mappings->snapshot();
    for (auto& [nic, state] : _group) {
        const auto erased =
            std::erase_if(state.groups, [now](const auto& g) { return g.second <= now; });
        if (erased != 0) {
            _membership_count -= erased;
            _counters.snoop_expired += erased;
            ++_membership_changes;
        }
        const auto binding = snap->lookup(nic);
        if (!binding || !snap->is_local(nic) ||
            policy_for(binding->vni, binding->subnet_id) == nullptr) {
            continue;
        }
        const VpcConfig* const cfg = vpc_config(binding->vni);
        const VpcSubnet* const subnet = subnet_of(*binding);
        if (cfg != nullptr && subnet != nullptr &&
            (!state.last_query ||
             now - *state.last_query >= std::chrono::seconds{igmp::query_interval_seconds})) {
            send_queries(nic, *cfg, *subnet);
            state.last_query = now;
        }
    }
    for (const auto& [nic, port] : _ports) {
        const auto binding = snap->lookup(nic);
        if (!binding || !snap->is_local(nic)) {
            continue;
        }
        const VpcConfig* const cfg = vpc_config(binding->vni);
        const VpcSubnet* const subnet = subnet_of(*binding);
        if (cfg == nullptr || subnet == nullptr || !subnet->ipv6_prefix) {
            continue;
        }
        const auto last = _last_ra.find(nic);
        if (last != _last_ra.end() && now - last->second < ra_interval) {
            continue;
        }
        send_ra(nic, *binding, *cfg, *subnet->ipv6_prefix, all_nodes);
        _last_ra.insert_or_assign(nic, now);
    }
}

auto VSwitch::handle_dhcp6(geneve::NicId src, const NicBinding& binding,
                           const packet::ParsedPacket& p) -> void {
    using dhcp6::MessageType;
    const VpcConfig* const cfg = vpc_config(binding.vni);
    const VpcSubnet* const subnet = subnet_of(binding);
    if (cfg == nullptr || subnet == nullptr || !subnet->ipv6_prefix) {
        ++_counters.dhcp6_no_config;
        return;
    }
    const auto msg = dhcp6::parse(p.payload);
    if (!msg || packet::is_unspecified(p.src6) ||
        (msg->client_id.empty() && msg->type != MessageType::information_request)) {
        ++_counters.dhcp6_bad;
        return;
    }
    const auto ours = dhcp6::server_duid(cfg->gateway_mac);
    // RFC 8415 16: which messages must, may or must not name a server.
    bool wrong_server = false;
    switch (msg->type) {
        case MessageType::solicit:
        case MessageType::confirm:
        case MessageType::rebind:
            wrong_server = msg->server_id.has_value();
            break;
        case MessageType::request:
        case MessageType::renew:
        case MessageType::release:
        case MessageType::decline:
            wrong_server = msg->server_id != ours;
            break;
        default:  // information-request
            wrong_server = msg->server_id && *msg->server_id != ours;
            break;
    }
    if (wrong_server) {
        ++_counters.dhcp6_ignored;
        return;
    }

    const Ipv6Address& prefix = *subnet->ipv6_prefix;
    const auto in_prefix6 = [&prefix](const Ipv6Address& a) { return in_prefix64(prefix, a); };
    dhcp6::Reply reply{.type = MessageType::reply,
                       .server_id = ours,
                       .iaid = std::nullopt,
                       .addresses = {},
                       .lifetime = cfg->lease_seconds,
                       .status = std::nullopt,
                       .rapid_commit = false,
                       .dns = cfg->dns6,
                       .domain = cfg->domain};
    switch (msg->type) {
        case MessageType::solicit:
        case MessageType::request:
        case MessageType::renew:
        case MessageType::rebind:
            if (msg->type == MessageType::solicit) {
                reply.rapid_commit = msg->rapid_commit;
                reply.type = msg->rapid_commit ? MessageType::reply : MessageType::advertise;
            }
            if (msg->ia_na) {
                reply.iaid = msg->ia_na->iaid;
                for (const auto& ip : nic_addresses(binding.vni, src).second) {
                    if (in_prefix6(ip)) {
                        reply.addresses.push_back(ip);
                    }
                }
            }
            break;
        case MessageType::confirm:
            if (!msg->ia_na || msg->ia_na->addresses.empty()) {
                ++_counters.dhcp6_ignored;  // RFC 8415 18.3.3: nothing to confirm
                return;
            }
            reply.status = std::ranges::all_of(msg->ia_na->addresses, in_prefix6)
                               ? dhcp6::StatusCode::success
                               : dhcp6::StatusCode::not_on_link;
            break;
        case MessageType::release:
        case MessageType::decline:
            reply.status = dhcp6::StatusCode::success;
            break;
        default:  // information-request: configuration only
            break;
    }
    const auto payload = dhcp6::build_reply(*msg, reply);
    const auto frame =
        packet::build_ipv6_udp(binding.mac, cfg->gateway_mac, gateway_link_local(cfg->gateway_mac),
                               p.src6, dhcp6::server_port, dhcp6::client_port, payload);
    if (deliver(src, frame)) {
        ++_counters.dhcp6_replies;
    }
}

auto VSwitch::take_metadata_token(Bucket& bucket) -> bool {
    const Clock::time_point now = _now();
    const std::uint64_t cap = std::uint64_t{metadata_burst} * nano;
    if (!bucket.primed) {
        bucket = {.frames = cap, .bytes = 0, .last = now, .primed = true};
    } else {
        const auto elapsed = now > bucket.last ? now - bucket.last : Clock::duration::zero();
        const auto ns = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count());
        bucket.frames = refill(bucket.frames, metadata_rate_pps, metadata_burst, ns);
        bucket.last = std::max(bucket.last, now);
    }
    if (bucket.frames < nano) {
        return false;
    }
    bucket.frames -= nano;
    return true;
}

auto VSwitch::handle_metadata(geneve::NicId src, const packet::ParsedPacket& p) -> void {
    if (_metadata == nullptr) {
        ++_counters.metadata_no_endpoint;
        return;
    }
    if (!take_metadata_token(_metadata_buckets[src])) {
        ++_counters.metadata_drop_rate;
        return;
    }
    _metadata->deliver(src, p.ip);
    ++_counters.metadata_tx;
}

auto StorageAccess::allows(std::uint16_t port) const noexcept -> bool {
    return (iscsi && port == storage_target_iscsi_port) ||
           (nvme_tcp && port == storage_target_nvme_tcp_port);
}

auto VSwitch::set_storage_access(geneve::NicId nic, StorageAccess access) -> void {
    if (access.any()) {
        _storage_access[nic] = access;
    } else {
        _storage_access.erase(nic);
    }
}

auto VSwitch::storage_access(geneve::NicId nic) const -> StorageAccess {
    const auto it = _storage_access.find(nic);
    return it == _storage_access.end() ? StorageAccess{} : it->second;
}

auto VSwitch::handle_storage(geneve::NicId src, const packet::ParsedPacket& p) -> void {
    // Whole TCP segments to an open port only: a fragment carries no port
    // to check after the first, so none are let through.
    if (p.protocol != packet::ipproto_tcp || p.fragment || !p.l4 ||
        !storage_access(src).allows(p.l4->dst_port)) {
        ++_counters.storage_drop_denied;
        return;
    }
    if (_storage == nullptr) {
        ++_counters.storage_no_endpoint;
        return;
    }
    _storage->deliver(src, p.ip);
    ++_counters.storage_tx;
}

auto VSwitch::inject_storage(geneve::NicId nic, std::span<const std::byte> ip_packet) -> bool {
    const auto snap = _mappings->snapshot();
    const auto binding = snap->lookup(nic);
    const VpcConfig* const cfg = binding ? vpc_config(binding->vni) : nullptr;
    if (!binding || !snap->is_local(nic) || !attached(nic) || cfg == nullptr) {
        ++_counters.storage_inject_refused;
        return false;
    }
    const auto frame = packet::build_ethernet(binding->mac, cfg->gateway_mac, ip_packet);
    const auto p = packet::parse(frame);
    const bool from_target =
        p && (is_ipv6(*p) ? p->src6 == storage_target_ipv6 : p->src4 == storage_target_ipv4) &&
        p->protocol == packet::ipproto_tcp && !p->fragment && p->l4 &&
        storage_access(nic).allows(p->l4->src_port);
    if (!from_target || owner(binding->vni, *p, false) != nic) {
        ++_counters.storage_inject_refused;
        return false;
    }
    if (!deliver(nic, frame)) {
        return false;
    }
    ++_counters.storage_rx;
    return true;
}

auto VSwitch::inject_metadata(geneve::NicId nic, std::span<const std::byte> ip_packet) -> bool {
    const auto snap = _mappings->snapshot();
    const auto binding = snap->lookup(nic);
    const VpcConfig* const cfg = binding ? vpc_config(binding->vni) : nullptr;
    if (!binding || !snap->is_local(nic) || !attached(nic) || cfg == nullptr) {
        ++_counters.metadata_inject_refused;
        return false;
    }
    const auto frame = packet::build_ethernet(binding->mac, cfg->gateway_mac, ip_packet);
    const auto p = packet::parse(frame);
    const bool from_metadata =
        p && (is_ipv6(*p) ? p->src6 == metadata_ipv6 : p->src4 == metadata_ipv4);
    if (!from_metadata || owner(binding->vni, *p, false) != nic) {
        ++_counters.metadata_inject_refused;
        return false;
    }
    if (!deliver(nic, frame)) {
        return false;
    }
    ++_counters.metadata_rx;
    return true;
}

auto VSwitch::send_queries(geneve::NicId nic, const VpcConfig& cfg, const VpcSubnet& subnet)
    -> void {
    if (deliver(nic, igmp::build_query4(cfg.gateway_mac, subnet.gateway))) {
        ++_counters.queries_sent;
    }
    if (subnet.ipv6_prefix &&
        deliver(nic, igmp::build_query6(cfg.gateway_mac, gateway_link_local(cfg.gateway_mac)))) {
        ++_counters.queries_sent;
    }
}

auto VSwitch::snoop(geneve::NicId src, const NicBinding& binding, const packet::ParsedPacket& p,
                    igmp::Kind kind) -> void {
    if (kind != igmp::Kind::report) {
        ++_counters.tx_drop_router_msg;  // only the gateway queries
        return;
    }
    ++_counters.snoop_reports;
    const auto changes = igmp::parse_report(p);
    if (!changes) {
        ++_counters.snoop_malformed;
        return;
    }
    const GroupPolicy* const policy = policy_for(binding.vni, binding.subnet_id);
    if (policy == nullptr) {
        ++_counters.snoop_ignored;
        return;
    }
    NicGroupState& state = _group[src];  // attached senders always have one
    const Clock::time_point expiry = _now() + std::chrono::seconds{igmp::membership_seconds};
    for (const igmp::Change& c : *changes) {
        const auto it = state.groups.find(c.group);
        if (!c.join) {
            if (it != state.groups.end()) {
                state.groups.erase(it);
                --_membership_count;
                ++_membership_changes;
                ++_counters.snoop_leaves;
            }
        } else if (it != state.groups.end()) {
            it->second = expiry;
        } else if (state.groups.size() >= policy->max_groups_per_nic ||
                   _membership_count >= max_role_memberships) {
            ++_counters.snoop_drop_cap;
        } else {
            state.groups.emplace(c.group, expiry);
            ++_membership_count;
            ++_membership_changes;
            ++_counters.snoop_joins;
        }
    }
}

auto VSwitch::trim_memberships(std::uint32_t vni) -> void {
    const auto snap = _mappings->snapshot();
    for (auto& [nic, state] : _group) {
        const auto binding = snap->lookup(nic);
        if (!binding || binding->vni != vni) {
            continue;
        }
        const GroupPolicy* const policy = policy_for(vni, binding->subnet_id);
        const std::size_t cap = policy == nullptr ? 0 : policy->max_groups_per_nic;
        if (state.groups.size() <= cap) {
            continue;
        }
        const std::size_t extra = state.groups.size() - cap;
        state.groups.erase(std::next(state.groups.begin(), static_cast<std::ptrdiff_t>(cap)),
                           state.groups.end());
        _membership_count -= extra;
        ++_membership_changes;
    }
}

auto VSwitch::set_group_members(std::uint32_t vni, const GroupMembers& members)
    -> std::expected<void, GroupMembersError> {
    if (vni == 0 || vni > geneve::vni_max) {
        return std::unexpected(GroupMembersError::vni_out_of_range);
    }
    if (members.size() > proto::max_member_groups) {
        return std::unexpected(GroupMembersError::too_many_groups);
    }
    std::size_t total = 0;
    for (const auto& [group, vteps] : members) {
        if (!igmp::replicable(group)) {
            return std::unexpected(GroupMembersError::bad_group);
        }
        total += vteps.size();
        const bool bad = std::ranges::any_of(vteps, [](const Ipv6Address& v) {
            return packet::is_unspecified(v) || packet::is_ipv6_multicast(v);
        });
        if (vteps.empty() || vteps.size() > proto::max_group_vteps ||
            total > proto::max_member_vteps || bad || !std::ranges::is_sorted(vteps) ||
            std::ranges::adjacent_find(vteps) != vteps.end()) {
            return std::unexpected(GroupMembersError::bad_vteps);
        }
    }
    if (members.empty()) {
        _group_members.erase(vni);
    } else {
        _group_members.insert_or_assign(vni, members);
    }
    return {};
}

auto VSwitch::group_members(std::uint32_t vni) const -> const GroupMembers* {
    const auto it = _group_members.find(vni);
    return it == _group_members.end() ? nullptr : &it->second;
}

auto VSwitch::memberships() const -> std::vector<Membership> {
    const auto snap = _mappings->snapshot();
    std::vector<Membership> out;
    out.reserve(_membership_count);
    for (const auto& [nic, state] : _group) {
        const auto binding = snap->lookup(nic);
        if (!binding) {
            continue;
        }
        for (const auto& entry : state.groups) {
            out.push_back({.nic = nic, .vni = binding->vni, .group = entry.first});
        }
    }
    std::ranges::sort(out, [](const Membership& a, const Membership& b) {
        return std::tie(a.nic, a.group) < std::tie(b.nic, b.group);
    });
    return out;
}

auto VSwitch::listed_vteps(std::uint32_t vni, const packet::ParsedPacket* ip) const
    -> const std::vector<Ipv6Address>* {
    if (ip == nullptr) {
        return nullptr;
    }
    const auto lists = _group_members.find(vni);
    if (lists == _group_members.end()) {
        return nullptr;
    }
    const auto it = lists->second.find(igmp::destination_group(*ip));
    return it == lists->second.end() ? nullptr : &it->second;
}

auto VSwitch::joined(geneve::NicId nic, const igmp::Group& g) const -> bool {
    const auto it = _group.find(nic);
    return it != _group.end() && it->second.groups.contains(g);
}

auto VSwitch::NicIdHash::operator()(geneve::NicId id) const noexcept -> std::size_t {
    return std::hash<std::uint64_t>{}(id.value);
}

VSwitch::VSwitch(const MappingTable& mappings, Underlay& underlay, Now now,
                 security::FlowTableConfig flows)
    : _mappings{&mappings}, _underlay{&underlay}, _now{std::move(now)}, _flow_config{flows} {}

auto VSwitch::engine() -> security::SecurityEngine& {
    if (!_security) {
        _security =
            std::make_unique<security::SecurityEngine>(_flow_config, security::random_sip_key());
        for (const auto& [nic, port] : _ports) {
            _security->attach(nic.value);
        }
    }
    return *_security;
}

auto VSwitch::secure(geneve::NicId nic, const NicBinding& binding, security::Direction d,
                     const packet::ParsedPacket& p, bool stateless, std::uint64_t& drops) -> bool {
    if (!binding.security_groups_enforced) {
        if (_security) {
            _security->unenforced(nic.value);  // flushes a NIC that just left the enforced set
        }
        return true;
    }
    if (security::exempt(p)) {
        return true;
    }
    const auto remote = owner(binding.vni, p, d == security::Direction::inbound);
    const std::uint64_t remote_nic = remote ? remote->value : 0;
    auto& e = engine();
    const auto verdict =
        stateless ? e.check_stateless(nic.value, binding.vni, d, p, remote_nic)
                  : e.check(nic.value, binding.vni, d, p, remote_nic, seconds_since(_now()));
    if (verdict != security::Verdict::allow) {
        ++drops;
        return false;
    }
    return true;
}

auto VSwitch::set_security_policy(std::uint32_t vni,
                                  std::shared_ptr<const proto::SecurityPolicy> policy)
    -> std::expected<void, security::SetPolicyError> {
    if (!policy && !_security) {
        return {};  // nothing held, nothing to remove
    }
    return engine().set_policy(vni, std::move(policy), local_nics(vni));
}

auto VSwitch::local_nics(std::uint32_t vni) const -> std::vector<std::uint64_t> {
    // The attached NICs are few; a stream VNI's NICs may be a million.
    const auto snap = _mappings->snapshot();
    std::vector<std::uint64_t> locals;
    for (const auto& [nic, port] : _ports) {
        const auto b = snap->lookup(nic);
        if (b && b->vni == vni && b->owner_vtep == snap->local_vtep()) {
            locals.push_back(nic.value);
        }
    }
    std::ranges::sort(locals);
    return locals;
}

auto VSwitch::set_security_members(std::uint32_t vni,
                                   std::shared_ptr<const security::MemberSource> members) -> void {
    if (!members && !_security) {
        return;
    }
    engine().set_members(vni, std::move(members), local_nics(vni));
}

auto VSwitch::security_policy(std::uint32_t vni) const -> const proto::SecurityPolicy* {
    return _security ? _security->policy(vni) : nullptr;
}

auto VSwitch::security_meter(geneve::NicId nic) const -> std::optional<security::SecurityMeter> {
    return _security ? _security->meter(nic.value) : std::nullopt;
}

auto VSwitch::attach(geneve::NicId nic, RxPort& port, std::uint16_t mtu)
    -> std::expected<void, AttachError> {
    if (!valid_nic(nic)) {
        return std::unexpected(AttachError::invalid_nic_id);
    }
    if (!_ports.try_emplace(nic, &port).second) {
        return std::unexpected(AttachError::already_attached);
    }
    _mtus.insert_or_assign(nic, mtu);
    _group.insert_or_assign(nic, NicGroupState{.attachment = ++_attachments});
    if (_security) {
        _security->attach(nic.value);
    }
    return {};
}

auto VSwitch::detach(geneve::NicId nic) -> bool {
    if (_ports.erase(nic) == 0) {
        return false;
    }
    _mtus.erase(nic);
    _last_ra.erase(nic);
    _metadata_buckets.erase(nic);
    _storage_access.erase(nic);
    const auto it = _group.find(nic);
    if (_security) {
        const auto meter = _security->meter(nic.value);
        if (meter && *meter != security::SecurityMeter{} && it != _group.end()) {
            _security_retired.push_back({.nic = nic,
                                         .attachment = it->second.attachment,
                                         .detached = true,
                                         .meter = *meter});
        }
        _security->detach(nic.value);
    }
    if (it != _group.end()) {
        if (!it->second.groups.empty()) {
            _membership_count -= it->second.groups.size();
            ++_membership_changes;
        }
        _retired.push_back({.nic = nic,
                            .attachment = it->second.attachment,
                            .detached = true,
                            .meter = it->second.meter});
        _group.erase(it);
    }
    return true;
}

auto VSwitch::set_group_policy(std::uint32_t vni, const GroupPolicy& policy)
    -> std::expected<void, GroupPolicyError> {
    if (vni == 0 || vni > geneve::vni_max) {
        return std::unexpected(GroupPolicyError::vni_out_of_range);
    }
    switch (policy.mode) {
        case GroupMode::drop:
            if (policy.rate_frames != 0 || policy.burst_frames != 0 || policy.rate_bytes != 0 ||
                policy.burst_bytes != 0 || policy.max_remote_vteps != 0 ||
                policy.max_groups_per_nic != 0) {
                return std::unexpected(GroupPolicyError::nonzero_limits);
            }
            _group_policies.erase(vni);
            trim_memberships(vni);
            return {};
        case GroupMode::multicast:
            break;
        default:
            return std::unexpected(GroupPolicyError::unknown_mode);
    }
    if (auto ok = check_multicast(policy); !ok) {
        return std::unexpected(ok.error());
    }
    _group_policies.insert_or_assign(vni, VniGroupPolicy{.vni_wide = policy, .subnets = {}});
    trim_memberships(vni);
    return {};
}

auto VSwitch::set_subnet_group_policies(std::uint32_t vni,
                                        std::span<const SubnetGroupPolicy> subnets)
    -> std::expected<void, GroupPolicyError> {
    if (vni == 0 || vni > geneve::vni_max) {
        return std::unexpected(GroupPolicyError::vni_out_of_range);
    }
    if (subnets.size() > max_vpc_subnets) {
        return std::unexpected(GroupPolicyError::bad_subnet);
    }
    for (std::size_t i = 0; i < subnets.size(); ++i) {
        const SubnetGroupPolicy& s = subnets[i];
        if (s.subnet == 0 || (i > 0 && subnets[i - 1].subnet >= s.subnet) ||
            s.policy.mode != GroupMode::multicast) {
            return std::unexpected(GroupPolicyError::bad_subnet);
        }
        if (auto ok = check_multicast(s.policy); !ok) {
            return std::unexpected(ok.error());
        }
    }
    if (subnets.empty()) {
        _group_policies.erase(vni);
    } else {
        _group_policies.insert_or_assign(
            vni,
            VniGroupPolicy{.vni_wide = std::nullopt, .subnets = {subnets.begin(), subnets.end()}});
    }
    trim_memberships(vni);
    return {};
}

auto VSwitch::policy_for(std::uint32_t vni, std::uint64_t subnet) const -> const GroupPolicy* {
    const auto it = _group_policies.find(vni);
    if (it == _group_policies.end()) {
        return nullptr;
    }
    const VniGroupPolicy& p = it->second;
    if (p.vni_wide) {
        return &*p.vni_wide;
    }
    const auto s = std::ranges::lower_bound(p.subnets, subnet, {}, &SubnetGroupPolicy::subnet);
    return s != p.subnets.end() && s->subnet == subnet ? &s->policy : nullptr;
}

auto VSwitch::group_policy(std::uint32_t vni) const -> GroupPolicy {
    const auto it = _group_policies.find(vni);
    return it == _group_policies.end() || !it->second.vni_wide ? GroupPolicy{}
                                                               : *it->second.vni_wide;
}

auto VSwitch::group_policy(std::uint32_t vni, std::uint64_t subnet) const -> GroupPolicy {
    const GroupPolicy* const p = policy_for(vni, subnet);
    return p == nullptr ? GroupPolicy{} : *p;
}

auto VSwitch::group_meter(geneve::NicId nic) const -> std::optional<GroupMeter> {
    const auto it = _group.find(nic);
    if (it == _group.end()) {
        return std::nullopt;
    }
    return it->second.meter;
}

auto VSwitch::group_usage() -> std::vector<GroupUsage> {
    std::vector<GroupUsage> out;
    out.reserve(_group.size() + _retired.size());
    for (const auto& [nic, state] : _group) {
        out.push_back({.nic = nic, .attachment = state.attachment, .meter = state.meter});
    }
    std::ranges::sort(out, {}, [](const GroupUsage& u) { return u.nic.value; });
    out.insert(out.end(), _retired.begin(), _retired.end());
    _retired.clear();
    return out;
}

auto VSwitch::security_usage() -> std::vector<SecurityUsage> {
    std::vector<SecurityUsage> out;
    if (_security) {
        for (const auto& [nic, state] : _group) {
            const auto meter = _security->meter(nic.value);
            if (meter && *meter != security::SecurityMeter{}) {
                out.push_back({.nic = nic, .attachment = state.attachment, .meter = *meter});
            }
        }
        std::ranges::sort(out, {}, [](const SecurityUsage& u) { return u.nic.value; });
    }
    out.insert(out.end(), _security_retired.begin(), _security_retired.end());
    _security_retired.clear();
    return out;
}

auto VSwitch::take_tokens(Bucket& bucket, const GroupPolicy& policy, std::size_t bytes) -> bool {
    const Clock::time_point now = _now();
    const std::uint64_t frame_cap = std::uint64_t{policy.burst_frames} * nano;
    const std::uint64_t byte_cap = policy.burst_bytes * nano;
    if (!bucket.primed) {
        bucket = {.frames = frame_cap, .bytes = byte_cap, .last = now, .primed = true};
    } else {
        const auto elapsed = now > bucket.last ? now - bucket.last : Clock::duration::zero();
        const auto ns = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count());
        // min() also clamps to a burst lowered by a policy change.
        bucket.frames =
            refill(std::min(bucket.frames, frame_cap), policy.rate_frames, policy.burst_frames, ns);
        bucket.bytes =
            refill(std::min(bucket.bytes, byte_cap), policy.rate_bytes, policy.burst_bytes, ns);
        bucket.last = std::max(bucket.last, now);
    }
    const std::uint64_t need_bytes = static_cast<std::uint64_t>(bytes) * nano;
    if (bucket.frames < nano || bucket.bytes < need_bytes) {
        return false;
    }
    bucket.frames -= nano;
    bucket.bytes -= need_bytes;
    return true;
}

auto VSwitch::attached(geneve::NicId nic) const -> bool {
    return _ports.contains(nic);
}

auto VSwitch::port(geneve::NicId nic) const -> RxPort* {
    const auto it = _ports.find(nic);
    return it == _ports.end() ? nullptr : it->second;
}

auto VSwitch::subnet_of(const NicBinding& binding) const -> const VpcSubnet* {
    const VpcConfig* const cfg = vpc_config(binding.vni);
    return cfg == nullptr ? nullptr : find_subnet(*cfg, binding.subnet_id);
}

auto VSwitch::on_link4(const NicBinding& binding, const neighbor::Ipv4Address& ip) const -> bool {
    const VpcSubnet* const s = subnet_of(binding);
    return s != nullptr && in_prefix(s->ipv4, ip);
}

auto VSwitch::on_link6(const NicBinding& binding, const Ipv6Address& ip) const -> bool {
    const VpcSubnet* const s = subnet_of(binding);
    return s != nullptr && s->ipv6_prefix && in_prefix64(*s->ipv6_prefix, ip);
}

auto VSwitch::same_subnet(const NicBinding& a, const NicBinding& b) const -> bool {
    return a.vni == b.vni && (vpc_config(a.vni) == nullptr || a.subnet_id == b.subnet_id);
}

auto VSwitch::neighbors(std::uint32_t vni) const -> const VpcNeighbors* {
    const auto it = _neighbors.find(vni);
    return it == _neighbors.end() ? nullptr : &it->second;
}

auto VSwitch::set_neighbors(const NeighborUpdate& update) -> std::expected<void, NeighborError> {
    if (update.vni == 0 || update.vni > geneve::vni_max) {
        return std::unexpected(NeighborError::vni_out_of_range);
    }
    if (auto ok = check_neighbors(update.ipv4,
                                  [](const neighbor::Ipv4Address& ip) {
                                      return !all_zero(ip) && ip[0] < ipv4_first_multicast;
                                  });
        !ok) {
        return ok;
    }
    if (auto ok = check_neighbors(
            update.ipv6,
            [](const Ipv6Address& ip) { return !all_zero(ip) && ip[0] != ipv6_multicast_prefix; });
        !ok) {
        return ok;
    }
    if (update.ipv4.empty() && update.ipv6.empty()) {
        _neighbors.erase(update.vni);
        return {};
    }
    VpcNeighbors next;
    for (const auto& n : update.ipv4) {
        next.ipv4.emplace(n.ip, n.nic);
    }
    for (const auto& n : update.ipv6) {
        next.ipv6.emplace(n.ip, n.nic);
    }
    _neighbors.insert_or_assign(update.vni, std::move(next));
    return {};
}

auto VSwitch::deliver_to(RxPort& port, std::span<const std::byte> frame) -> bool {
    if (port.deliver(frame) != RxResult::delivered) {
        ++_counters.deliver_failed;
        return false;
    }
    return true;
}

auto VSwitch::deliver(geneve::NicId nic, std::span<const std::byte> frame) -> bool {
    RxPort* const p = port(nic);
    return p != nullptr && deliver_to(*p, frame);
}

auto VSwitch::transmit(const TxFrame& tx) -> void {
    ++_counters.tx_frames;
    const auto snap = _mappings->snapshot();
    const auto binding = snap->lookup(tx.source);
    if (!binding || !snap->is_local(tx.source) || !attached(tx.source)) {
        ++_counters.tx_drop_dead_vpc;
        return;
    }
    if (tx.frame.size() < geneve::ethernet_header_size) {
        ++_counters.tx_drop_short;
        return;
    }
    if (mac_at(tx.frame, src_mac_offset) != binding->mac) {
        ++_counters.tx_drop_spoofed;
        return;
    }
    // In a VPC with a config a NIC carries traffic only inside its subnet;
    // one the mapping does not place in a known subnet carries none
    // (vpc-subnets-routing Requirement 2.6).
    const VpcSubnet* const subnet = subnet_of(*binding);
    if (subnet == nullptr && vpc_config(binding->vni) != nullptr) {
        ++_counters.tx_drop_no_subnet;
        return;
    }

    const MacAddress dst_mac = mac_at(tx.frame, dst_mac_offset);
    const bool group = (dst_mac[0] & group_bit) == group_bit;

    const std::uint16_t type = packet::ethertype(tx.frame);
    if (type == neighbor::ethertype_arp) {
        if (!handle_arp(*snap, tx.source, *binding, tx.frame, group)) {
            forward(*snap, tx.source, *binding, tx.frame, nullptr);
        }
        return;
    }
    if (type != neighbor::ethertype_ipv4 && type != neighbor::ethertype_ipv6) {
        ++_counters.tx_drop_ethertype;
        return;
    }
    const auto pkt = packet::parse(tx.frame);
    if (!pkt) {
        ++_counters.tx_drop_malformed;
        return;
    }
    const bool local_only = local_only_source(*pkt);
    if (!local_only && binding->source_dest_check && owner(binding->vni, *pkt, true) != tx.source) {
        ++_counters.tx_drop_ip_spoofed;
        return;
    }
    if (router_message(*pkt)) {
        ++_counters.tx_drop_router_msg;
        return;
    }
    if (const auto kind = igmp::classify(*pkt); kind) {
        snoop(tx.source, *binding, *pkt, *kind);
        return;
    }
    if (const auto icmp = icmpv6_type(*pkt); icmp) {
        if (*icmp == neighbor::icmpv6_neighbor_advertisement &&
            !own_na_target(*pkt, tx.source, binding->vni)) {
            ++_counters.tx_drop_neighbor_spoofed;
            return;
        }
        if (*icmp == dhcp6::icmpv6_router_solicitation) {
            handle_rs(tx.source, *binding, *pkt);
            return;
        }
        if (*icmp == neighbor::icmpv6_neighbor_solicitation &&
            (handle_gateway_nd(tx.source, *binding, tx.frame, dst_mac) ||
             (group && handle_nd(*snap, tx.source, *binding, tx.frame)))) {
            return;
        }
    }
    if (dhcp4_client_message(*pkt, subnet) && handle_dhcp4(tx.source, *binding, *pkt)) {
        return;
    }
    if (dhcp6_client_message(*pkt, vpc_config(binding->vni))) {
        handle_dhcp6(tx.source, *binding, *pkt);
        return;
    }
    if (local_only) {
        ++_counters.tx_drop_local_only;
        return;
    }
    if (const VpcState* const state = vpc_state(binding->vni);
        state != nullptr && dst_mac == state->config.gateway_mac) {
        if (metadata_destination(*pkt)) {
            handle_metadata(tx.source, *pkt);
        } else if (storage_destination(*pkt)) {
            handle_storage(tx.source, *pkt);
        } else {
            // subnet is set: a NIC without one was dropped above.
            route(*snap, tx.source, *binding, *state, *subnet, tx.frame, *pkt);
        }
        return;
    }
    forward(*snap, tx.source, *binding, tx.frame, &*pkt);
}

auto VSwitch::owner(std::uint32_t vni, const packet::ParsedPacket& p, bool source) const
    -> std::optional<geneve::NicId> {
    return is_ipv6(p) ? owner6(vni, source ? p.src6 : p.dst6)
                      : owner4(vni, source ? p.src4 : p.dst4);
}

auto VSwitch::stream_state(std::uint32_t vni) const -> std::shared_ptr<const VniState> {
    return _mappings->snapshot()->stream_ptr(vni);
}

// A stream VNI's addresses count only inside their NIC's subnet, as
// NetRole::refresh_neighbors filters a MapUpdate's (vpc-subnets-routing
// Requirement 2.6); a frame VNI's table was filtered when it was set.
auto VSwitch::owner4(std::uint32_t vni, const neighbor::Ipv4Address& ip) const
    -> std::optional<geneve::NicId> {
    if (const auto stream = stream_state(vni); stream) {
        const auto nic = stream->owner4(ip);
        if (!nic) {
            return std::nullopt;
        }
        const StreamNic* const n = stream->nic(*nic);
        const VpcConfig* const cfg = vpc_config(vni);
        if (n == nullptr || cfg == nullptr) {
            return std::nullopt;
        }
        const VpcSubnet* const s = find_subnet(*cfg, n->subnet_id);
        return s != nullptr && in_prefix(s->ipv4, ip) ? std::optional{geneve::NicId{*nic}}
                                                      : std::nullopt;
    }
    const VpcNeighbors* const table = neighbors(vni);
    if (table == nullptr) {
        return std::nullopt;
    }
    const auto it = table->ipv4.find(ip);
    return it == table->ipv4.end() ? std::nullopt : std::optional{it->second};
}

auto VSwitch::owner6(std::uint32_t vni, const Ipv6Address& ip) const
    -> std::optional<geneve::NicId> {
    if (const auto stream = stream_state(vni); stream) {
        const auto nic = stream->owner6(ip);
        if (!nic) {
            return std::nullopt;
        }
        const StreamNic* const n = stream->nic(*nic);
        const VpcConfig* const cfg = vpc_config(vni);
        if (n == nullptr || cfg == nullptr) {
            return std::nullopt;
        }
        const VpcSubnet* const s = find_subnet(*cfg, n->subnet_id);
        return s != nullptr && s->ipv6_prefix && in_prefix64(*s->ipv6_prefix, ip)
                   ? std::optional{geneve::NicId{*nic}}
                   : std::nullopt;
    }
    const VpcNeighbors* const table = neighbors(vni);
    if (table == nullptr) {
        return std::nullopt;
    }
    const auto it = table->ipv6.find(ip);
    return it == table->ipv6.end() ? std::nullopt : std::optional{it->second};
}

auto VSwitch::own_na_target(const packet::ParsedPacket& p, geneve::NicId src,
                            std::uint32_t vni) const -> bool {
    if (p.l4_data.size() < nd_target_offset + Ipv6Address{}.size()) {
        return false;
    }
    Ipv6Address target{};
    std::copy_n(p.l4_data.begin() + static_cast<std::ptrdiff_t>(nd_target_offset), target.size(),
                target.begin());
    return owner6(vni, target) == src;
}

auto VSwitch::forward(const MappingSnapshot& snap, geneve::NicId src, const NicBinding& binding,
                      std::span<const std::byte> frame, const packet::ParsedPacket* ip) -> void {
    const MacAddress dst_mac = mac_at(frame, dst_mac_offset);
    if ((dst_mac[0] & group_bit) == group_bit) {
        replicate(snap, src, binding.vni, frame, ip);
        return;
    }
    const auto dst = snap.find_by_mac(binding.vni, dst_mac);
    if (!dst) {
        if (!lookup_miss(binding.vni, proto::lookup_mac(dst_mac), src, frame)) {
            ++_counters.tx_drop_unknown_unicast;
        }
        return;
    }
    if (*dst == src) {
        ++_counters.tx_drop_hairpin;
        return;
    }
    // find_by_mac only returns mapped NICs. Another subnet is reached only
    // through the router, at the gateway MAC (Requirement 6.4).
    const auto dst_binding = snap.lookup(*dst);
    if (!same_subnet(binding, *dst_binding)) {
        ++_counters.tx_drop_cross_subnet;
        return;
    }
    // A NIC with its check off takes packets for any destination
    // (Requirement 11.10).
    if (ip != nullptr && dst_binding->source_dest_check && owner(binding.vni, *ip, false) != *dst) {
        ++_counters.tx_drop_ip_dst;
        return;
    }
    if (ip != nullptr) {
        if (!secure(src, binding, security::Direction::outbound, *ip, false,
                    _counters.tx_drop_security)) {
            return;
        }
        if (snap.is_local(*dst) && attached(*dst) &&
            !secure(*dst, *dst_binding, security::Direction::inbound, *ip, false,
                    _counters.tx_drop_security)) {
            return;
        }
    }
    static_cast<void>(send_unicast(snap, src, binding.vni, *dst, frame));
}

auto VSwitch::send_unicast(const MappingSnapshot& snap, geneve::NicId src, std::uint32_t vni,
                           geneve::NicId dst, std::span<const std::byte> frame) -> bool {
    if (snap.is_local(dst)) {
        RxPort* const p = port(dst);
        if (p == nullptr) {
            ++_counters.tx_drop_unattached;
            return false;
        }
        if (!deliver_to(*p, frame)) {
            return false;
        }
        ++_counters.tx_local;
        return true;
    }
    const auto remote = snap.lookup(dst);
    _underlay->send(
        {.vtep = remote->owner_vtep, .vni = vni, .nics = {.src = src, .dst = dst}, .frame = frame});
    ++_counters.tx_remote;
    return true;
}

auto VSwitch::route_target(const MappingSnapshot& snap, std::uint32_t vni, const VpcState& state,
                           const VpcSubnet& subnet, const packet::ParsedPacket& p) const
    -> std::expected<std::pair<geneve::NicId, NicBinding>, RouteDrop> {
    constexpr neighbor::Ipv4Address broadcast{std::byte{255}, std::byte{255}, std::byte{255},
                                              std::byte{255}};
    const bool v6 = is_ipv6(p);
    if (ip_multicast_destination(p) || (!v6 && p.dst4 == broadcast)) {
        return std::unexpected(RouteDrop::no_route);  // never routed
    }
    const auto target = lookup_route(state, subnet, p, false);
    if (!target) {
        return std::unexpected(RouteDrop::no_route);
    }
    if (target->gateway != GatewayKind::none) {
        return std::unexpected(RouteDrop::gateway);  // out of the VPC, not to a NIC
    }
    if (target->local) {
        // The NIC owning the destination, in any subnet of the VPC.
        const auto nic = owner(vni, p, false);
        const auto binding = nic ? snap.lookup(*nic) : std::nullopt;
        if (!binding || binding->vni != vni) {
            return std::unexpected(RouteDrop::no_neighbor);
        }
        return std::pair{*nic, *binding};
    }
    // A NIC route whose target is not mapped here matches nothing: EC2's
    // blackhole (Requirement 4.5).
    const auto binding = snap.lookup(target->nic);
    if (!binding || binding->vni != vni) {
        return std::unexpected(RouteDrop::route_target);
    }
    return std::pair{target->nic, *binding};
}

auto VSwitch::route(const MappingSnapshot& snap, geneve::NicId src, const NicBinding& binding,
                    const VpcState& state, const VpcSubnet& subnet,
                    std::span<const std::byte> frame, const packet::ParsedPacket& p) -> void {
    const auto target = route_target(snap, binding.vni, state, subnet, p);
    if (!target) {
        switch (target.error()) {
            case RouteDrop::gateway:
                route_gateway(src, binding, *lookup_route(state, subnet, p, false), frame, p);
                break;
            case RouteDrop::no_route:
                ++_counters.tx_drop_no_route;
                break;
            case RouteDrop::no_neighbor:
                if (!lookup_miss(
                        binding.vni,
                        is_ipv6(p) ? proto::lookup_ipv6(p.dst6) : proto::lookup_ipv4(p.dst4), src,
                        frame)) {
                    ++_counters.tx_drop_no_neighbor;
                }
                break;
            case RouteDrop::route_target:
                if (!lookup_miss(
                        binding.vni,
                        proto::lookup_nic(lookup_route(state, subnet, p, false)->nic.value), src,
                        frame)) {
                    ++_counters.tx_drop_route_target;
                }
                break;
        }
        return;
    }
    const auto& [dst, dst_binding] = *target;
    if (dst == src) {
        ++_counters.tx_drop_hairpin;
        return;
    }
    // Requirement 12.7: a route leads only to a NIC that owns the
    // destination or has turned its check off.
    if (dst_binding.source_dest_check && owner(binding.vni, p, false) != dst) {
        ++_counters.tx_drop_ip_dst;
        return;
    }
    if (p.hop_limit <= 1) {
        ++_counters.tx_drop_ttl;
        return;
    }
    // The sender's outbound rules once the router chose the target, then a
    // local target's inbound rules (vpc-security-groups Requirement 3.1).
    if (!secure(src, binding, security::Direction::outbound, p, false,
                _counters.tx_drop_security)) {
        return;
    }
    if (snap.is_local(dst) && attached(dst) &&
        !secure(dst, dst_binding, security::Direction::inbound, p, false,
                _counters.tx_drop_security)) {
        return;
    }
    // A router's rewrite: the target's MAC from the gateway's, one hop
    // fewer. The gateway source MAC tells the receiving VTEP the frame was
    // routed (vpc-subnets-routing design "Decisions").
    std::vector<std::byte> out{frame.begin(), frame.end()};
    std::copy(dst_binding.mac.begin(), dst_binding.mac.end(), out.begin());
    std::copy(state.config.gateway_mac.begin(), state.config.gateway_mac.end(),
              out.begin() + static_cast<std::ptrdiff_t>(src_mac_offset));
    lower_ttl(out, frame, p);
    if (send_unicast(snap, src, binding.vni, dst, out)) {
        ++_counters.tx_routed;
    }
}

auto VSwitch::lookup_route(const VpcState& state, const VpcSubnet& subnet,
                           const packet::ParsedPacket& p, bool source)
    -> std::optional<RouteTrie::Target> {
    // validate() made every subnet's table exist.
    const auto table =
        std::ranges::lower_bound(state.tables, subnet.table, {}, &CompiledTable::table);
    if (is_ipv6(p)) {
        return table->ipv6.lookup(source ? p.src6 : p.dst6);
    }
    return table->ipv4.lookup(source ? p.src4 : p.dst4);
}

auto VSwitch::set_edges(std::vector<Ipv6Address> edges, std::vector<Ipv6Address> healthy) -> void {
    std::ranges::sort(edges);
    edges.erase(std::ranges::unique(edges).begin(), edges.end());
    std::ranges::sort(healthy);
    healthy.erase(std::ranges::unique(healthy).begin(), healthy.end());
    std::erase_if(healthy,
                  [&](const Ipv6Address& a) { return !std::ranges::binary_search(edges, a); });
    _edges = std::move(edges);
    _healthy_edges = std::move(healthy);
}

auto VSwitch::pick_edge(std::uint32_t vni, const packet::ParsedPacket& p) const
    -> std::optional<Ipv6Address> {
    return rendezvous_edge(vni, p, _healthy_edges);
}

auto rendezvous_edge(std::uint32_t vni, const packet::ParsedPacket& p,
                     std::span<const Ipv6Address> edges) -> std::optional<Ipv6Address> {
    constexpr std::size_t flow_bytes = 4 + 1 + 16 + 16 + 2 + 2;
    std::array<std::byte, flow_bytes + 16> b{};
    std::size_t at = 0;
    const auto put = [&](std::span<const std::byte> bytes) {
        std::ranges::copy(bytes, b.begin() + static_cast<std::ptrdiff_t>(at));
        at += bytes.size();
    };
    const auto put16 = [&](std::uint16_t v) {
        b.at(at++) = std::byte(v >> 8U);
        b.at(at++) = std::byte(v & 0xFFU);
    };
    put16(static_cast<std::uint16_t>(vni >> 16U));
    put16(static_cast<std::uint16_t>(vni & 0xFFFFU));
    b.at(at++) = std::byte{p.protocol};
    if (is_ipv6(p)) {
        put(p.src6);
        put(p.dst6);
    } else {
        put(p.src4);
        at += 12;
        put(p.dst4);
        at += 12;
    }
    const bool ports = p.l4 && !p.fragment;
    put16(ports ? p.l4->src_port : 0);
    put16(ports ? p.l4->dst_port : 0);
    std::optional<Ipv6Address> best;
    std::uint64_t best_score = 0;
    for (const Ipv6Address& edge : edges) {
        std::ranges::copy(edge, b.begin() + static_cast<std::ptrdiff_t>(flow_bytes));
        const std::uint64_t score = siphash24(edge_hash_key, b);
        if (!best || score > best_score) {
            best = edge;
            best_score = score;
        }
    }
    return best;
}

auto VSwitch::route_gateway(geneve::NicId src, const NicBinding& binding, RouteTrie::Target target,
                            std::span<const std::byte> frame, const packet::ParsedPacket& p)
    -> void {
    if (p.hop_limit <= 1) {
        ++_counters.tx_drop_ttl;
        return;
    }
    // The sender's outbound rules (Requirement 3.3); no receiver here.
    if (!secure(src, binding, security::Direction::outbound, p, false,
                _counters.tx_drop_security)) {
        return;
    }
    // A NAT gateway sends through the VPC's internet gateway
    // (Requirement 5.1): without one listed there is nowhere to send.
    const VpcGateway* igw = nullptr;
    if (target.gateway == GatewayKind::nat) {
        const VpcState* const state = vpc_state(binding.vni);
        if (state != nullptr) {
            const auto it =
                std::ranges::find(state->config.gateways, GatewayKind::igw, &VpcGateway::kind);
            igw = it == state->config.gateways.end() ? nullptr : &*it;
        }
        if (igw == nullptr) {
            ++_counters.tx_drop_no_igw;
            return;
        }
    }
    const auto edge = pick_edge(binding.vni, p);
    if (!edge) {
        ++_counters.tx_drop_no_edge;
        return;
    }
    // Replies through an eigw route need this flow (Requirement 6.3),
    // enforced NIC or not.
    if (target.gateway == GatewayKind::eigw &&
        !engine().gateway_outbound(src.value, p, seconds_since(_now()))) {
        ++_counters.tx_drop_eigw_flow;
        return;
    }
    // Unchanged but for the TTL: the edge decides about the source
    // address (Requirement 3.4) and writes its own MACs.
    std::vector<std::byte> out{frame.begin(), frame.end()};
    lower_ttl(out, frame, p);
    if (target.gateway == GatewayKind::nat) {
        // push_nat() made the engine when the config listed the gateway.
        const auto translated = _nat ? _nat->outbound(src.value, binding.vni, target.nic.value, out,
                                                      p, seconds_since(_now()))
                                     : std::unexpected(nat::NatDrop::no_gateway);
        if (!translated) {
            switch (translated.error()) {
                case nat::NatDrop::ports:
                    ++_counters.tx_drop_nat_ports;
                    break;
                case nat::NatDrop::protocol:
                    ++_counters.tx_drop_nat_protocol;
                    break;
                default:
                    ++_counters.tx_drop_nat_flow;
                    break;
            }
            return;
        }
        _underlay->send({.vtep = *edge,
                         .vni = binding.vni,
                         .nics = {.src = target.nic, .dst = geneve::NicId{igw->id}},
                         .frame = out});
        ++_counters.tx_nat;
        return;
    }
    _underlay->send(
        {.vtep = *edge, .vni = binding.vni, .nics = {.src = src, .dst = target.nic}, .frame = out});
    ++_counters.tx_gateway;
}

auto VSwitch::receive_gateway(const MappingSnapshot& snap, const geneve::Packet& packet,
                              const Ipv6Address& outer_src, const VpcState* state) -> void {
    if (!std::ranges::binary_search(_edges, outer_src)) {
        ++_counters.rx_drop_not_edge;
        return;
    }
    const VpcGateway* const gateway =
        state == nullptr ? nullptr : state->config.gateway(packet.nics->src.value);
    if (gateway == nullptr || gateway->kind == GatewayKind::nat) {
        ++_counters.rx_drop_edge_gateway;  // only the igw or eigw sends from outside
        return;
    }
    const std::uint16_t type = packet::ethertype(packet.inner);
    if (type != neighbor::ethertype_ipv4 && type != neighbor::ethertype_ipv6) {
        ++_counters.rx_drop_ethertype;
        return;
    }
    const auto p = packet::parse(packet.inner);
    if (!p) {
        ++_counters.rx_drop_malformed;
        return;
    }
    if (source_inside(state->config, *p)) {
        ++_counters.rx_drop_edge_src_inside;
        return;
    }
    if (bogus_source(*p)) {
        ++_counters.rx_drop_ip_spoofed;
        return;
    }
    if (const VpcGateway* const nat_gateway = state->config.gateway(packet.nics->dst.value);
        nat_gateway != nullptr && nat_gateway->kind == GatewayKind::nat &&
        gateway->kind == GatewayKind::igw) {
        receive_nat(snap, packet, *state, *nat_gateway);
        return;
    }
    const geneve::NicId dst = packet.nics->dst;
    const auto binding = valid_nic(dst) ? snap.lookup(dst) : std::nullopt;
    if (!binding || binding->vni != packet.vni || !snap.is_local(dst)) {
        ++_counters.rx_drop_edge_dst;
        return;
    }
    const VpcSubnet* const subnet = subnet_of(*binding);
    if (subnet == nullptr) {
        ++_counters.rx_drop_no_subnet;
        return;
    }
    // An address of the NIC, in its subnet: never a broadcast or a group.
    const bool in_subnet = is_ipv6(*p)
                               ? subnet->ipv6_prefix && in_prefix64(*subnet->ipv6_prefix, p->dst6)
                               : in_prefix(subnet->ipv4, p->dst4);
    if (!in_subnet || owner(packet.vni, *p, false) != dst) {
        ++_counters.rx_drop_ip_dst;
        return;
    }
    // The reverse lookup: the NIC's subnet must route the source to a
    // gateway, and through an egress-only one only as a reply.
    const auto route = lookup_route(*state, *subnet, *p, true);
    if (!route || route->gateway == GatewayKind::none) {
        ++_counters.rx_drop_edge_no_route;
        return;
    }
    if (route->gateway == GatewayKind::eigw &&
        (!_security || !_security->gateway_inbound(dst.value, *p, seconds_since(_now())))) {
        ++_counters.rx_drop_eigw_unsolicited;
        return;
    }
    RxPort* const rx = port(dst);
    if (rx == nullptr) {
        ++_counters.rx_drop_unattached;
        return;
    }
    if (!secure(dst, *binding, security::Direction::inbound, *p, false,
                _counters.rx_drop_security)) {
        return;
    }
    // Delivered as from the VPC's router: the edge knows neither MAC.
    std::vector<std::byte> out{packet.inner.begin(), packet.inner.end()};
    std::ranges::copy(binding->mac, out.begin());
    std::ranges::copy(state->config.gateway_mac,
                      out.begin() + static_cast<std::ptrdiff_t>(src_mac_offset));
    if (deliver_to(*rx, out)) {
        ++_counters.rx_delivered;
        ++_counters.rx_gateway;
    }
}

auto VSwitch::receive_nat(const MappingSnapshot& snap, const geneve::Packet& packet,
                          const VpcState& state, const VpcGateway& gateway) -> void {
    std::vector<std::byte> out{packet.inner.begin(), packet.inner.end()};
    const auto parsed = packet::parse(out);
    const auto nic =
        parsed && _nat ? _nat->inbound(packet.vni, gateway.id, out, *parsed, seconds_since(_now()))
                       : std::unexpected(nat::NatDrop::no_flow);
    if (!nic) {
        ++_counters.rx_drop_nat_no_flow;
        return;
    }
    const geneve::NicId dst{*nic};
    const auto binding = snap.lookup(dst);
    if (!binding || binding->vni != packet.vni || !snap.is_local(dst)) {
        ++_counters.rx_drop_edge_dst;  // the NIC moved: its flows go with its detach
        return;
    }
    const auto p = packet::parse(out);
    const VpcSubnet* const subnet = subnet_of(*binding);
    if (!p || subnet == nullptr) {
        ++_counters.rx_drop_no_subnet;
        return;
    }
    if (!in_prefix(subnet->ipv4, p->dst4) || owner(packet.vni, *p, false) != dst) {
        ++_counters.rx_drop_ip_dst;
        return;
    }
    RxPort* const rx = port(dst);
    if (rx == nullptr) {
        ++_counters.rx_drop_unattached;
        return;
    }
    if (!secure(dst, *binding, security::Direction::inbound, *p, false,
                _counters.rx_drop_security)) {
        return;
    }
    std::ranges::copy(binding->mac, out.begin());
    std::ranges::copy(state.config.gateway_mac,
                      out.begin() + static_cast<std::ptrdiff_t>(src_mac_offset));
    if (deliver_to(*rx, out)) {
        ++_counters.rx_delivered;
        ++_counters.rx_nat;
    }
}

auto VSwitch::routed_to(const MappingSnapshot& snap, const geneve::Packet& packet,
                        const NicBinding& src, geneve::NicId dst) const -> bool {
    const VpcState* const state = vpc_state(packet.vni);
    const VpcSubnet* const subnet = subnet_of(src);
    if (state == nullptr || subnet == nullptr ||
        packet::ethertype(packet.inner) == neighbor::ethertype_arp) {
        return false;  // the router forwards only IP
    }
    const auto p = packet::parse(packet.inner);
    if (!p) {
        return false;
    }
    const auto target = route_target(snap, packet.vni, *state, *subnet, *p);
    return target && target->first == dst;
}

auto VSwitch::handle_arp(const MappingSnapshot& snap, geneve::NicId src, const NicBinding& binding,
                         std::span<const std::byte> frame, bool group) -> bool {
    const auto arp = neighbor::parse_arp(frame);
    if (!arp) {
        if (arp.error() == neighbor::ParseError::sender_mismatch) {
            ++_counters.tx_drop_neighbor_spoofed;
            return true;
        }
        return false;  // not ARP, or malformed: forwarded as a plain frame
    }
    // Requirement 11.6: the sender IP is the NIC's own, or 0.0.0.0 (a probe).
    if (!all_zero(arp->sender_ip)) {
        if (owner4(binding.vni, arp->sender_ip) != src) {
            ++_counters.tx_drop_neighbor_spoofed;
            return true;
        }
    }
    if (handle_gateway_arp(src, binding, *arp, mac_at(frame, dst_mac_offset))) {
        return true;
    }
    if (!group || arp->op != neighbor::arp_op_request) {
        return false;
    }
    const auto owner = owner4(binding.vni, arp->target_ip);
    if (!owner && on_link4(binding, arp->target_ip) &&
        lookup_miss(binding.vni, proto::lookup_ipv4(arp->target_ip), src, frame)) {
        return true;  // answered once the owner is known
    }
    const auto target = resolve(snap, binding.vni, owner);
    if (!target || target->first == src || !same_subnet(binding, target->second)) {
        return false;  // unknown, the sender's own address (gratuitous ARP), or off-link
    }
    const auto reply = neighbor::build_arp_reply(*arp, target->second.mac);
    if (deliver(src, reply)) {
        ++_counters.arp_replies;
    }
    return true;
}

auto VSwitch::lookup_vni(std::uint32_t vni) const -> bool {
    const auto state = stream_state(vni);
    return state && state->lookup();
}

auto VSwitch::lookup_miss(std::uint32_t vni, const proto::LookupQuery& query, geneve::NicId src,
                          std::span<const std::byte> frame) -> bool {
    if (!_lookup.transmit || !lookup_vni(vni) ||
        !_lookup.transmit({.vni = vni, .query = query}, {.source = src, .frame = frame})) {
        return false;
    }
    ++_counters.tx_lookup_held;
    return true;
}

auto VSwitch::handle_nd(const MappingSnapshot& snap, geneve::NicId src, const NicBinding& binding,
                        std::span<const std::byte> frame) -> bool {
    const auto ns = neighbor::parse_neighbor_solicitation(frame);
    if (!ns) {
        if (ns.error() == neighbor::ParseError::sender_mismatch) {
            ++_counters.tx_drop_neighbor_spoofed;
            return true;
        }
        return false;
    }
    if (all_zero(ns->source_ip)) {
        return false;  // DAD probe: answering would make the guest give up its address
    }
    const auto owner = owner6(binding.vni, ns->target_ip);
    if (!owner && on_link6(binding, ns->target_ip) &&
        lookup_miss(binding.vni, proto::lookup_ipv6(ns->target_ip), src, frame)) {
        return true;
    }
    const auto target = resolve(snap, binding.vni, owner);
    if (!target || target->first == src || !same_subnet(binding, target->second)) {
        return false;
    }
    const auto reply = neighbor::build_neighbor_advertisement(*ns, target->second.mac);
    if (deliver(src, reply)) {
        ++_counters.nd_replies;
    }
    return true;
}

auto VSwitch::replicate(const MappingSnapshot& snap, geneve::NicId src, std::uint32_t vni,
                        std::span<const std::byte> frame, const packet::ParsedPacket* ip) -> void {
    const bool ip_ok = ip == nullptr || ip_multicast_destination(*ip);
    NicGroupState& state = _group[src];  // attached senders always have one
    GroupMeter& meter = state.meter;
    const GroupPolicy* const policy_ptr = policy_for(vni, snap.lookup(src)->subnet_id);
    if (policy_ptr == nullptr || !admits(*policy_ptr, mac_at(frame, dst_mac_offset))) {
        ++meter.drop_policy;
        ++_counters.tx_drop_group;
        return;
    }
    if (!ip_ok) {  // Requirement 11.5: a multicast MAC with a unicast IP destination
        ++meter.drop_policy;
        ++_counters.tx_drop_ip_dst;
        return;
    }
    // The sender's outbound rules once per frame, without tracking
    // (vpc-security-groups Requirement 1.6).
    if (ip != nullptr && !secure(src, *snap.lookup(src), security::Direction::outbound, *ip, true,
                                 _counters.tx_drop_security)) {
        return;
    }
    const GroupPolicy& policy = *policy_ptr;

    // A listed group goes to its VTEPs and the local NICs that joined it;
    // any other group to the whole VNI.
    const std::vector<Ipv6Address>* const listed = listed_vteps(vni, ip);
    const igmp::Group group = ip == nullptr ? igmp::Group{} : igmp::destination_group(*ip);
    // In a VPC with a config the frame stays inside the sender's subnet:
    // only its NICs get local copies, and only VTEPs hosting one of them
    // are on the flood list (vpc-subnets-routing Requirement 6.7).
    const bool subnets = vpc_config(vni) != nullptr;
    const std::uint64_t subnet = subnets ? snap.lookup(src)->subnet_id : 0;
    std::vector<geneve::NicId> locals;
    std::vector<Ipv6Address> reach;  // remote VTEPs hosting a NIC the frame may reach
    snap.for_each_entry(vni, [&](const MapEntry& e) {
        if (e.nic_id == src || (subnets && e.subnet_id != subnet)) {
            return;
        }
        if (snap.is_local(e.nic_id)) {
            if (listed == nullptr || joined(e.nic_id, group)) {
                locals.push_back(e.nic_id);
            }
        } else if (std::ranges::find(reach, e.owner_vtep) == reach.end()) {
            reach.push_back(e.owner_vtep);
        }
    });
    std::vector<Ipv6Address> vteps;
    if (listed == nullptr) {
        vteps = std::move(reach);
    } else {
        // A listed group's VTEPs; with subnets only those the subnet reaches.
        std::ranges::copy_if(*listed, std::back_inserter(vteps), [&](const Ipv6Address& v) {
            return v != snap.local_vtep() &&
                   (!subnets || std::ranges::find(reach, v) != reach.end());
        });
    }
    if (vteps.size() > policy.max_remote_vteps) {
        ++meter.drop_fanout;
        ++_counters.tx_drop_group;
        return;
    }
    if (!take_tokens(state.bucket, policy, frame.size())) {
        ++meter.drop_rate;
        ++_counters.tx_drop_group;
        return;
    }

    ++_counters.tx_flooded;
    if (listed != nullptr) {
        ++_counters.tx_replicas_pruned;
    }
    ++meter.frames;
    meter.bytes += frame.size();
    for (const geneve::NicId nic : locals) {
        if (ip != nullptr && !secure(nic, *snap.lookup(nic), security::Direction::inbound, *ip,
                                     true, _counters.tx_drop_security)) {
            continue;
        }
        if (deliver(nic, frame)) {
            ++_counters.tx_replicas_local;
            ++meter.replicas_local;
            meter.replica_bytes_local += frame.size();
        }
    }
    for (const Ipv6Address& vtep : vteps) {
        _underlay->send({.vtep = vtep,
                         .vni = vni,
                         .nics = {.src = src, .dst = geneve::nic_broadcast},
                         .frame = frame});
        ++_counters.tx_replicas_remote;
        ++meter.replicas_remote;
        meter.replica_bytes_remote += frame.size();
    }
}

auto VSwitch::receive(const geneve::Packet& packet, const Ipv6Address& outer_src)
    -> std::expected<geneve::NicId, PolicyError> {
    ++_counters.rx_frames;
    const auto snap = _mappings->snapshot();
    const VpcConfig* const cfg = vpc_config(packet.vni);
    // Edges send only gateway-sourced frames, and only edges may
    // (vpc-internet-gateways Requirement 3.5): neither meets check_ingress,
    // whose source is a mapped NIC.
    if (packet.nics && (std::ranges::binary_search(_edges, outer_src) ||
                        (cfg != nullptr && cfg->gateway(packet.nics->src.value) != nullptr))) {
        receive_gateway(*snap, packet, outer_src, vpc_state(packet.vni));
        return packet.nics->dst;
    }
    // A lookup VNI's unknown source NIC is looked up before anything
    // judges it (Requirement 7.4): check_ingress would drop it as unknown.
    if (packet.nics && !snap->lookup(packet.nics->src) && _lookup.receive &&
        lookup_vni(packet.vni) &&
        _lookup.receive({.vni = packet.vni, .query = proto::lookup_nic(packet.nics->src.value)},
                        packet, outer_src)) {
        ++_counters.rx_lookup_held;
        return packet.nics->dst;
    }
    const GatewayView view{*snap, packet.vni, cfg};
    const auto dst = check_ingress(packet, outer_src, view);
    if (!dst) {
        ++_counters.rx_drop_policy.at(static_cast<std::size_t>(dst.error()));
        return dst;
    }
    // In a VPC with a config, judged by this VTEP's own mapping and config:
    // the source NIC must be in a known subnet, and a switched frame stays
    // inside it (vpc-subnets-routing Requirements 2.6 and 6.4).
    const bool subnets = cfg != nullptr;
    std::optional<NicBinding> src_binding;
    if (subnets) {
        src_binding = snap->lookup(packet.nics->src);
        if (!src_binding || subnet_of(*src_binding) == nullptr) {
            ++_counters.rx_drop_no_subnet;
            return dst;
        }
    }
    const std::uint64_t subnet = src_binding ? src_binding->subnet_id : 0;
    // A routed frame: check_ingress accepted the gateway MAC as its source
    // only because this VTEP holds a config with that MAC (Requirement
    // 6.5). The router never replicates, and this VTEP's own lookup must
    // lead to the same NIC.
    const bool routed = subnets && mac_at(packet.inner, src_mac_offset) == cfg->gateway_mac;
    if (routed &&
        (*dst == geneve::nic_broadcast || !routed_to(*snap, packet, *src_binding, *dst))) {
        ++_counters.rx_drop_route_mismatch;
        return dst;
    }
    if (*dst == geneve::nic_broadcast) {
        // The source NIC's subnet's policy: a subnet that has not opted in
        // takes no group traffic from its own members elsewhere either.
        // (check_ingress found the source NIC; src_binding is only looked
        // up for a VNI with a config.)
        const auto source = src_binding ? src_binding : snap->lookup(packet.nics->src);
        const GroupPolicy* const policy =
            policy_for(packet.vni, source ? source->subnet_id : std::uint64_t{0});
        if (policy == nullptr || !admits(*policy, mac_at(packet.inner, dst_mac_offset))) {
            ++_counters.rx_drop_group;
            return dst;
        }
        std::optional<packet::ParsedPacket> ip;
        if (!inner_allowed(packet, *dst, &ip)) {
            return dst;
        }
        // A listed group reaches only the local NICs that joined it.
        const bool listed = listed_vteps(packet.vni, ip ? &*ip : nullptr) != nullptr;
        const igmp::Group group = ip ? igmp::destination_group(*ip) : igmp::Group{};
        snap->for_each_entry(packet.vni, [&](const MapEntry& e) {
            if (!snap->is_local(e.nic_id) || (subnets && e.subnet_id != subnet) ||
                (listed && !joined(e.nic_id, group))) {
                return;
            }
            // Each receiver's inbound rules, without tracking.
            if (ip && !secure(e.nic_id, *snap->lookup(e.nic_id), security::Direction::inbound, *ip,
                              true, _counters.rx_drop_security)) {
                return;
            }
            if (deliver(e.nic_id, packet.inner)) {
                ++_counters.rx_delivered;
            }
        });
        return dst;
    }
    if (subnets && !routed && snap->lookup(*dst)->subnet_id != subnet) {
        ++_counters.rx_drop_cross_subnet;
        return dst;
    }
    std::optional<packet::ParsedPacket> ip;
    if (!inner_allowed(packet, *dst, &ip)) {
        return dst;
    }
    RxPort* const p = port(*dst);
    if (p == nullptr) {
        ++_counters.rx_drop_unattached;
        return dst;
    }
    // The destination's inbound rules, judged by this VTEP's own mapping
    // (vpc-security-groups Requirements 3.2, 3.3 and 6.4).
    if (ip && !secure(*dst, *snap->lookup(*dst), security::Direction::inbound, *ip, false,
                      _counters.rx_drop_security)) {
        return dst;
    }
    if (deliver_to(*p, packet.inner)) {
        ++_counters.rx_delivered;
    }
    return dst;
}

auto VSwitch::inner_allowed(const geneve::Packet& packet, geneve::NicId dst,
                            std::optional<packet::ParsedPacket>* parsed) -> bool {
    const std::uint16_t type = packet::ethertype(packet.inner);
    if (type == neighbor::ethertype_arp) {
        return true;
    }
    if (type != neighbor::ethertype_ipv4 && type != neighbor::ethertype_ipv6) {
        ++_counters.rx_drop_ethertype;
        return false;
    }
    const auto pkt = packet::parse(packet.inner);
    if (!pkt) {
        ++_counters.rx_drop_malformed;
        return false;
    }
    // No local-only sources here: link-local and unspecified sources are
    // never forwarded (Requirement 11.4), so a peer sending one is wrong.
    // A NIC whose mapping turns its check off may send from, and receive
    // for, addresses it does not own (Requirement 11.10); judged by this
    // VTEP's own mapping, like everything else here.
    const auto snap = _mappings->snapshot();
    const auto src_binding = snap->lookup(packet.nics->src);
    const bool src_checked = !src_binding || src_binding->source_dest_check;
    if (src_checked && owner(packet.vni, *pkt, true) != packet.nics->src) {
        ++_counters.rx_drop_ip_spoofed;
        return false;
    }
    const auto dst_binding = dst == geneve::nic_broadcast ? std::nullopt : snap->lookup(dst);
    const bool dst_ok = dst == geneve::nic_broadcast ? ip_multicast_destination(*pkt)
                        : dst_binding && !dst_binding->source_dest_check
                            ? true
                            : owner(packet.vni, *pkt, false) == dst;
    if (!dst_ok) {
        ++_counters.rx_drop_ip_dst;
        return false;
    }
    if (parsed != nullptr) {
        *parsed = *pkt;
    }
    return true;
}

}  // namespace ak::oar::net
