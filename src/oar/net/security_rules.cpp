// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/security_rules.hpp"

#include <algorithm>
#include <tuple>

namespace ak::oar::net::security {

namespace {

namespace pk = packet;

constexpr std::uint16_t max_port = 0xFFFF;
constexpr std::size_t bits_per_byte = 8;

auto group_entry(const proto::SecurityPolicy& policy, std::uint64_t id) noexcept
    -> const proto::SecurityGroup* {
    const auto it =
        std::ranges::lower_bound(policy.groups, id, {}, &proto::SecurityGroup::group_id);
    return it != policy.groups.end() && it->group_id == id ? &*it : nullptr;
}

auto rules_of(const proto::SecurityGroup& g, Direction d) noexcept
    -> const std::vector<proto::SecurityRule>& {
    return d == Direction::inbound ? g.inbound : g.outbound;
}

// Whether the first `length` bits of `prefix` and `address` agree.
auto prefix_matches(std::span<const std::byte> prefix, std::size_t length,
                    std::span<const std::byte> address) noexcept -> bool {
    const std::size_t whole = length / bits_per_byte;
    if (!std::equal(prefix.begin(), prefix.begin() + static_cast<std::ptrdiff_t>(whole),
                    address.begin())) {
        return false;
    }
    const std::size_t rest = length % bits_per_byte;
    if (rest == 0) {
        return true;
    }
    const auto mask = static_cast<std::uint8_t>(0xFFU << (bits_per_byte - rest));
    return ((std::to_integer<std::uint8_t>(prefix[whole]) ^
             std::to_integer<std::uint8_t>(address[whole])) &
            mask) == 0;
}

auto icmp_selector_matches(std::uint16_t want, std::uint8_t have) noexcept -> bool {
    return want == proto::security_icmp_any || want == have;
}

auto is_icmp(std::uint8_t protocol) noexcept -> bool {
    return protocol == proto::security_protocol_icmp || protocol == proto::security_protocol_icmpv6;
}

auto family_of(std::uint8_t wire_family) noexcept -> pk::IpFamily {
    return wire_family == proto::security_family_ipv6 ? pk::IpFamily::ipv6 : pk::IpFamily::ipv4;
}

// Whether the protocol and selector of a rule (protocol number, the
// all-protocols flag, from, to) match `v`.
auto selector_matches(std::uint8_t protocol, bool all_protocols, std::uint16_t from,
                      std::uint16_t to, const PacketView& v) noexcept -> bool {
    if (all_protocols) {
        return true;
    }
    if (protocol != v.protocol) {
        return false;
    }
    switch (protocol) {
        case proto::security_protocol_tcp:
        case proto::security_protocol_udp:
            return v.has_l4 && from <= v.dst_port && v.dst_port <= to;
        case proto::security_protocol_icmp:
        case proto::security_protocol_icmpv6:
            return v.has_l4 && icmp_selector_matches(from, v.icmp_type) &&
                   icmp_selector_matches(to, v.icmp_code);
        default:
            return true;
    }
}

auto any_address(const CompiledRule& r) noexcept -> bool {
    return !r.peer_is_group && r.peer.length == 0;
}

auto rule_key(const CompiledRule& r) noexcept {
    return std::tie(r.protocol, r.from, r.to, r.peer_is_group, r.group_id, r.peer.ipv6,
                    r.peer.length, r.peer.address);
}

// Whether any-address rule `a` matches every packet `r` matches (both in
// the same bucket of the same family).
auto covers(const CompiledRule& a, const CompiledRule& r) noexcept -> bool {
    if (a.protocol != r.protocol) {
        return false;
    }
    if (is_icmp(a.protocol)) {
        return (a.from == proto::security_icmp_any || a.from == r.from) &&
               (a.to == proto::security_icmp_any || a.to == r.to);
    }
    return a.from <= r.from && r.to <= a.to;  // other protocols: both zero
}

// Sorts, drops duplicates and drops rules an any-address rule covers.
auto collapse(std::vector<CompiledRule>& bucket) -> void {
    std::ranges::sort(bucket, [](const CompiledRule& a, const CompiledRule& b) {
        return rule_key(a) < rule_key(b);
    });
    const auto dup = std::ranges::unique(bucket);
    bucket.erase(dup.begin(), dup.end());
    std::vector<CompiledRule> broad;
    std::ranges::copy_if(bucket, std::back_inserter(broad), any_address);
    if (broad.empty()) {
        return;
    }
    std::erase_if(bucket, [&broad](const CompiledRule& r) {
        return std::ranges::any_of(
            broad, [&r](const CompiledRule& a) { return !(a == r) && covers(a, r); });
    });
}

auto full_range(const CompiledRule& r) noexcept -> bool {
    return any_address(r) && r.from == 0 && r.to == max_port;
}

auto finish(CompiledDirection& d) -> void {
    d.all = std::ranges::any_of(d.any_protocol, any_address);
    if (d.all) {
        d = CompiledDirection{};
        d.all = true;
        d.tcp_all = true;
        d.udp_all = true;
        return;
    }
    for (auto* bucket : {&d.tcp, &d.udp, &d.icmp, &d.other, &d.any_protocol}) {
        collapse(*bucket);
    }
    d.tcp_all = std::ranges::any_of(d.tcp, full_range);
    d.udp_all = std::ranges::any_of(d.udp, full_range);
}

auto bucket_for(CompiledDirection& d, const proto::SecurityRule& r) -> std::vector<CompiledRule>& {
    if (r.all_protocols()) {
        return d.any_protocol;
    }
    switch (r.protocol) {
        case proto::security_protocol_tcp:
            return d.tcp;
        case proto::security_protocol_udp:
            return d.udp;
        case proto::security_protocol_icmp:
        case proto::security_protocol_icmpv6:
            return d.icmp;
        default:
            return d.other;
    }
}

auto compiled(const proto::SecurityRule& r) -> CompiledRule {
    CompiledRule c{.peer = {},
                   .group_id = r.peer_group(),
                   .peer_is_group = r.peer_is_group(),
                   .from = r.from,
                   .to = r.to,
                   .protocol = r.all_protocols() ? std::uint8_t{0} : r.protocol};
    if (!c.peer_is_group) {
        c.peer.ipv6 = r.family == proto::security_family_ipv6;
        c.peer.length = r.length;
        std::ranges::copy(r.peer, c.peer.address.begin());
    }
    return c;
}

auto add_direction(CompiledDirection& four, CompiledDirection& six,
                   const std::vector<proto::SecurityRule>& rules) -> void {
    for (const auto& r : rules) {
        const CompiledRule c = compiled(r);
        if (r.peer_is_group()) {
            bucket_for(four, r).push_back(c);
            bucket_for(six, r).push_back(c);
        } else if (family_of(r.family) == pk::IpFamily::ipv4) {
            bucket_for(four, r).push_back(c);
        } else {
            bucket_for(six, r).push_back(c);
        }
    }
}

auto peer_matches(const CompiledRule& r, const PacketView& v,
                  std::span<const std::uint64_t> remote_groups) noexcept -> bool {
    if (r.peer_is_group) {
        return std::ranges::binary_search(remote_groups, r.group_id);
    }
    // compile() put the rule in its family's direction already.
    return prefix_matches(r.peer.address, r.peer.length, v.remote);
}

auto scan(const std::vector<CompiledRule>& bucket, const PacketView& v,
          std::span<const std::uint64_t> remote_groups, bool all_protocols) noexcept -> bool {
    return std::ranges::any_of(bucket, [&](const CompiledRule& r) {
        return selector_matches(r.protocol, all_protocols, r.from, r.to, v) &&
               peer_matches(r, v, remote_groups);
    });
}

}  // namespace

auto to_string(CompileError e) noexcept -> const char* {
    switch (e) {
        case CompileError::missing_group:
            return "missing_group";
        case CompileError::too_many_rules:
            return "too_many_rules";
    }
    return "unknown";
}

auto view(const pk::ParsedPacket& p, Direction d) noexcept -> PacketView {
    PacketView v{.family = p.family, .protocol = p.protocol, .has_l4 = p.l4.has_value()};
    if (p.l4) {
        v.dst_port = p.l4->dst_port;
        v.icmp_type = p.l4->icmp_type;
        v.icmp_code = p.l4->icmp_code;
    }
    const bool remote_is_source = d == Direction::inbound;
    if (p.family == pk::IpFamily::ipv4) {
        const auto& a = remote_is_source ? p.src4 : p.dst4;
        std::ranges::copy(a, v.remote.begin());
    } else {
        v.remote = remote_is_source ? p.src6 : p.dst6;
    }
    return v;
}

auto member_groups(const proto::SecurityPolicy& policy, std::uint64_t nic) noexcept
    -> std::span<const std::uint64_t> {
    const auto it =
        std::ranges::lower_bound(policy.members, nic, {}, &proto::SecurityMember::nic_id);
    if (it == policy.members.end() || it->nic_id != nic) {
        return {};
    }
    return it->groups;
}

auto compile(const proto::SecurityPolicy& policy, std::span<const std::uint64_t> groups)
    -> std::expected<CompiledRules, CompileError> {
    if (auto ok = naive::check(policy, groups); !ok) {
        return std::unexpected(ok.error());
    }
    CompiledRules out;
    for (const std::uint64_t id : groups) {
        const auto* g = group_entry(policy, id);
        add_direction(out.inbound4, out.inbound6, g->inbound);
        add_direction(out.outbound4, out.outbound6, g->outbound);
    }
    for (auto* d : {&out.inbound4, &out.inbound6, &out.outbound4, &out.outbound6}) {
        finish(*d);
    }
    return out;
}

auto allows(const CompiledDirection& d, const PacketView& v,
            std::span<const std::uint64_t> remote_groups) noexcept -> bool {
    if (d.all) {
        return true;
    }
    const std::vector<CompiledRule>* bucket = &d.other;
    switch (v.protocol) {
        case proto::security_protocol_tcp:
            if (d.tcp_all && v.has_l4) {
                return true;
            }
            bucket = &d.tcp;
            break;
        case proto::security_protocol_udp:
            if (d.udp_all && v.has_l4) {
                return true;
            }
            bucket = &d.udp;
            break;
        case proto::security_protocol_icmp:
        case proto::security_protocol_icmpv6:
            bucket = &d.icmp;
            break;
        default:
            break;
    }
    return scan(*bucket, v, remote_groups, false) || scan(d.any_protocol, v, remote_groups, true);
}

namespace naive {

auto check(const proto::SecurityPolicy& policy, std::span<const std::uint64_t> groups)
    -> std::expected<void, CompileError> {
    std::size_t in = 0;
    std::size_t out = 0;
    for (const std::uint64_t id : groups) {
        const auto* g = group_entry(policy, id);
        if (g == nullptr) {
            return std::unexpected(CompileError::missing_group);
        }
        in += g->inbound.size();
        out += g->outbound.size();
    }
    if (in > proto::max_nic_rules_per_direction || out > proto::max_nic_rules_per_direction) {
        return std::unexpected(CompileError::too_many_rules);
    }
    return {};
}

auto allows(const proto::SecurityPolicy& policy, std::span<const std::uint64_t> groups, Direction d,
            const PacketView& v, std::span<const std::uint64_t> remote_groups) -> bool {
    for (const std::uint64_t id : groups) {
        const auto* g = group_entry(policy, id);
        if (g == nullptr) {
            continue;
        }
        for (const auto& r : rules_of(*g, d)) {
            bool peer = false;
            if (r.peer_is_group()) {
                peer = std::ranges::find(remote_groups, r.peer_group()) != remote_groups.end();
            } else {
                const std::size_t bytes =
                    family_of(r.family) == pk::IpFamily::ipv4 ? 4 : proto::security_peer_size;
                peer = family_of(r.family) == v.family &&
                       prefix_matches(std::span{r.peer}.first(bytes), r.length,
                                      std::span{v.remote}.first(bytes));
            }
            if (peer && selector_matches(r.protocol, r.all_protocols(), r.from, r.to, v)) {
                return true;
            }
        }
    }
    return false;
}

auto all(const proto::SecurityPolicy& policy, std::span<const std::uint64_t> groups, Direction d,
         pk::IpFamily f) -> bool {
    for (const std::uint64_t id : groups) {
        const auto* g = group_entry(policy, id);
        if (g == nullptr) {
            continue;
        }
        for (const auto& r : rules_of(*g, d)) {
            if (r.all_protocols() && !r.peer_is_group() && r.length == 0 &&
                family_of(r.family) == f) {
                return true;
            }
        }
    }
    return false;
}

auto all_ports(const proto::SecurityPolicy& policy, std::span<const std::uint64_t> groups,
               Direction d, pk::IpFamily f, std::uint8_t protocol) -> bool {
    if (all(policy, groups, d, f)) {
        return true;
    }
    for (const std::uint64_t id : groups) {
        const auto* g = group_entry(policy, id);
        if (g == nullptr) {
            continue;
        }
        for (const auto& r : rules_of(*g, d)) {
            if (!r.all_protocols() && r.protocol == protocol && !r.peer_is_group() &&
                r.length == 0 && family_of(r.family) == f && r.from == 0 && r.to == max_port) {
                return true;
            }
        }
    }
    return false;
}

}  // namespace naive

}  // namespace ak::oar::net::security
