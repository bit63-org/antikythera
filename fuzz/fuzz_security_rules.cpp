// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Differential fuzzer for the security group rule compiler
// (.kiro/specs/vpc-security-groups/ Requirement 8.1, task 3).
//
// The input builds a policy of up to eight groups (IDs 1-8) with random
// rules, a NIC's memberships (which may name groups the policy lacks),
// then packets with a remote owner's memberships. compile() must refuse
// exactly what security_rules_naive refuses; otherwise, for every packet,
// direction and family, the compiled evaluator must give the naive
// answer, and the untracked flags must equal the naive tests. Rules are
// drawn from small pools of addresses and prefixes so that peers match
// often, and need not be canonical: the compiler does not rely on order.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "oar/net/security_rules.hpp"
#include "proto/security_policy.hpp"

namespace {

namespace pk = ak::oar::net::packet;
namespace sec = ak::oar::net::security;
namespace proto = ak::proto;

class Input {
public:
    explicit Input(std::span<const std::uint8_t> data) : _data(data) {}
    auto byte() -> std::uint8_t {
        if (_at >= _data.size()) {
            _done = true;
            return 0;
        }
        return _data[_at++];
    }
    auto u16() -> std::uint16_t {
        const auto hi = byte();
        return static_cast<std::uint16_t>((unsigned{hi} << 8U) | byte());
    }
    [[nodiscard]] auto done() const noexcept -> bool { return _done; }

private:
    std::span<const std::uint8_t> _data;
    std::size_t _at{0};
    bool _done{false};
};

constexpr std::uint8_t pool_size = 8;
constexpr std::uint16_t any = proto::security_icmp_any;

// One of a few addresses per family, so prefixes and packets overlap.
auto address(std::uint8_t pick, bool ipv6) -> ak::oar::net::Ipv6Address {
    ak::oar::net::Ipv6Address a{};
    if (ipv6) {
        a[0] = std::byte{0xFD};
        a[1] = std::byte{static_cast<std::uint8_t>(pick & 1U)};
        a[15] = std::byte{static_cast<std::uint8_t>(pick >> 1U)};
    } else {
        a[0] = std::byte{10};
        a[1] = std::byte{static_cast<std::uint8_t>(pick & 1U)};
        a[3] = std::byte{static_cast<std::uint8_t>(pick >> 1U)};
    }
    return a;
}

// Clears every bit of `a` past `length`.
auto mask(ak::oar::net::Ipv6Address a, std::size_t length) -> ak::oar::net::Ipv6Address {
    for (std::size_t i = 0; i < a.size(); ++i) {
        const std::size_t first = i * 8;
        if (first >= length) {
            a[i] = std::byte{0};
        } else if (first + 8 > length) {
            a[i] &= static_cast<std::byte>(0xFFU << (8 - (length - first)));
        }
    }
    return a;
}

auto selector(Input& in, std::uint8_t protocol, proto::SecurityRule& r) -> void {
    switch (protocol) {
        case proto::security_protocol_tcp:
        case proto::security_protocol_udp: {
            const auto choice = in.byte() % 4;
            if (choice == 0) {
                r.from = 0;
                r.to = 0xFFFF;
            } else {
                const auto a = static_cast<std::uint16_t>(in.byte() % 16);
                const auto b = static_cast<std::uint16_t>(in.byte() % 16);
                r.from = std::min(a, b);
                r.to = choice == 1 ? r.from : std::max(a, b);
            }
            break;
        }
        case proto::security_protocol_icmp:
        case proto::security_protocol_icmpv6: {
            const auto t = in.byte();
            r.from = (t & 0x80U) != 0 ? any : static_cast<std::uint16_t>(t % 4);
            r.to =
                (t & 0x40U) != 0 || r.from == any ? any : static_cast<std::uint16_t>((t >> 2U) % 4);
            break;
        }
        default:
            break;
    }
}

auto rule(Input& in) -> proto::SecurityRule {
    proto::SecurityRule r{};
    const auto kind = in.byte();
    constexpr std::uint8_t protocols[] = {
        proto::security_protocol_tcp, proto::security_protocol_udp, proto::security_protocol_icmp,
        proto::security_protocol_icmpv6, 47};
    const bool all = (kind % 6) == 5;
    if (all) {
        r.flags = proto::security_rule_all_protocols;
    } else {
        r.protocol = protocols[kind % 6];
        selector(in, r.protocol, r);
    }
    const auto peer = in.byte();
    if ((peer & 0x80U) != 0) {
        r.flags |= proto::security_rule_peer_group;
        r.peer = proto::security_group_peer((peer % pool_size) + 1U);
        return r;
    }
    bool ipv6 = (peer & 0x40U) != 0;
    if (r.protocol == proto::security_protocol_icmp) {
        ipv6 = false;
    } else if (r.protocol == proto::security_protocol_icmpv6) {
        ipv6 = true;
    }
    r.family = ipv6 ? proto::security_family_ipv6 : proto::security_family_ipv4;
    const std::size_t width = ipv6 ? 128 : 32;
    constexpr std::uint8_t lengths[] = {0, 8, 16, 255, 255};  // 255: the full width
    const auto l = lengths[(peer >> 3U) % 5];
    r.length = static_cast<std::uint8_t>(l == 255 ? width : l);
    const auto a = mask(address(peer % pool_size, ipv6), r.length);
    std::ranges::copy(a, r.peer.begin());
    return r;
}

auto groups_from(std::uint8_t bits) -> std::vector<std::uint64_t> {
    std::vector<std::uint64_t> out;
    for (std::uint64_t g = 0; g < pool_size; ++g) {
        if ((bits & (1U << g)) != 0) {
            out.push_back(g + 1);
        }
    }
    return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    Input in{{data, size}};
    proto::SecurityPolicy policy{.server_id = 1, .key_id = 1, .vni = 1, .policy_version = 1};
    const auto present = in.byte();
    for (std::uint64_t g = 0; g < pool_size; ++g) {
        if ((present & (1U << g)) == 0) {
            continue;
        }
        proto::SecurityGroup group{.group_id = g + 1};
        const auto counts = in.byte();
        for (unsigned i = 0; i < (counts & 7U); ++i) {
            group.inbound.push_back(rule(in));
        }
        for (unsigned i = 0; i < ((counts >> 4U) & 7U); ++i) {
            group.outbound.push_back(rule(in));
        }
        policy.groups.push_back(std::move(group));
    }
    const auto groups = groups_from(in.byte());
    const auto compiled = sec::compile(policy, groups);
    const auto reference = sec::naive::check(policy, groups);
    if (compiled.has_value() != reference.has_value()) {
        std::abort();
    }
    if (!compiled) {
        if (compiled.error() != reference.error()) {
            std::abort();
        }
        return 0;
    }
    for (const auto d : {sec::Direction::inbound, sec::Direction::outbound}) {
        for (const auto f : {pk::IpFamily::ipv4, pk::IpFamily::ipv6}) {
            const auto& cd = compiled->direction(d, f);
            if (cd.all != sec::naive::all(policy, groups, d, f) ||
                cd.tcp_all !=
                    sec::naive::all_ports(policy, groups, d, f, proto::security_protocol_tcp) ||
                cd.udp_all !=
                    sec::naive::all_ports(policy, groups, d, f, proto::security_protocol_udp)) {
                std::abort();
            }
        }
    }
    while (!in.done()) {
        const auto shape = in.byte();
        const bool ipv6 = (shape & 1U) != 0;
        constexpr std::uint8_t protocols[] = {6, 17, 1, 58, 47, 50};
        sec::PacketView v{.family = ipv6 ? pk::IpFamily::ipv6 : pk::IpFamily::ipv4,
                          .protocol = protocols[(shape >> 1U) % 6],
                          .has_l4 = (shape & 0x80U) == 0,
                          .dst_port = static_cast<std::uint16_t>(in.u16() % 20),
                          .icmp_type = static_cast<std::uint8_t>(in.byte() % 5),
                          .icmp_code = static_cast<std::uint8_t>(in.byte() % 5),
                          .remote = address(in.byte() % pool_size, ipv6)};
        if (v.dst_port == 19) {
            v.dst_port = 0xFFFF;
        }
        // ICMP in the other family has no header, as the parser leaves it.
        if ((v.protocol == 1 && ipv6) || (v.protocol == 58 && !ipv6)) {
            v.has_l4 = false;
        }
        const auto remote = groups_from(in.byte());
        const auto d = (shape & 0x40U) != 0 ? sec::Direction::inbound : sec::Direction::outbound;
        if (sec::allows(compiled->direction(d, v.family), v, remote) !=
            sec::naive::allows(policy, groups, d, v, remote)) {
            std::abort();
        }
    }
    return 0;
}
