// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/security_engine.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <cstdlib>
#include <utility>

namespace ak::oar::net::security {

namespace pk = packet;

namespace {

constexpr std::uint8_t icmpv6_neighbor_solicitation = 135;
constexpr std::uint8_t icmpv6_neighbor_advertisement = 136;
constexpr std::uint32_t max_local_nics = 0x1'0000;

auto opposite(Direction d) noexcept -> Direction {
    return d == Direction::inbound ? Direction::outbound : Direction::inbound;
}

auto echo(const pk::ParsedPacket& p) noexcept -> bool {
    if (!p.l4) {
        return false;
    }
    const auto t = p.l4->icmp_type;
    if (p.family == pk::IpFamily::ipv4 && p.protocol == pk::ipproto_icmp) {
        return t == pk::icmp_echo_request || t == pk::icmp_echo_reply;
    }
    if (p.family == pk::IpFamily::ipv6 && p.protocol == pk::ipproto_icmpv6) {
        return t == pk::icmpv6_echo_request || t == pk::icmpv6_echo_reply;
    }
    return false;
}

auto address(const pk::ParsedPacket& p, bool source) noexcept -> Ipv6Address {
    if (p.family == pk::IpFamily::ipv6) {
        return source ? p.src6 : p.dst6;
    }
    Ipv6Address a{};
    std::ranges::copy(source ? p.src4 : p.dst4, a.begin());
    return a;
}

auto fragment_key(std::uint16_t index, Direction d, const pk::ParsedPacket& p) noexcept
    -> FragmentKey {
    return {.nic = index,
            .direction = d,
            .family = p.family,
            .protocol = p.protocol,
            .src = address(p, true),
            .dst = address(p, false),
            .id = p.fragment_id};
}

auto tracking_for(const proto::SecurityPolicy* policy, std::uint64_t nic,
                  std::uint32_t default_flows) -> NicTracking {
    NicTracking t{.max_flows = default_flows};
    if (policy == nullptr) {
        return t;
    }
    const auto it =
        std::ranges::lower_bound(policy->tracking, nic, {}, &proto::SecurityTracking::nic_id);
    if (it == policy->tracking.end() || it->nic_id != nic) {
        return t;
    }
    t.tcp_established = it->tcp_established;
    t.udp_stream = it->udp_stream;
    t.udp = it->udp;
    if (it->max_flows != 0) {
        t.max_flows = it->max_flows;
    }
    return t;
}

auto from(CompileError e) noexcept -> SetPolicyError {
    return e == CompileError::missing_group ? SetPolicyError::missing_group
                                            : SetPolicyError::too_many_rules;
}

}  // namespace

auto to_string(Verdict v) noexcept -> const char* {
    switch (v) {
        case Verdict::allow:
            return "allow";
        case Verdict::drop_rule:
            return "drop_rule";
        case Verdict::drop_no_group:
            return "drop_no_group";
        case Verdict::drop_fragment:
            return "drop_fragment";
        case Verdict::drop_flow_limit:
            return "drop_flow_limit";
        case Verdict::drop_flow_budget:
            return "drop_flow_budget";
    }
    return "unknown";
}

auto to_string(SetPolicyError e) noexcept -> const char* {
    switch (e) {
        case SetPolicyError::vni_mismatch:
            return "policy names another VNI";
        case SetPolicyError::missing_group:
            return "a local NIC is in a group the policy does not carry";
        case SetPolicyError::too_many_rules:
            return "a local NIC's groups hold too many rules";
    }
    return "unknown";
}

auto exempt(const pk::ParsedPacket& p) noexcept -> bool {
    return p.family == pk::IpFamily::ipv6 && p.protocol == pk::ipproto_icmpv6 && p.l4 &&
           (p.l4->icmp_type == icmpv6_neighbor_solicitation ||
            p.l4->icmp_type == icmpv6_neighbor_advertisement);
}

auto untracked(const CompiledRules& rules, pk::IpFamily f, std::uint8_t protocol) noexcept -> bool {
    const auto& in = rules.direction(Direction::inbound, f);
    const auto& out = rules.direction(Direction::outbound, f);
    if (protocol == pk::ipproto_tcp) {
        return in.tcp_all && out.tcp_all;  // compile() sets tcp_all with all
    }
    if (protocol == pk::ipproto_udp) {
        return in.udp_all && out.udp_all;
    }
    return false;
}

auto flow_key(std::uint16_t index, Direction d, const pk::ParsedPacket& p) noexcept -> FlowKey {
    const bool outbound = d == Direction::outbound;
    FlowKey k{.nic = index,
              .family = p.family,
              .protocol = p.protocol,
              .local = address(p, outbound),
              .remote = address(p, !outbound)};
    if (!p.l4) {
        return k;
    }
    if (p.protocol == pk::ipproto_tcp || p.protocol == pk::ipproto_udp) {
        k.local_port = outbound ? p.l4->src_port : p.l4->dst_port;
        k.remote_port = outbound ? p.l4->dst_port : p.l4->src_port;
    } else if (echo(p)) {
        k.local_port = p.l4->icmp_id;
    }
    return k;
}

auto random_sip_key() -> SipKey {
    SipKey key{};
    if (RAND_bytes(reinterpret_cast<unsigned char*>(key.data()), static_cast<int>(sizeof(key))) !=
        1) {
        std::abort();
    }
    return key;
}

SecurityEngine::SecurityEngine(FlowTableConfig config, const SipKey& key)
    : _config(config), _flows(config, key) {}

auto SecurityEngine::set_policy(std::uint32_t vni,
                                std::shared_ptr<const proto::SecurityPolicy> policy,
                                std::span<const std::uint64_t> local_nics)
    -> std::expected<void, SetPolicyError> {
    if (policy) {
        if (policy->vni != vni) {
            return std::unexpected(SetPolicyError::vni_mismatch);
        }
        // A stream VNI keeps its member source across policy changes.
        std::shared_ptr<const MemberSource> members;
        if (const auto it = _policies.find(vni); it != _policies.end()) {
            members = it->second.members;
        }
        for (const std::uint64_t nic : local_nics) {
            const auto groups = members ? members->member_groups(nic) : member_groups(*policy, nic);
            if (groups.empty()) {
                continue;
            }
            if (auto ok = naive::check(*policy, groups); !ok) {
                return std::unexpected(from(ok.error()));
            }
        }
        _policies.insert_or_assign(vni,
                                   VniPolicy{std::move(policy), ++_generation, std::move(members)});
    } else {
        _policies.erase(vni);
    }
    for (const std::uint64_t nic : local_nics) {
        if (const auto it = _nics.find(nic); it != _nics.end()) {
            sync(nic, it->second, vni);
        }
    }
    return {};
}

auto SecurityEngine::policy(std::uint32_t vni) const -> const proto::SecurityPolicy* {
    const auto it = _policies.find(vni);
    return it == _policies.end() ? nullptr : it->second.policy.get();
}

auto SecurityEngine::groups_of(const VniPolicy& p, std::uint64_t nic)
    -> std::span<const std::uint64_t> {
    if (p.members) {
        return p.members->member_groups(nic);
    }
    return p.policy ? member_groups(*p.policy, nic) : std::span<const std::uint64_t>{};
}

auto SecurityEngine::check_members(const proto::SecurityPolicy& policy, const MemberSource& members,
                                   std::span<const std::uint64_t> local_nics)
    -> std::expected<void, SetPolicyError> {
    for (const std::uint64_t nic : local_nics) {
        const auto groups = members.member_groups(nic);
        if (groups.empty()) {
            continue;
        }
        if (auto ok = naive::check(policy, groups); !ok) {
            return std::unexpected(from(ok.error()));
        }
    }
    return {};
}

auto SecurityEngine::set_members(std::uint32_t vni, std::shared_ptr<const MemberSource> members,
                                 std::span<const std::uint64_t> local_nics) -> void {
    auto& p = _policies[vni];
    p.members = std::move(members);
    p.generation = ++_generation;
    if (!p.policy && !p.members) {
        _policies.erase(vni);
    }
    for (const std::uint64_t nic : local_nics) {
        if (const auto it = _nics.find(nic); it != _nics.end()) {
            sync(nic, it->second, vni);
        }
    }
}

auto SecurityEngine::attach(std::uint64_t nic) -> void {
    detach(nic);
    std::uint16_t index = 0;
    if (!_free_indexes.empty()) {
        index = _free_indexes.back();
        _free_indexes.pop_back();
    } else if (_next_index < max_local_nics) {
        index = static_cast<std::uint16_t>(_next_index++);
    } else {
        return;  // more NICs than flow keys can name: it stays unattached, fail closed
    }
    NicState state;
    state.index = index;
    _nics.insert_or_assign(nic, std::move(state));
    _by_index.insert_or_assign(index, nic);
}

auto SecurityEngine::detach(std::uint64_t nic) -> void {
    const auto it = _nics.find(nic);
    if (it == _nics.end()) {
        return;
    }
    _flows.remove_nic(it->second.index);
    _by_index.erase(it->second.index);
    _free_indexes.push_back(it->second.index);
    _nics.erase(it);
}

auto SecurityEngine::attached(std::uint64_t nic) const -> bool {
    return _nics.contains(nic);
}

auto SecurityEngine::unenforced(std::uint64_t nic) -> void {
    const auto it = _nics.find(nic);
    if (it != _nics.end() && it->second.may_hold_flows) {
        flush(it->second);
    }
}

auto SecurityEngine::flush(NicState& n) -> void {
    _flows.flush(n.index);
    n.may_hold_flows = false;
}

auto SecurityEngine::sync(std::uint64_t nic, NicState& n, std::uint32_t vni) -> void {
    const auto it = _policies.find(vni);
    const proto::SecurityPolicy* const policy =
        it == _policies.end() ? nullptr : it->second.policy.get();
    const std::uint64_t generation = it == _policies.end() ? 0 : it->second.generation;
    if (n.synced && n.vni == vni && n.generation == generation) {
        return;
    }
    // Without a policy there are no rules, so no group can be served.
    const auto groups = it == _policies.end() || policy == nullptr
                            ? std::span<const std::uint64_t>{}
                            : groups_of(it->second, nic);
    if (!n.synced || n.vni != vni || !std::ranges::equal(groups, n.groups)) {
        flush(n);  // membership changed: Requirement 2.8
        n.groups.assign(groups.begin(), groups.end());
    }
    n.rules.reset();
    if (!groups.empty()) {
        if (auto compiled = compile(*policy, groups); compiled) {
            n.rules = std::move(*compiled);
        }  // else no rules: a NIC the policy cannot serve is denied, fail closed
    }
    _flows.set_nic(n.index, tracking_for(policy, nic, _config.default_nic_flows));
    n.synced = true;
    n.vni = vni;
    n.generation = generation;
}

auto SecurityEngine::remote_groups(std::uint32_t vni, std::uint64_t owner) const
    -> std::span<const std::uint64_t> {
    if (owner == 0) {
        return {};
    }
    const auto it = _policies.find(vni);
    return it == _policies.end() ? std::span<const std::uint64_t>{} : groups_of(it->second, owner);
}

auto SecurityEngine::count(NicState& n, Direction d, Verdict v) -> Verdict {
    SecurityMeter& m = n.meter;
    const bool out = d == Direction::outbound;
    switch (v) {
        case Verdict::allow:
            ++(out ? m.allowed_out : m.allowed_in);
            break;
        case Verdict::drop_rule:
            ++(out ? m.drop_out_rule : m.drop_in_rule);
            break;
        case Verdict::drop_no_group:
            ++m.drop_no_group;
            break;
        case Verdict::drop_fragment:
            ++m.drop_fragment;
            break;
        case Verdict::drop_flow_limit:
            ++m.drop_flow_limit;
            break;
        case Verdict::drop_flow_budget:
            ++m.drop_flow_budget;
            break;
    }
    return v;
}

auto SecurityEngine::related(const NicState& n, Direction d, const pk::ParsedPacket& p,
                             Seconds now) const -> bool {
    if (!pk::is_icmp_error(p)) {
        return false;
    }
    const auto quoted = pk::parse_quoted(p);
    if (!quoted) {
        return false;
    }
    // The NIC receiving an error sent the quoted packet, and the reverse.
    const Direction q = opposite(d);
    if (n.rules && untracked(*n.rules, quoted->family, quoted->protocol)) {
        return true;
    }
    return _flows.contains(flow_key(n.index, q, *quoted), now);
}

auto SecurityEngine::check(std::uint64_t nic, std::uint32_t vni, Direction d,
                           const pk::ParsedPacket& p, std::uint64_t remote_owner, Seconds now)
    -> Verdict {
    const auto it = _nics.find(nic);
    if (it == _nics.end()) {
        return Verdict::drop_no_group;
    }
    NicState& n = it->second;
    sync(nic, n, vni);
    if (!n.rules) {
        return count(n, d, Verdict::drop_no_group);
    }
    const bool fragment = p.fragment;
    if (fragment && !p.first_fragment) {
        return count(n, d,
                     _flows.fragment_known(fragment_key(n.index, d, p), now)
                         ? Verdict::allow
                         : Verdict::drop_fragment);
    }
    const auto allowed = [&] {
        if (fragment) {
            _flows.note_fragment(fragment_key(n.index, d, p), now);
        }
        return count(n, d, Verdict::allow);
    };
    if (untracked(*n.rules, p.family, p.protocol)) {
        return allowed();
    }
    const FlowKey key = flow_key(n.index, d, p);
    const std::uint8_t flags = p.l4 ? p.l4->tcp_flags : 0;
    if (_flows.track(key, d, flags, now) || related(n, d, p, now)) {
        return allowed();
    }
    if (!allows(n.rules->direction(d, p.family), view(p, d), remote_groups(vni, remote_owner))) {
        return count(n, d, Verdict::drop_rule);
    }
    if (const auto opened = _flows.open(key, d, flags, now); !opened) {
        return count(n, d,
                     opened.error() == OpenError::flow_limit ? Verdict::drop_flow_limit
                                                             : Verdict::drop_flow_budget);
    }
    n.may_hold_flows = true;
    return allowed();
}

auto SecurityEngine::check_stateless(std::uint64_t nic, std::uint32_t vni, Direction d,
                                     const pk::ParsedPacket& p, std::uint64_t remote_owner)
    -> Verdict {
    const auto it = _nics.find(nic);
    if (it == _nics.end()) {
        return Verdict::drop_no_group;
    }
    NicState& n = it->second;
    sync(nic, n, vni);
    if (!n.rules) {
        return count(n, d, Verdict::drop_no_group);
    }
    return count(
        n, d,
        allows(n.rules->direction(d, p.family), view(p, d), remote_groups(vni, remote_owner))
            ? Verdict::allow
            : Verdict::drop_rule);
}

auto SecurityEngine::meter(std::uint64_t nic) const -> std::optional<SecurityMeter> {
    const auto it = _nics.find(nic);
    if (it == _nics.end()) {
        return std::nullopt;
    }
    SecurityMeter m = it->second.meter;
    m.flows_evicted = _flows.nic_evicted(it->second.index);
    m.flows_in_use = _flows.nic_flows(it->second.index);
    return m;
}

auto SecurityEngine::rules(std::uint64_t nic) const -> const CompiledRules* {
    const auto it = _nics.find(nic);
    return it == _nics.end() || !it->second.rules ? nullptr : &*it->second.rules;
}

auto SecurityEngine::gateway_outbound(std::uint64_t nic, const pk::ParsedPacket& p, Seconds now)
    -> bool {
    const auto it = _nics.find(nic);
    if (it == _nics.end()) {
        return false;
    }
    if (p.fragment && !p.first_fragment) {
        return true;  // no ports to key; replies match the first fragment's flow
    }
    FlowKey key = flow_key(it->second.index, Direction::outbound, p);
    key.kind = FlowKind::eigw;
    const std::uint8_t flags = p.l4 ? p.l4->tcp_flags : 0;
    // Not may_hold_flows: an unenforced NIC's gateway flows must survive
    // unenforced(), which runs on its every packet.
    return _flows.track(key, Direction::outbound, flags, now) ||
           _flows.open(key, Direction::outbound, flags, now).has_value();
}

auto SecurityEngine::gateway_inbound(std::uint64_t nic, const pk::ParsedPacket& p, Seconds now)
    -> bool {
    const auto it = _nics.find(nic);
    if (it == _nics.end()) {
        return false;
    }
    const std::uint16_t index = it->second.index;
    if (p.fragment && !p.first_fragment) {
        return _flows.fragment_known(fragment_key(index, Direction::inbound, p), now);
    }
    bool matched = false;
    if (pk::is_icmp_error(p)) {
        // An error about a packet the NIC sent out through the gateway.
        if (const auto quoted = pk::parse_quoted(p); quoted) {
            FlowKey key = flow_key(index, Direction::outbound, *quoted);
            key.kind = FlowKind::eigw;
            matched = _flows.contains(key, now);
        }
    } else {
        FlowKey key = flow_key(index, Direction::inbound, p);
        key.kind = FlowKind::eigw;
        matched = _flows.track(key, Direction::inbound, p.l4 ? p.l4->tcp_flags : 0, now);
    }
    if (matched && p.fragment) {
        _flows.note_fragment(fragment_key(index, Direction::inbound, p), now);
    }
    return matched;
}

auto SecurityEngine::nic_at(std::uint16_t index) const -> std::optional<std::uint64_t> {
    const auto it = _by_index.find(index);
    return it == _by_index.end() ? std::nullopt : std::optional{it->second};
}

auto SecurityEngine::local_index(std::uint64_t nic) const -> std::optional<std::uint16_t> {
    const auto it = _nics.find(nic);
    return it == _nics.end() ? std::nullopt : std::optional{it->second.index};
}

}  // namespace ak::oar::net::security
