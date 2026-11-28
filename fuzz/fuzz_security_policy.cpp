// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the SecurityPolicy decoder (vpc-security-groups task 2): an
// accepted frame must re-encode to identical bytes (the encoding is
// canonical), stay within the largest frame, and satisfy the rules the
// network role relies on when it compiles a NIC's rules: bounded lists,
// strictly ascending IDs, valid rules and tracking ranges.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <span>

#include "proto/security_policy.hpp"

namespace proto = ak::proto;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto p = proto::decode_security_policy(bytes);
    if (!p) {
        return 0;
    }
    auto again = proto::encode_security_policy(*p);
    if (!again || !std::ranges::equal(*again, bytes) ||
        bytes.size() > proto::max_security_policy_size ||
        bytes.size() < proto::min_security_policy_size || p->server_id == 0 ||
        p->key_id == proto::no_key_id || p->vni == 0 || p->vni > proto::max_vni ||
        p->policy_version == 0 || p->groups.size() > proto::max_security_groups ||
        p->members.size() > proto::max_security_members ||
        p->tracking.size() > proto::max_security_tracking) {
        std::abort();
    }
    std::size_t rules = 0;
    for (std::size_t i = 0; i < p->groups.size(); ++i) {
        const auto& g = p->groups[i];
        if (g.group_id == 0 || (i > 0 && p->groups[i - 1].group_id >= g.group_id)) {
            std::abort();
        }
        rules += g.inbound.size() + g.outbound.size();
        for (const auto* list : {&g.inbound, &g.outbound}) {
            for (const auto& r : *list) {
                if (!proto::detail::valid_security_rule(r) ||
                    (r.peer_is_group() && r.peer_group() == 0)) {
                    std::abort();
                }
            }
        }
    }
    std::size_t memberships = 0;
    for (std::size_t i = 0; i < p->members.size(); ++i) {
        const auto& m = p->members[i];
        memberships += m.groups.size();
        if (m.nic_id == 0 || (i > 0 && p->members[i - 1].nic_id >= m.nic_id) || m.groups.empty() ||
            m.groups.size() > proto::max_groups_per_member || m.groups.front() == 0 ||
            std::ranges::adjacent_find(m.groups, std::greater_equal{}) != m.groups.end()) {
            std::abort();
        }
    }
    for (const auto& t : p->tracking) {
        if (!proto::detail::valid_security_tracking(t)) {
            std::abort();
        }
    }
    if (rules > proto::max_security_rules || memberships > proto::max_security_memberships) {
        std::abort();
    }
    return 0;
}
