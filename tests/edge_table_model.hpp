// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A naive edge table for checking EdgeState (vpc-internet-gateways task
// 4): ordered maps per entry kind and linear scans, no indexes. Shared by
// tests/edge_table_test.cpp and fuzz/fuzz_edge_table.cpp.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <tuple>
#include <vector>

#include "oar/net/edge/edge_table.hpp"
#include "proto/edge_mapping.hpp"

namespace ak::test {

class NaiveEdgeTable {
public:
    using Entry = proto::EdgeEntry;
    using Kind = proto::EdgeEntryKind;

    // Mirrors EdgeState::apply without a capacity.
    auto apply(const Entry& e) -> void {
        const bool put = e.op == proto::EdgeOp::put;
        switch (e.kind) {
            case Kind::pool: {
                const auto key = std::tuple{e.family, e.public_address, e.length};
                if (put) {
                    pools[key] = e;
                } else {
                    pools.erase(key);
                }
                break;
            }
            case Kind::internet_gateway:
            case Kind::egress_only_gateway: {
                const auto key = std::pair{e.vni, e.kind};
                if (put) {
                    gateways[key] = e.id;
                } else {
                    gateways.erase(key);
                }
                break;
            }
            case Kind::address: {
                const auto key = std::pair{e.family, e.public_address};
                addresses.erase(key);
                if (!put) {
                    break;
                }
                if (e.family == proto::edge_family_ipv4) {
                    std::erase_if(addresses, [&](const auto& kv) {
                        const auto& o = kv.second;
                        return o.family == proto::edge_family_ipv4 && o.vni == e.vni &&
                               std::equal(o.private_address.begin(), o.private_address.begin() + 4,
                                          e.private_address.begin());
                    });
                }
                addresses[key] = e;
                break;
            }
            case Kind::forward: {
                const auto key = std::pair{e.family, e.public_address};
                if (put) {
                    forwards[key] = e;
                } else {
                    forwards.erase(key);
                }
                break;
            }
            case Kind::nat_block:
            case Kind::forward_block: {
                auto& into = e.kind == Kind::nat_block ? blocks : forward_blocks;
                const auto key = std::pair{e.public_address, e.port};
                if (put) {
                    into[key] = e;
                } else {
                    into.erase(key);
                }
                break;
            }
        }
    }

    [[nodiscard]] auto size() const -> std::size_t {
        return pools.size() + gateways.size() + addresses.size() + blocks.size() + forwards.size() +
               forward_blocks.size();
    }

    // Every entry as a put, in EdgeState::entries() order.
    [[nodiscard]] auto entries() const -> std::vector<Entry> {
        std::vector<Entry> out;
        for (const auto& [k, e] : pools) {
            out.push_back(e);
        }
        for (const auto& [k, id] : gateways) {
            Entry e{};
            e.kind = k.second;
            e.family = proto::edge_family_none;
            e.vni = k.first;
            e.id = id;
            out.push_back(e);
        }
        for (const auto& [k, e] : addresses) {
            out.push_back(e);
        }
        for (const auto& [k, e] : blocks) {
            out.push_back(e);
        }
        for (const auto& [k, e] : forwards) {
            out.push_back(e);
        }
        for (const auto& [k, e] : forward_blocks) {
            out.push_back(e);
        }
        return out;
    }

    // Whether `state` answers every lookup the way this model does, for
    // the keys present here and for `probes` (which may be absent).
    [[nodiscard]] auto matches(const oar::net::EdgeState& state,
                               const std::vector<Entry>& probes = {}) const -> bool {
        if (state.size() != size() || state.address_count() != addresses.size() ||
            state.block_count() != blocks.size() || state.gateway_count() != gateways.size() ||
            state.pool_count() != pools.size() || state.forward_count() != forwards.size() ||
            state.forward_block_count() != forward_blocks.size() || state.entries() != entries()) {
            return false;
        }
        auto all = entries();
        all.insert(all.end(), probes.begin(), probes.end());
        for (const auto& p : all) {
            if (!probe(state, p)) {
                return false;
            }
        }
        return true;
    }

    std::map<std::tuple<std::uint8_t, proto::Ipv6Address, std::uint8_t>, Entry> pools;
    std::map<std::pair<std::uint32_t, Kind>, std::uint64_t> gateways;
    std::map<std::pair<std::uint8_t, proto::Ipv6Address>, Entry> addresses;
    std::map<std::pair<proto::Ipv6Address, std::uint16_t>, Entry> blocks;
    std::map<std::pair<std::uint8_t, proto::Ipv6Address>, Entry> forwards;
    std::map<std::pair<proto::Ipv6Address, std::uint16_t>, Entry> forward_blocks;

private:
    static auto v4(const proto::Ipv6Address& a) -> proto::Ipv4Address {
        return {a[0], a[1], a[2], a[3]};
    }

    // The model's answers for the lookups `p` names, against the state's.
    [[nodiscard]] auto probe(const oar::net::EdgeState& state, const Entry& p) const -> bool {
        const oar::net::EdgeAddress pub{.family = p.family, .address = p.public_address};
        // address()
        const auto a = addresses.find({p.family, p.public_address});
        const auto* sa = state.address(pub);
        if ((a == addresses.end()) != (sa == nullptr) || (sa != nullptr && *sa != a->second)) {
            return false;
        }
        // forward()
        const auto f = forwards.find({p.family, p.public_address});
        const auto sf = state.forward(pub);
        if ((f == forwards.end()) != !sf.has_value() ||
            (sf && *sf != static_cast<std::uint32_t>(f->second.id))) {
            return false;
        }
        // by_private()
        if (p.family == proto::edge_family_ipv4) {
            const Entry* want = nullptr;
            for (const auto& [k, e] : addresses) {
                if (e.family == proto::edge_family_ipv4 && e.vni == p.vni &&
                    v4(e.private_address) == v4(p.private_address)) {
                    want = &e;
                }
            }
            const auto* got = state.by_private(p.vni, v4(p.private_address));
            if ((want == nullptr) != (got == nullptr) || (got != nullptr && *got != *want)) {
                return false;
            }
            // block() at the probe's port and at the ends of its block.
            for (const std::uint16_t port :
                 {p.port, static_cast<std::uint16_t>(p.port + 1023), p.port}) {
                const Entry* bw = nullptr;
                for (const auto& [k, e] : blocks) {
                    if (v4(e.public_address) == v4(p.public_address) && port >= e.port &&
                        port - e.port < proto::nat_block_ports) {
                        bw = &e;
                    }
                }
                const auto* bg = state.block(v4(p.public_address), port);
                if ((bw == nullptr) != (bg == nullptr) || (bg != nullptr && *bg != *bw)) {
                    return false;
                }
                // forward_block() likewise.
                const Entry* fw = nullptr;
                for (const auto& [k, e] : forward_blocks) {
                    if (v4(e.public_address) == v4(p.public_address) && port >= e.port &&
                        port - e.port < proto::nat_block_ports) {
                        fw = &e;
                    }
                }
                const auto fg = state.forward_block(v4(p.public_address), port);
                if ((fw == nullptr) != !fg.has_value() ||
                    (fg && *fg != static_cast<std::uint32_t>(fw->id))) {
                    return false;
                }
            }
        }
        // gateway()
        for (const auto kind : {Kind::internet_gateway, Kind::egress_only_gateway}) {
            const auto g = gateways.find({p.vni, kind});
            const auto sg = state.gateway(p.vni, kind);
            if ((g == gateways.end()) != !sg.has_value() || (sg && *sg != g->second)) {
                return false;
            }
        }
        // in_pool(): a linear scan for the longest (any) covering prefix.
        if (p.family == proto::edge_family_ipv4 || p.family == proto::edge_family_ipv6) {
            bool covered = false;
            for (const auto& [k, e] : pools) {
                if (std::get<0>(k) == p.family &&
                    prefix_covers(e.public_address, e.length, p.public_address)) {
                    covered = true;
                }
            }
            if (covered != state.in_pool(pub)) {
                return false;
            }
        }
        return true;
    }

    static auto prefix_covers(const proto::Ipv6Address& prefix, std::size_t length,
                              const proto::Ipv6Address& a) -> bool {
        for (std::size_t i = 0; i < length; ++i) {
            const auto bit = [i](const proto::Ipv6Address& x) {
                return (std::to_integer<unsigned>(x.at(i / 8)) >> (7 - (i % 8))) & 1U;
            };
            if (bit(prefix) != bit(a)) {
                return false;
            }
        }
        return true;
    }
};

}  // namespace ak::test
