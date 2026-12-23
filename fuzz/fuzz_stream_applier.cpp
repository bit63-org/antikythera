// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes StreamApplier and VniState (.kiro/specs/fleet-scale-networking/
// task 6, design "Testing strategy") against a naive applier that keeps
// the VNI as a plain ordered map of records, applies each delta to a copy,
// checks the whole copy from scratch (its references by scanning, and its
// VpcConfig built anew), and keeps it only if it passes.
//
// The input is a script over a small key space, so that references
// collide often: the first segment is a snapshot's records, each later one
// a delta. After every frame the persistent tables must agree with the
// naive map on whether the delta was taken, on every record, and on every
// lookup the data path makes (NIC by ID, by MAC, address owners, a NIC's
// own addresses, its groups, NICs per VTEP).

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "oar/net/stream_applier.hpp"
#include "oar/net/vni_state.hpp"
#include "oar/net/vswitch.hpp"

#include "../tests/vpc_stream_support.hpp"

namespace net = ak::oar::net;
namespace proto = ak::proto;
using proto::StreamOp;
using proto::StreamRecord;
using T = proto::StreamRecordType;

namespace {

constexpr std::uint32_t vni = 0xABCD;
namespace st = ak::test::stream;

auto le(std::vector<std::byte>& b, std::uint64_t v, unsigned n) -> void {
    for (unsigned i = 0; i < n; ++i) {
        b.push_back(static_cast<std::byte>((v >> (8U * i)) & 0xFFU));
    }
}

// One record from three bytes: what (top bit: remove), and two small
// parameters. 8 NICs, 3 subnets (10.0.<id>.0/24, or none), 2 route
// tables, 3 groups, 4 VTEPs and 6 MACs, so references collide often.
auto record(std::uint8_t what, std::uint8_t p, std::uint8_t q) -> StreamRecord {
    const std::uint64_t nic = 1 + (p % 8);
    const auto small = static_cast<std::uint8_t>(1 + (q % 3));
    const std::uint64_t group = small;
    StreamRecord r;
    switch (what % 9) {
        case 0:
            r = st::nic_binding(nic, q % 4 == 3 ? 0 : small, static_cast<std::uint8_t>(1 + (q % 4)),
                                static_cast<std::uint8_t>(1 + ((p ^ q) % 6)),
                                static_cast<std::uint8_t>(q & 0x10U ? 1 : 0));
            if ((q & 0x60U) == 0x60U) {  // the gateway's MAC, 02:00:00:00:ff:01
                r.body.at(36) = std::byte{0xFF};
                r.body.at(37) = std::byte{0x01};
            }
            break;
        case 1:
            r = st::ipv4_address({10, 0, small, static_cast<std::uint8_t>(1 + (q % 8))}, nic);
            break;
        case 2:
            r = st::ipv6_address(static_cast<std::uint8_t>(1 + (q % 8)), nic);
            break;
        case 3:
            r = st::subnet(small, small, static_cast<std::uint16_t>(1 + (p % 2)));
            break;
        case 4:
            r = st::route_table(static_cast<std::uint16_t>(1 + (p % 2)), (p % 2) == 0);
            break;
        case 5:
            r = st::security_group(group);
            break;
        case 6: {
            const auto port = static_cast<std::uint16_t>(20 + (p % 4));
            r = st::sg_rule_tcp(group, port, port);
            break;
        }
        case 7:
            r = group < 3 && (p & 1U) != 0 ? st::membership(nic, {group, group + 1})
                                           : st::membership(nic, {group});
            break;
        default:
            r = st::tracking(nic);
            break;
    }
    if ((what & 0x80U) != 0) {
        r = st::remove_of(r);
    }
    if (!(r.op == StreamOp::remove ? proto::detail::check_stream_remove(r.type, r.body)
                                   : proto::detail::check_stream_put(r.type, r.body))) {
        std::abort();  // the builders make only valid records
    }
    return r;
}

using Key = std::pair<T, std::vector<std::byte>>;
using Naive = std::map<Key, std::vector<std::byte>>;

auto key_of(const StreamRecord& r) -> Key {
    const auto n = proto::stream_key_size(r.type);
    return {r.type, {r.body.begin(), r.body.begin() + static_cast<std::ptrdiff_t>(n)}};
}
auto u64(std::span<const std::byte> b, std::size_t at) -> std::uint64_t {
    return proto::detail::stream_le64(b, at);
}
auto has(const Naive& m, T t, std::uint64_t id, unsigned size = 8) -> bool {
    std::vector<std::byte> k;
    le(k, id, size);
    return m.contains({t, k});
}

// The naive whole-state check: every reference by scanning, MACs by
// counting, the VpcConfig built from a fresh state.
auto naive_ok(const Naive& m) -> bool {
    std::map<std::vector<std::byte>, int> macs;
    for (const auto& [k, body] : m) {
        switch (k.first) {
            case T::nic_binding: {
                const auto subnet = u64(body, 8);
                if (subnet != 0 && !has(m, T::subnet, subnet)) {
                    return false;
                }
                ++macs[{body.begin() + 32, body.begin() + 38}];
                break;
            }
            case T::ipv4_address:
                if (!has(m, T::nic_binding, u64(body, 4))) {
                    return false;
                }
                break;
            case T::ipv6_address:
                if (!has(m, T::nic_binding, u64(body, 16))) {
                    return false;
                }
                break;
            case T::subnet:
                if (!has(m, T::route_table, proto::detail::stream_le16(body, 12), 2)) {
                    return false;
                }
                break;
            case T::sg_rule:
            case T::tracking:
                if (!has(m, k.first == T::sg_rule ? T::security_group : T::nic_binding,
                         u64(body, 0))) {
                    return false;
                }
                break;
            case T::membership: {
                if (!has(m, T::nic_binding, u64(body, 0))) {
                    return false;
                }
                const auto count = proto::detail::stream_u8(body, 8);
                for (std::size_t i = 0; i < count; ++i) {
                    if (!has(m, T::security_group, u64(body, 16 + (8 * i)))) {
                        return false;
                    }
                }
                break;
            }
            default:
                break;
        }
    }
    if (std::ranges::any_of(macs, [](const auto& kv) { return kv.second > 1; })) {
        return false;
    }
    const auto settings = m.find({T::vpc_settings, {}});
    if (settings == m.end() ||
        macs.contains({settings->second.begin(), settings->second.begin() + 6})) {
        return false;  // no settings, or a NIC on the gateway MAC
    }
    net::VniState fresh{vni, 1, false};
    for (const auto& [k, body] : m) {
        fresh.apply({.type = k.first, .op = StreamOp::put, .body = body});
    }
    const auto config = fresh.vpc_config(0);
    return config && net::check_vpc_config(*config);
}

auto agree(const net::VniState& s, const Naive& m) -> void {
    std::vector<StreamRecord> want;
    for (const auto& [k, body] : m) {
        want.push_back({.type = k.first, .op = StreamOp::put, .body = body});
    }
    std::ranges::sort(want, [](const StreamRecord& a, const StreamRecord& b) {
        if (a.type != b.type) {
            return a.type < b.type;
        }
        return proto::detail::stream_sort_key(a.type, a.body) <
               proto::detail::stream_sort_key(b.type, b.body);
    });
    if (s.records() != want) {
        std::abort();
    }
    for (std::uint64_t nic = 1; nic <= 8; ++nic) {
        std::vector<std::byte> k;
        le(k, nic, 8);
        const auto it = m.find({T::nic_binding, k});
        const net::StreamNic* const n = s.nic(nic);
        if ((it == m.end()) != (n == nullptr)) {
            std::abort();
        }
        net::NicAddresses own;
        for (const auto& [rk, body] : m) {
            if (rk.first == T::ipv4_address && u64(body, 4) == nic) {
                own.ipv4.push_back({body[0], body[1], body[2], body[3]});
            } else if (rk.first == T::ipv6_address && u64(body, 16) == nic) {
                std::array<std::byte, 16> a{};
                std::copy_n(body.begin(), 16, a.begin());
                own.ipv6.push_back(a);
            }
        }
        const net::NicAddresses* const held = s.addresses(nic);
        if ((held == nullptr ? net::NicAddresses{} : *held) != own) {
            std::abort();
        }
        const auto mit = m.find({T::membership, k});
        const auto groups = s.groups(nic);
        if ((mit == m.end()) != groups.empty()) {
            std::abort();
        }
        if (n != nullptr && s.find_by_mac(n->mac) != nic) {
            std::abort();  // MACs are unique in an accepted state
        }
        for (const auto& a : own.ipv4) {
            if (s.owner4(a) != nic) {
                std::abort();
            }
        }
    }
    for (std::uint8_t v = 1; v <= 4; ++v) {
        std::uint32_t count = 0;
        for (const auto& [k, body] : m) {
            if (k.first == T::nic_binding && body[31] == std::byte{v}) {
                ++count;
            }
        }
        if (s.vtep_nics(st::ula(v)) != count) {
            std::abort();
        }
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // Segments split by 0xFF; each record is three bytes.
    std::vector<std::vector<StreamRecord>> segments(1);
    std::size_t i = 0;
    while (i < size && segments.size() < 64) {
        if (data[i] == 0xFF) {
            segments.emplace_back();
            ++i;
            continue;
        }
        if (i + 3 > size) {
            break;
        }
        segments.back().push_back(record(data[i], data[i + 1], data[i + 2]));
        i += 3;
    }

    net::StreamApplier applier{net::StreamApplier::Hooks{}, {}};
    const net::StreamApplier::Clock::time_point now{};
    Naive naive;
    bool installed = false;

    // The snapshot: its puts, with the settings and a main table always.
    proto::VpcStream snap{.key_id = 1,
                          .vpc_id = 1,
                          .vni = vni,
                          .incarnation = 1,
                          .cell_scope = 0,
                          .kind = proto::StreamKind::snapshot,
                          .lookup = false,
                          .part = 0,
                          .part_count = 1,
                          .snapshot_id = 1,
                          .from_sequence = 0,
                          .to_sequence = 1,
                          .records = {st::vpc_settings()},
                          .signature = {}};
    // A base the script's records can refer to: both tables, all three
    // subnets and groups. The script may still remove any of them.
    for (std::uint8_t id = 1; id <= 3; ++id) {
        if (id <= 2) {
            snap.records.push_back(st::route_table(id, id == 1));
        }
        snap.records.push_back(st::subnet(id, id, static_cast<std::uint16_t>(1 + (id % 2))));
        snap.records.push_back(st::security_group(id));
    }
    Naive candidate;
    for (const auto& r : snap.records) {
        candidate[key_of(r)] = r.body;
    }
    for (auto& r : segments[0]) {
        if (r.op == StreamOp::put && !candidate.contains(key_of(r))) {
            candidate[key_of(r)] = r.body;
            snap.records.push_back(std::move(r));
        }
    }
    const auto first = applier.submit(snap, now);
    if ((first == net::StreamSubmit::snapshot_applied) != naive_ok(candidate)) {
        std::abort();
    }
    if (first == net::StreamSubmit::snapshot_applied) {
        naive = std::move(candidate);
        installed = true;
        agree(*applier.state(vni), naive);
    }

    std::uint64_t seq = 1;
    for (std::size_t d = 1; d < segments.size() && installed; ++d) {
        candidate = naive;
        for (const auto& r : segments[d]) {
            if (r.op == StreamOp::put) {
                candidate[key_of(r)] = r.body;
            } else {
                candidate.erase(key_of(r));
            }
        }
        proto::VpcStream delta = snap;
        delta.kind = proto::StreamKind::delta;
        delta.snapshot_id = 0;
        delta.from_sequence = seq + 1;
        delta.to_sequence = seq + 1;
        delta.records = segments[d];
        const auto before = applier.state(vni);
        const auto got = applier.submit(delta, now);
        const bool ok = naive_ok(candidate);
        if ((got == net::StreamSubmit::delta_applied) != ok) {
            std::abort();
        }
        if (ok) {
            naive = std::move(candidate);
            ++seq;
        } else if (applier.state(vni) != before) {
            std::abort();  // a refused delta publishes nothing
        }
        agree(*applier.state(vni), naive);
        // The state before stays as it was (persistence).
        if (ok && before->sequence() != seq - 1) {
            std::abort();
        }
    }
    return 0;
}
