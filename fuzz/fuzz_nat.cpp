// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Hostile packet and configuration streams against the NAT engine
// (.kiro/specs/vpc-internet-gateways/ task 8, design "Testing strategy").
//
// The input drives a small engine (flow budget 64, two NICs, one gateway
// with two addresses) through outbound and inbound packets of every kind
// the engine translates or refuses (TCP, UDP, ICMP echo, ICMP errors,
// fragments, other protocols, truncated frames), block changes, gateway
// removal, NIC detaches and clock jumps. After every step:
//   - no two live flows share a reverse key, and every reverse key names
//     an address and port of a block the gateway owns now;
//   - the gateway's flows_in_use equals its NAT flows in the table;
//   - an outbound packet the engine accepted leaves from a gateway
//     address and, when it has ports, a port of an owned block;
//   - an inbound packet the engine accepted goes to an attached NIC.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <set>
#include <span>
#include <tuple>
#include <vector>

#include "oar/net/flow_table.hpp"
#include "oar/net/nat_engine.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/security_engine.hpp"

namespace {

namespace pk = ak::oar::net::packet;
namespace sec = ak::oar::net::security;
namespace nat = ak::oar::net::nat;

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
    auto u16() -> std::uint16_t { return static_cast<std::uint16_t>((byte() << 8U) | byte()); }
    [[nodiscard]] auto done() const noexcept -> bool { return _done; }

private:
    std::span<const std::uint8_t> _data;
    std::size_t _at{0};
    bool _done{false};
};

constexpr std::uint32_t vni = 5;
constexpr std::uint64_t gw = 0x77;
constexpr std::uint64_t nics[] = {0x10, 0x20};
constexpr pk::Ipv4Address nat_addresses[] = {
    {std::byte{10}, std::byte{0}, std::byte{0}, std::byte{9}},
    {std::byte{10}, std::byte{0}, std::byte{0}, std::byte{10}}};

auto put16(std::vector<std::byte>& f, std::size_t at, std::uint16_t v) -> void {
    f[at] = std::byte(v >> 8U);
    f[at + 1] = std::byte(v & 0xFFU);
}

// An IPv4 frame with a valid header and garbage-or-not elsewhere: the
// engine must cope with any L4 content.
auto build(Input& in, const pk::Ipv4Address& src, const pk::Ipv4Address& dst)
    -> std::vector<std::byte> {
    constexpr std::uint8_t protocols[] = {6, 17, 1, 1, 47};
    const std::uint8_t protocol = protocols[in.byte() % 5];
    const std::size_t l4 = (protocol == 6 ? 20 : 8) + (in.byte() % 48);
    std::vector<std::byte> f(14 + 20 + l4);
    put16(f, 12, 0x0800);
    f[14] = std::byte{0x45};
    put16(f, 16, static_cast<std::uint16_t>(20 + l4));
    put16(f, 18, in.byte());
    const std::uint8_t frag = in.byte();
    put16(f, 20, (frag & 3U) == 1 ? 0x2000 : (frag & 3U) == 2 ? 0x0002 : 0);
    f[22] = std::byte{64};
    f[23] = std::byte{protocol};
    std::copy(src.begin(), src.end(), f.begin() + 26);
    std::copy(dst.begin(), dst.end(), f.begin() + 30);
    for (std::size_t i = 34; i < f.size(); ++i) {
        f[i] = std::byte{in.byte()};
    }
    if (protocol == 6) {
        f[34 + 12] = std::byte{0x50};
    } else if (protocol == 17) {
        put16(f, 34 + 4, static_cast<std::uint16_t>(l4));
    } else if (protocol == 1) {
        constexpr std::uint8_t types[] = {0, 8, 3, 11};
        f[34] = std::byte{types[in.byte() % 4]};
        if (f[34] == std::byte{3} || f[34] == std::byte{11}) {
            // Quote a packet between the NAT address and the remote.
            if (l4 >= 8 + 28) {
                f[34 + 8] = std::byte{0x45};
                put16(f, 34 + 8 + 2, 28);
                f[34 + 8 + 8] = std::byte{64};
                f[34 + 8 + 9] =
                    std::byte{static_cast<std::uint8_t>((in.byte() & 1U) != 0 ? 17 : 6)};
                std::copy(dst.begin(), dst.end(), f.begin() + 34 + 8 + 12);
                std::copy(src.begin(), src.end(), f.begin() + 34 + 8 + 16);
            }
        }
    }
    return f;
}

auto remote_of(std::uint8_t b) -> pk::Ipv4Address {
    return {std::byte{198}, std::byte{51}, std::byte{100},
            std::byte{static_cast<std::uint8_t>(b % 3)}};
}

auto private_of(std::size_t nic) -> pk::Ipv4Address {
    return {std::byte{10}, std::byte{0}, std::byte{1},
            std::byte{static_cast<std::uint8_t>(5 + nic)}};
}

auto in_blocks(const nat::NatGateway& g, const pk::Ipv4Address& a, std::uint16_t port) -> bool {
    return std::ranges::any_of(g.blocks, [&](const nat::NatBlock& b) {
        const auto first = nat::block_first_port(b.block);
        return g.addresses[b.address_index] == a && port >= first &&
               port - first < nat::block_ports;
    });
}

auto check(const sec::SecurityEngine& engine, const nat::NatEngine& n) -> void {
    const auto* g = n.gateway(gw);
    std::set<
        std::tuple<std::uint8_t, pk::Ipv4Address, std::uint16_t, pk::Ipv4Address, std::uint16_t>>
        reverse;
    std::uint32_t count = 0;
    for (const auto& f : engine.flows().flows()) {
        if (f.key.kind != sec::FlowKind::nat) {
            continue;
        }
        ++count;
        if (!f.alias || g == nullptr) {
            std::abort();
        }
        pk::Ipv4Address a{};
        std::copy_n(f.alias->local.begin(), 4, a.begin());
        pk::Ipv4Address r{};
        std::copy_n(f.alias->remote.begin(), 4, r.begin());
        if (!reverse.emplace(f.alias->protocol, a, f.alias->local_port, r, f.alias->remote_port)
                 .second) {
            std::abort();  // two live flows share a reverse key
        }
        if (!in_blocks(*g, a, f.alias->local_port)) {
            std::abort();  // a flow outlived its block
        }
    }
    const auto m = n.meter(gw);
    if ((m ? m->flows_in_use : 0U) != count) {
        std::abort();
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    Input in{{data, size}};
    sec::SecurityEngine engine{{.budget = 64, .default_nic_flows = 48}, {in.byte(), in.byte()}};
    nat::NatEngine n{engine, in.u16()};
    for (const auto nic : nics) {
        engine.attach(nic);
    }
    nat::NatGateway g{
        .id = gw, .addresses = {nat_addresses[0], nat_addresses[1]}, .blocks = {{0, 0}}};
    n.set_gateways(vni, std::span{&g, 1});
    sec::Seconds now = 0;
    std::uint64_t steps = 0;
    while (!in.done() && steps++ < 2048) {
        const auto op = in.byte();
        switch (op % 8) {
            case 0:
            case 1:
            case 2: {
                const std::size_t i = op & 1U;
                auto f = build(in, private_of(i), remote_of(in.byte()));
                // Small port ranges, so flows collide and repeat.
                if (f[23] != std::byte{1}) {
                    put16(f, 34, static_cast<std::uint16_t>(40000 + (in.byte() % 4)));
                    put16(f, 36, static_cast<std::uint16_t>(53 + (in.byte() % 2)));
                }
                const auto p = pk::parse(f);
                if (!p) {
                    break;
                }
                if (n.outbound(nics[i], vni, gw, f, *p, now)) {
                    const auto q = pk::parse(f);
                    const auto* spec = n.gateway(gw);
                    if (!q || spec == nullptr ||
                        std::ranges::find(spec->addresses, q->src4) == spec->addresses.end()) {
                        std::abort();
                    }
                    if (q->l4 && (q->protocol == 6 || q->protocol == 17) &&
                        !in_blocks(*spec, q->src4, q->l4->src_port)) {
                        std::abort();
                    }
                }
                break;
            }
            case 3:
            case 4: {
                auto f = build(in, remote_of(in.byte()), nat_addresses[in.byte() & 1U]);
                if (f[23] != std::byte{1}) {
                    put16(f, 34, static_cast<std::uint16_t>(53 + (in.byte() % 2)));
                    put16(f, 36, static_cast<std::uint16_t>(1024 + (in.byte() % 8)));
                }
                const auto p = pk::parse(f);
                if (!p) {
                    break;
                }
                if (const auto nic = n.inbound(vni, gw, f, *p, now);
                    nic && !engine.attached(*nic)) {
                    std::abort();
                }
                break;
            }
            case 5: {
                // New blocks: at most two of 0..3 on either address.
                g.blocks.clear();
                const auto b = in.byte();
                if ((b & 1U) != 0) {
                    g.blocks.push_back({static_cast<std::uint8_t>((b >> 1U) & 1U),
                                        static_cast<std::uint8_t>((b >> 2U) & 1U)});
                }
                if ((b & 8U) != 0) {
                    g.blocks.push_back({1, static_cast<std::uint8_t>(2 + ((b >> 4U) & 1U))});
                }
                std::ranges::sort(g.blocks);
                if ((b & 0x80U) != 0) {
                    n.clear(vni);
                } else {
                    n.set_gateways(vni, std::span{&g, 1});
                }
                break;
            }
            case 6: {
                const auto nic = nics[in.byte() & 1U];
                engine.detach(nic);
                engine.attach(nic);
                break;
            }
            case 7:
                now += in.byte() % 90;
                static_cast<void>(engine.poll(now));
                break;
        }
        check(engine, n);
    }
    return 0;
}
