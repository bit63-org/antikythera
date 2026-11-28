// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Hostile operation streams against the connection tracking flow table
// (.kiro/specs/vpc-security-groups/ Requirement 8.1, task 4).
//
// The input drives a small table (budget 16, three NICs with limits from
// the input) through opens, tracks, flushes, removals, limit changes,
// fragment notes and clock jumps over a small pool of keys, so that
// collisions, evictions and wheel wrap-around happen often. After every
// step the table must keep its limits (size within the budget,
// fragments within both caps), its counters must agree
// with flows(), a hit must only ever be for a key opened since the NIC was
// last flushed, and a flow that open() accepted must be found at once.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <set>
#include <span>
#include <tuple>

#include "oar/net/flow_table.hpp"

namespace {

namespace pk = ak::oar::net::packet;
namespace sec = ak::oar::net::security;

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
    [[nodiscard]] auto done() const noexcept -> bool { return _done; }

private:
    std::span<const std::uint8_t> _data;
    std::size_t _at{0};
    bool _done{false};
};

constexpr std::uint16_t nics = 3;
constexpr std::uint32_t budget = 16;
constexpr std::uint32_t nic_fragments = 3;
constexpr std::uint32_t role_fragments = 5;

auto key_from(std::uint8_t b, std::uint8_t c) -> sec::FlowKey {
    constexpr std::uint8_t protocols[] = {6, 17, 1, 47};
    sec::FlowKey k{.nic = static_cast<std::uint16_t>(b % nics),
                   .family = (b & 0x80U) != 0 ? pk::IpFamily::ipv6 : pk::IpFamily::ipv4,
                   .protocol = protocols[(b >> 2U) % 4],
                   .local_port = static_cast<std::uint16_t>(c % 4),
                   .remote_port = static_cast<std::uint16_t>((c >> 2U) % 4)};
    k.local[0] = std::byte{10};
    k.remote[0] = std::byte{10};
    k.remote[3] = std::byte{static_cast<std::uint8_t>((c >> 4U) % 4)};
    return k;
}

using Ident = std::tuple<std::uint16_t, int, std::uint8_t, std::uint16_t, std::uint16_t, int>;

auto ident(const sec::FlowKey& k) -> Ident {
    return {k.nic,         static_cast<int>(k.family),   k.protocol, k.local_port,
            k.remote_port, static_cast<int>(k.remote[3])};
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    Input in{{data, size}};
    const ak::oar::net::SipKey sip{in.byte(), in.byte()};
    sec::FlowTable table{{.budget = budget,
                          .default_nic_flows = 8,
                          .nic_fragments = nic_fragments,
                          .role_fragments = role_fragments},
                         sip};
    sec::Seconds now = in.byte();
    std::set<Ident> opened;  // a superset of the live flows
    std::uint64_t steps = 0;
    while (!in.done() && steps++ < 4096) {
        const auto op = in.byte();
        const auto b = in.byte();
        const auto c = in.byte();
        const auto key = key_from(b, c);
        const auto d = (op & 0x80U) != 0 ? sec::Direction::inbound : sec::Direction::outbound;
        const auto flags = static_cast<std::uint8_t>(in.byte() & 0x17U);  // FIN SYN RST ACK
        switch (op % 10) {
            case 0:
            case 1:
            case 2:
                if (!table.track(key, d, flags, now)) {
                    if (table.open(key, d, flags, now)) {
                        opened.insert(ident(key));
                        if (!table.contains(key, now)) {
                            std::abort();
                        }
                    }
                }
                break;
            case 3:
            case 4:
                if (table.track(key, d, flags, now) && !opened.contains(ident(key))) {
                    std::abort();
                }
                break;
            case 5:
                now += c % 8;
                break;
            case 6:
                // Occasionally jump far: past the wheel, or by a whole round.
                now += (c & 1U) != 0 ? 4096 : 70'000;
                break;
            case 7: {
                (void)table.expire(now);
                break;
            }
            case 8: {
                const auto nic = static_cast<std::uint16_t>(b % nics);
                if ((c & 3U) == 0) {
                    table.remove_nic(nic);
                } else if ((c & 3U) == 1) {
                    table.flush(nic);
                } else {
                    table.set_nic(nic, {.max_flows = 1U + (c >> 2U) % 10U,
                                        .tcp_established = 1U + c % 300,
                                        .udp_stream = static_cast<std::uint16_t>(1 + c % 200),
                                        .udp = static_cast<std::uint16_t>(1 + c % 60)});
                }
                if ((c & 3U) <= 1) {
                    std::erase_if(opened, [&](const Ident& i) { return std::get<0>(i) == nic; });
                }
                break;
            }
            default: {
                sec::FragmentKey fk{.nic = key.nic,
                                    .direction = d,
                                    .family = key.family,
                                    .protocol = key.protocol,
                                    .src = key.local,
                                    .dst = key.remote,
                                    .id = c % 8U};
                if ((op & 0x40U) != 0) {
                    table.note_fragment(fk, now);
                    if (!table.fragment_known(fk, now)) {
                        std::abort();
                    }
                } else {
                    (void)table.fragment_known(fk, now);
                }
                break;
            }
        }
        if (table.size() > budget || table.fragments() > role_fragments) {
            std::abort();
        }
        std::size_t total = 0;
        for (std::uint16_t nic = 0; nic < nics; ++nic) {
            const auto n = table.nic_flows(nic);
            if (table.nic_fragments(nic) > nic_fragments) {
                std::abort();
            }
            total += n;
        }
        if (total != table.size() || table.flows().size() != table.size()) {
            std::abort();
        }
        for (const auto& f : table.flows()) {
            if (!opened.contains(ident(f.key))) {
                std::abort();
            }
        }
    }
    return 0;
}
