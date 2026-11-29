// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Security group benchmark (vpc-security-groups task 10): what the
// SecurityEngine costs one VSwitch, against vpc-subnets-routing task 8's
// router baseline (tests/vswitch_bench).
//
//   security_bench [--flows N] [--frames N]
//
// Every case sends 64-byte frames (UDP, or TCP for the flood) from a
// local NIC to a NIC on another VTEP, so only the sender's VTEP judges
// them and each new flow is one table entry. `--flows` is the flow table
// budget (the role default, 262,144, unless given) and the number of new
// flows each new-flow case opens; `--frames` is the count for the cases
// that open none. Each case checks what arrived, so ctest runs it small.
//
//   plain            the NIC does not enforce: the engine is not consulted
//   tracked          one flow, every frame after the first a table hit
//   untracked        an all-UDP rule both ways: no flow is recorded
//   new-1            a new flow per frame, one rule per direction
//   new-1000         a new flow per frame, 1,000 rules per direction with
//                    the matching rule last
//   refused-1000     no rule matches: all 1,000 scanned, then dropped
//   full-table       a new flow per frame into a full table: each evicts
//                    the NIC's oldest embryonic flow
//   syn-flood        a second NIC (limit 64) sends a SYN with a new port
//                    for every packet of the first NIC's established TCP
//                    flow; every packet of that flow must arrive
//
// It also reports resident memory per flow once the table is full. The
// figures in .kiro/specs/vpc-security-groups/design.md ("Measurements")
// come from a Release build with the defaults.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <print>
#include <span>
#include <string_view>
#include <tuple>
#include <unistd.h>
#include <vector>

#include "net_frames.hpp"
#include "oar/net/flow_table.hpp"
#include "oar/net/mapping_table.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/vswitch.hpp"
#include "proto/security_policy.hpp"

namespace {

namespace net = ak::oar::net;
namespace fr = ak::test::frames;
namespace pk = ak::oar::net::packet;
namespace sec = ak::oar::net::security;
namespace proto = ak::proto;
using net::geneve::NicId;

constexpr std::uint32_t vni = 100;
constexpr NicId nic_a{1};                   // the measured NIC, this VTEP
constexpr NicId nic_flood{2};               // the flooding NIC, this VTEP
constexpr NicId nic_plain{3};               // unenforced, this VTEP
constexpr NicId nic_remote{9};              // the destination, VTEP 2
constexpr std::uint64_t group_one = 10;     // one rule per direction
constexpr std::uint64_t group_many = 20;    // 1,000 rules per direction
constexpr std::uint64_t group_open = 30;    // all UDP both ways (untracked)
constexpr std::uint64_t group_closed = 40;  // 1,000 rules, none matching
constexpr std::uint64_t group_flood = 50;   // TCP out
constexpr std::uint16_t udp_port = 4000;
constexpr std::uint16_t udp_ports = 16;                 // rules allow udp_port .. udp_port + 15
constexpr std::uint32_t ports_per_destination = 64512;  // source ports 1024..65535
constexpr std::uint16_t tcp_port = 7000;
constexpr std::uint16_t first_port = 1024;
constexpr std::size_t payload_size = 18;  // 60 bytes, 64 with an FCS
constexpr std::size_t default_frames = 2'000'000;
constexpr std::uint32_t flood_limit = 64;
constexpr std::size_t mac_last = 5;
constexpr std::size_t ipv6_last = 15;
constexpr std::size_t many_rules = proto::max_nic_rules_per_direction;

auto vtep(std::uint8_t tail) -> net::Ipv6Address {
    net::Ipv6Address a{};
    a[0] = std::byte{0xfd};
    a[ipv6_last] = std::byte{tail};
    return a;
}

auto mac_of(NicId id) -> net::MacAddress {
    net::MacAddress m{};
    m[0] = std::byte{0x02};
    m[mac_last] = static_cast<std::byte>(id.value);
    return m;
}

auto ip4(NicId id) -> net::neighbor::Ipv4Address {
    return {std::byte{10}, std::byte{0}, std::byte{0}, static_cast<std::byte>(id.value)};
}

auto udp(NicId from, std::uint16_t sport, std::uint16_t dport = udp_port)
    -> std::vector<std::byte> {
    const std::vector<std::byte> payload(payload_size, std::byte{0x5A});
    return fr::ipv4(mac_of(nic_remote), mac_of(from), ip4(from), ip4(nic_remote), pk::ipproto_udp,
                    fr::udp(sport, dport, payload));
}

auto tcp(NicId from, std::uint16_t sport, std::uint8_t flags) -> std::vector<std::byte> {
    return fr::ipv4(mac_of(nic_remote), mac_of(from), ip4(from), ip4(nic_remote), pk::ipproto_tcp,
                    fr::tcp(sport, tcp_port, {}, flags));
}

// Gives a frame the ports of flow `n`: source port 1024 + n % 64,512 and,
// for UDP, destination port udp_port + n / 64,512, so up to 1,032,192
// distinct flows match the rules' port window. Checksums are not checked
// on this path.
auto set_flow(std::vector<std::byte>& frame, std::uint32_t n, bool udp_frame) -> void {
    constexpr std::size_t l4 = 14 + 20;
    const auto sport = static_cast<std::uint16_t>(first_port + (n % ports_per_destination));
    frame[l4] = static_cast<std::byte>(sport >> 8U);
    frame[l4 + 1] = static_cast<std::byte>(sport & 0xFFU);
    if (udp_frame) {
        const auto dport = static_cast<std::uint16_t>(udp_port + (n / ports_per_destination));
        frame[l4 + 2] = static_cast<std::byte>(dport >> 8U);
        frame[l4 + 3] = static_cast<std::byte>(dport & 0xFFU);
    }
}

auto prefix_rule(std::uint8_t protocol, std::uint16_t from, std::uint16_t to,
                 std::array<std::uint8_t, 4> address, std::uint8_t length) -> proto::SecurityRule {
    proto::SecurityRule r{.protocol = protocol,
                          .family = proto::security_family_ipv4,
                          .length = length,
                          .from = from,
                          .to = to};
    for (std::size_t i = 0; i < address.size(); ++i) {
        r.peer.at(i) = std::byte{address.at(i)};
    }
    return r;
}

// 999 rules that the benchmark's packets never match (UDP from or to
// 192.168.0.0/16 hosts, on ports below the ones in use), then `last`.
auto many(const proto::SecurityRule& last) -> std::vector<proto::SecurityRule> {
    std::vector<proto::SecurityRule> out;
    for (std::size_t i = 0; i + 1 < many_rules; ++i) {
        // Below the ports in use, so the compiler's sort (by protocol, then
        // port) leaves the matching rule last in its bucket.
        const auto port = static_cast<std::uint16_t>(udp_port - 100 + (i % 50));
        out.push_back(prefix_rule(
            proto::security_protocol_udp, port, port,
            {192, 168, static_cast<std::uint8_t>(i / 256), static_cast<std::uint8_t>(i % 256)},
            32));
    }
    out.push_back(last);
    return out;
}

auto policy(std::uint64_t version, std::uint64_t group, std::uint32_t a_flows)
    -> std::shared_ptr<const proto::SecurityPolicy> {
    const auto vpc_udp = prefix_rule(proto::security_protocol_udp, udp_port,
                                     udp_port + udp_ports - 1, {10, 0, 0, 0}, 8);
    const auto any_udp = prefix_rule(proto::security_protocol_udp, 0, 0xFFFF, {0, 0, 0, 0}, 0);
    const auto any_tcp = prefix_rule(proto::security_protocol_tcp, 0, 0xFFFF, {0, 0, 0, 0}, 0);
    const auto nowhere = prefix_rule(proto::security_protocol_udp, udp_port,
                                     udp_port + udp_ports - 1, {192, 0, 2, 0}, 24);
    return std::make_shared<const proto::SecurityPolicy>(proto::SecurityPolicy{
        .server_id = 1,
        .key_id = 1,
        .vni = vni,
        .policy_version = version,
        .groups = {{.group_id = group_one, .inbound = {vpc_udp}, .outbound = {vpc_udp}},
                   {.group_id = group_many, .inbound = many(vpc_udp), .outbound = many(vpc_udp)},
                   {.group_id = group_open, .inbound = {any_udp}, .outbound = {any_udp}},
                   {.group_id = group_closed, .inbound = many(nowhere), .outbound = many(nowhere)},
                   {.group_id = group_flood, .inbound = {}, .outbound = {any_tcp}}},
        .members = {{.nic_id = nic_a.value, .groups = {group}},
                    {.nic_id = nic_flood.value, .groups = {group_flood}}},
        .tracking = {{.nic_id = nic_a.value, .max_flows = a_flows},
                     {.nic_id = nic_flood.value, .max_flows = flood_limit}}});
}

class CountingPort final : public net::RxPort {
public:
    auto deliver(std::span<const std::byte> /*frame*/) -> net::RxResult override {
        return net::RxResult::delivered;
    }
};

class CountingUnderlay final : public net::Underlay {
public:
    auto send(const net::RemoteFrame& f) -> void override {
        ++frames;
        if (f.nics.src == nic_a) {
            ++from_a;
        }
    }
    std::size_t frames{0};
    std::size_t from_a{0};
};

auto resident_bytes() -> std::size_t {
    std::ifstream statm{"/proc/self/statm"};
    std::size_t total = 0;
    std::size_t resident = 0;
    statm >> total >> resident;
    return resident * static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
}

struct Bench {
    explicit Bench(std::uint32_t budget)
        : sw{table, underlay, [this] { return now; },
             sec::FlowTableConfig{.budget = budget, .default_nic_flows = budget}} {
        net::MapUpdate update{.vni = vni, .version = 1, .entries = {}};
        net::NeighborUpdate neighbors{.vni = vni};
        for (const auto& [id, tail, enforced] :
             {std::tuple{nic_a, 1, true}, std::tuple{nic_flood, 1, true},
              std::tuple{nic_plain, 1, false}, std::tuple{nic_remote, 2, true}}) {
            update.entries.push_back({.nic_id = id,
                                      .mac = mac_of(id),
                                      .owner_vtep = vtep(static_cast<std::uint8_t>(tail)),
                                      .security_groups_enforced = enforced});
            neighbors.ipv4.push_back({ip4(id), id});
        }
        std::ranges::sort(neighbors.ipv4, {}, &net::Ipv4Neighbor::ip);
        ok = table.apply(update).has_value() && sw.set_neighbors(neighbors).has_value() &&
             sw.attach(nic_a, port_a).has_value() && sw.attach(nic_flood, port_flood).has_value() &&
             sw.attach(nic_plain, port_plain).has_value();
    }

    // Puts nic_a in `group`; a new group flushes a's flows.
    auto use(std::uint64_t group, std::uint32_t a_flows) -> bool {
        return sw.set_security_policy(vni, policy(++version, group, a_flows)).has_value();
    }

    net::MappingTable table{vtep(1)};
    CountingUnderlay underlay;
    net::VSwitch::Clock::time_point now{std::chrono::seconds{1000}};
    net::VSwitch sw;
    CountingPort port_a;
    CountingPort port_flood;
    CountingPort port_plain;
    std::uint64_t version{0};
    bool ok{false};
};

struct Result {
    std::size_t frames;
    double seconds;
    std::size_t arrived;
    std::size_t want;
};

auto report(std::string_view name, const Result& r) -> bool {
    const double fps = static_cast<double>(r.frames) / r.seconds;
    std::println("{:<14} {:>10} frames {:>12.0f} frames/s {:>7.1f} ns/frame{}", name, r.frames, fps,
                 1e9 / fps, r.arrived == r.want ? "" : "  WRONG COUNT");
    if (r.arrived != r.want) {
        std::println("    arrived {}, want {}", r.arrived, r.want);
    }
    return r.arrived == r.want;
}

// Sends `frames` frames from `from`, flow numbers from `first` when
// `vary` (each frame then its own flow), and expects `want` to arrive.
auto run(Bench& b, NicId from, std::vector<std::byte> frame, std::size_t frames, bool vary,
         std::uint32_t first, std::size_t want) -> Result {
    const std::size_t before = b.underlay.frames;
    const auto start = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < frames; ++i) {
        if (vary) {
            set_flow(frame, first + static_cast<std::uint32_t>(i), true);
        }
        b.sw.transmit({.source = from, .frame = frame});
    }
    const std::chrono::duration<double> took = std::chrono::steady_clock::now() - start;
    return {frames, took.count(), b.underlay.frames - before, want};
}

}  // namespace

auto main(int argc, char** argv) -> int {
    std::size_t frames = default_frames;
    std::uint32_t budget = sec::default_flow_budget;
    bool usage = argc % 2 == 0;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view flag{argv[i]};
        if (flag == "--frames") {
            frames = std::strtoull(argv[i + 1], nullptr, 10);
        } else if (flag == "--flows") {
            budget = static_cast<std::uint32_t>(std::strtoul(argv[i + 1], nullptr, 10));
        } else {
            usage = true;
        }
    }
    constexpr std::uint32_t max_budget = ports_per_destination * udp_ports / 2;
    if (usage || frames == 0 || budget < 2 * flood_limit || budget > max_budget) {
        std::println(stderr, "usage: security_bench [--flows 128..{}] [--frames N]", max_budget);
        return 2;
    }
    auto b = std::make_unique<Bench>(budget);
    if (!b->ok) {
        std::println(stderr, "security_bench: setup refused");
        return EXIT_FAILURE;
    }
    std::println(
        "flow budget {}, {} frames per fixed-flow case, {} rules per direction in the "
        "1,000-rule cases, frames of {} bytes",
        budget, frames, many_rules, udp(nic_a, first_port).size());
    bool all = true;
    const auto one_flow = udp(nic_a, first_port);

    all =
        report("plain", run(*b, nic_plain, udp(nic_plain, first_port), frames, false, 0, frames)) &&
        all;

    // The engine is built by the first policy: measure memory from here.
    const std::size_t rss_before = resident_bytes();
    all = b->use(group_one, budget) && all;
    all = report("tracked", run(*b, nic_a, one_flow, frames, false, 0, frames)) && all;
    all = b->use(group_open, budget) && all;
    all = report("untracked", run(*b, nic_a, one_flow, frames, true, 0, frames)) && all;
    const auto* engine = b->sw.security();
    all = engine != nullptr && engine->flows().size() == 0 && all;

    // New flows fill the table to the budget exactly.
    all = b->use(group_one, budget) && all;
    all = report("new-1", run(*b, nic_a, one_flow, budget, true, 0, budget)) && all;
    const std::size_t rss_full = resident_bytes();
    all = b->sw.security()->flows().size() == budget && all;
    all = b->use(group_many, budget) && all;  // a new group flushes a's flows
    all = report("new-1000", run(*b, nic_a, one_flow, budget, true, 0, budget)) && all;
    all = b->use(group_closed, budget) && all;
    all = report("refused-1000", run(*b, nic_a, one_flow, budget, true, 0, 0)) && all;

    // Full: every new flow evicts the oldest of the NIC's embryonic flows.
    all = b->use(group_one, budget) && all;
    static_cast<void>(run(*b, nic_a, one_flow, budget, true, 0, budget));
    all = report("full-table", run(*b, nic_a, one_flow, budget, true, budget, budget)) && all;
    const auto evicted = b->sw.security_meter(nic_a)->flows_evicted;
    all = evicted == budget && all;

    // The flood: a's established TCP flow, one packet of it after each of
    // the flood NIC's SYNs from a new port.
    all = b->use(group_flood, budget) && all;  // a also gets TCP out
    {
        auto syn = tcp(nic_flood, first_port, pk::tcp_syn);
        const auto ack = tcp(nic_a, first_port, pk::tcp_ack);
        const std::size_t a_before = b->underlay.from_a;
        const std::size_t sent_before = b->underlay.frames;
        const std::size_t pairs = frames / 2;
        const auto start = std::chrono::steady_clock::now();
        for (std::size_t i = 0; i < pairs; ++i) {
            set_flow(syn, static_cast<std::uint32_t>(i), false);
            b->sw.transmit({.source = nic_flood, .frame = syn});
            b->sw.transmit({.source = nic_a, .frame = ack});
        }
        const std::chrono::duration<double> took = std::chrono::steady_clock::now() - start;
        const std::size_t a_arrived = b->underlay.from_a - a_before;
        all = report("syn-flood", {.frames = pairs * 2,
                                   .seconds = took.count(),
                                   .arrived = b->underlay.frames - sent_before,
                                   .want = pairs * 2}) &&
              all;
        const auto flood = b->sw.security_meter(nic_flood);
        std::println("    a's flow: {} of {} arrived; flood NIC: {} flows in use, {} evicted",
                     a_arrived, pairs, flood->flows_in_use, flood->flows_evicted);
        all = a_arrived == pairs && flood->flows_in_use <= flood_limit && all;
    }

    const double per_flow =
        static_cast<double>(rss_full - rss_before) / static_cast<double>(budget);
    std::println("resident memory: {:.1f} MiB for {} flows, {:.0f} bytes per flow",
                 static_cast<double>(rss_full - rss_before) / (1024.0 * 1024.0), budget, per_flow);
    return all ? EXIT_SUCCESS : EXIT_FAILURE;
}
