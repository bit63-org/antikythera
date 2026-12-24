// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Stream scale benchmark (.kiro/specs/fleet-scale-networking/ task 16,
// Requirement 10.4): a network role holding 1,048,576 NIC entries from
// VpcStream frames, what that costs in memory, and how long each delta
// takes to apply.
//
//   stream_scale_bench [--nics N] [--vnis V] [--deltas N]
//
// A real NetRole (one idle function, no tunnel, an underlay that drops
// everything) takes signed frames through vpc_stream(), the entry point
// helm's OarLink frames and the bulk channel both use, so every figure
// includes decode, the Ed25519 check, the applier's checks and
// publishing into the mapping snapshot and the VSwitch.
//
// The NICs are split evenly over `--vnis` VPCs (default 16, 65,536 each:
// a VPC's 10.0.0.0/16 block, the largest one IPv4 block can be, as one
// /16 subnet in the main table). The NICs spread over 2,047 VTEPs, each
// NIC with one IPv4 address. Every VPC arrives as one
// snapshot of 8,192-record parts, signed like the controller signs it;
// the frames are built and signed one part at a time, outside the timed
// region.
//
// It reports:
//
//   snapshot   time to submit every VPC's snapshot, and the resident
//              memory the role holds afterwards (per NIC)
//   move       one-record deltas, each moving a NIC to another VTEP
//   remove-add two-record deltas, alternately removing a NIC with its
//              address and adding it back (the role stays at its NIC
//              budget throughout)
//   resnapshot the first VPC's snapshot again, newer, as a role that
//              asked for one after a gap gets it, with the peak memory
//              while the old and new states both live
//
// For each delta kind: deltas per second on one core and the apply
// time's median, 99th percentile and maximum. Deltas are signed before
// the timed loop. The figures in .kiro/specs/fleet-scale-networking/
// design.md ("Benchmarks") come from a Release build with the defaults.

#include <malloc.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <expected>
#include <fstream>
#include <memory>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/signature_verifier.hpp"
#include "oar/net/mtu.hpp"
#include "oar/net/net_role.hpp"
#include "proto/vpc_stream.hpp"
#include "vpc_stream_support.hpp"

namespace {

namespace net = ak::oar::net;
namespace proto = ak::proto;
namespace st = ak::test::stream;
namespace vio = ak::oar::virtio;
using proto::StreamRecord;
using proto::StreamRecordType;
using Clock = std::chrono::steady_clock;

constexpr std::size_t default_nics = 1'048'576;
constexpr std::size_t default_deltas = 100'000;
constexpr std::uint16_t key_id = 1;
constexpr std::uint32_t vni_base = 0x10'0000;
constexpr std::uint64_t nic_base = 0x1'0000'0000;
constexpr std::uint32_t vtep_count = 2047;
constexpr std::size_t default_vnis = 16;
constexpr std::size_t max_nics_per_vni = 65'536;  // the VPC's /16
constexpr std::uint64_t subnet_id = 0x5B00;
constexpr std::size_t part_records = 8192;
constexpr std::uint32_t underlay_mtu = 9000;
constexpr vio::Gpa ram_base = 0x1000'0000;
constexpr std::size_t ram_size = 0x10000;
constexpr std::uint64_t first_sequence = 10;

// Time spent in the role's Ed25519 checks, so the reports can show what
// the rest of the apply path costs.
std::chrono::nanoseconds verify_time{0};

auto signer() -> const ak::test::TestSigner& {
    static const ak::test::TestSigner s{ak::test::rfc_test1_secret};
    return s;
}

auto resident_bytes() -> std::size_t {
    std::ifstream statm{"/proc/self/statm"};
    std::size_t total = 0;
    std::size_t resident = 0;
    statm >> total >> resident;
    return resident * static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
}

// The high-water mark of resident memory (VmHWM), in bytes.
auto peak_bytes() -> std::size_t {
    std::ifstream status{"/proc/self/status"};
    std::string line;
    while (std::getline(status, line)) {
        if (line.starts_with("VmHWM:")) {
            return std::strtoull(line.c_str() + 6, nullptr, 10) * 1024;
        }
    }
    return 0;
}

// Resets VmHWM to the current resident size (Linux 4.0+).
auto reset_peak() -> void {
    std::ofstream clear{"/proc/self/clear_refs"};
    clear << "5";
}

auto mib(std::size_t bytes) -> double {
    return static_cast<double>(bytes) / (1024.0 * 1024.0);
}

class IdleTransport final : public net::NetTransport {
public:
    IdleTransport() : _ram(ram_size) { static_cast<void>(_memory.add_region(ram_base, _ram)); }
    [[nodiscard]] auto memory() -> const vio::GuestMemory& override { return _memory; }
    [[nodiscard]] auto interrupts() -> vio::InterruptSink& override { return _irq; }
    [[nodiscard]] auto bind(vio::PciFunction& /*function*/)
        -> std::expected<void, std::string> override {
        return {};
    }

private:
    class NoInterrupts final : public vio::InterruptSink {
    public:
        auto raise(std::uint16_t /*vector*/) -> void override {}
    };
    std::vector<std::byte> _ram;
    vio::GuestMemory _memory;
    NoInterrupts _irq;
};

class Discard final : public net::DatagramSender {
public:
    auto send_to(const net::Ipv6Address& /*dst*/, std::uint16_t /*dst_port*/,
                 std::uint16_t /*flow_port*/, std::span<const std::byte> /*payload*/)
        -> bool override {
        return true;
    }
};

auto vtep_bytes(std::uint32_t n) -> std::array<std::byte, 16> {  // fd00::<n>, n from 1
    std::array<std::byte, 16> a{};
    a[0] = std::byte{0xFD};
    a[14] = static_cast<std::byte>(n >> 8U);
    a[15] = static_cast<std::byte>(n & 0xFFU);
    return a;
}

// NIC `i` of a VPC (from 0): its ID, MAC, VTEP and address.
struct Nic {
    std::uint64_t id{0};
    std::uint32_t global{0};
    std::uint32_t local{0};
};

auto binding(const Nic& n, std::uint32_t vtep) -> StreamRecord {
    const std::uint32_t g = n.global;
    return st::put(StreamRecordType::nic_binding,
                   st::Body{}
                       .le64(n.id)
                       .le64(subnet_id)
                       .bytes(vtep_bytes(vtep))
                       .bytes({0x02, 0x10, static_cast<std::uint8_t>(g >> 24U),
                               static_cast<std::uint8_t>(g >> 16U),
                               static_cast<std::uint8_t>(g >> 8U), static_cast<std::uint8_t>(g)})
                       .u8(0)
                       .u8(0)
                       .take());
}

auto address(const Nic& n) -> StreamRecord {
    const std::uint32_t l = n.local;
    return st::ipv4_address(
        {10, 0, static_cast<std::uint8_t>(l >> 8U), static_cast<std::uint8_t>(l)}, n.id);
}

auto home_vtep(std::uint32_t global) -> std::uint32_t {
    return 2 + (global % vtep_count);  // fd00::1 is the role itself
}

// The VPC's fixed records: settings (10.0.0.0/16), the subnet covering
// all of it and the main route table.
auto fixed_records() -> std::vector<StreamRecord> {
    return {
        st::vpc_settings(),
        st::put(
            StreamRecordType::subnet,
            st::Body{}.le64(subnet_id).bytes({10, 0, 0, 0}).le16(1).u8(0).u8(16).zero(16).take()),
        st::route_table(1, true)};
}

auto by_snapshot_order(const StreamRecord& a, const StreamRecord& b) -> bool {
    if (a.type != b.type) {
        return a.type < b.type;
    }
    return proto::detail::stream_sort_key(a.type, a.body) <
           proto::detail::stream_sort_key(b.type, b.body);
}

auto sign(proto::VpcStream s) -> std::vector<std::byte> {
    auto bytes = proto::encode_vpc_stream(s);
    if (!bytes) {
        std::println(stderr, "stream_scale_bench: encode refused a frame ({})",
                     static_cast<int>(bytes.error()));
        std::exit(EXIT_FAILURE);
    }
    const auto sig = signer().sign(proto::vpc_stream_signed_bytes(*bytes));
    proto::set_vpc_stream_signature(*bytes, sig);
    return *std::move(bytes);
}

auto frame(std::uint32_t vni, proto::StreamKind kind) -> proto::VpcStream {
    auto s = kind == proto::StreamKind::snapshot ? st::snapshot(first_sequence)
                                                 : st::delta(first_sequence, first_sequence);
    s.key_id = key_id;
    s.vni = vni;
    s.vpc_id = 0x0FC0'0000U + vni;
    return s;
}

struct Rig {
    IdleTransport idle;
    Discard underlay;
    std::unique_ptr<net::NetRole> role;
    std::size_t nics{0};
    std::size_t vnis{0};
    std::size_t per_vni{0};
    Clock::duration applying{0};

    [[nodiscard]] auto nic(std::size_t vni_index, std::uint32_t local) const -> Nic {
        const auto global = static_cast<std::uint32_t>(vni_index * per_vni) + local;
        return {.id = nic_base + global, .global = global, .local = local};
    }
    [[nodiscard]] static auto vni_of(std::size_t index) -> std::uint32_t {
        return vni_base + static_cast<std::uint32_t>(index);
    }

    // Submits VPC `index`'s snapshot up to `to`, adding the time spent in
    // vpc_stream() (not in building and signing the parts) to `applying`;
    // false if any part is refused.
    auto snapshot(std::size_t index, std::uint64_t to, std::uint64_t snapshot_id) -> bool {
        std::vector<StreamRecord> fixed = fixed_records();
        std::ranges::sort(fixed, by_snapshot_order);
        const std::size_t chunks = (per_vni + part_records - 1) / part_records;
        const auto parts = static_cast<std::uint16_t>(1 + (2 * chunks));
        for (std::uint16_t p = 0; p < parts; ++p) {
            auto s = frame(vni_of(index), proto::StreamKind::snapshot);
            s.to_sequence = to;
            s.snapshot_id = snapshot_id;
            s.part = p;
            s.part_count = parts;
            if (p == 0) {
                s.records = fixed;
            } else {
                const bool addresses = p > chunks;
                const std::size_t chunk = (p - 1) % chunks;
                const std::size_t first = chunk * part_records;
                const std::size_t last = std::min(per_vni, first + part_records);
                for (std::size_t i = first; i < last; ++i) {
                    const auto n = nic(index, static_cast<std::uint32_t>(i));
                    s.records.push_back(addresses ? address(n) : binding(n, home_vtep(n.global)));
                }
                std::ranges::sort(s.records, by_snapshot_order);
            }
            const auto bytes = sign(std::move(s));
            const auto start = Clock::now();
            const auto status = role->vpc_stream(bytes);
            applying += Clock::now() - start;
            if (status != ak::helm::oar::Status::ok) {
                return false;
            }
        }
        const auto state = role->streams().state(vni_of(index));
        return state && state->sequence() == to;
    }
};

auto make_rig(std::size_t nics, std::size_t vnis) -> std::unique_ptr<Rig> {
    auto r = std::make_unique<Rig>();
    r->nics = nics;
    r->vnis = vnis;
    r->per_vni = nics / vnis;
    const auto plan = net::plan_mtu(underlay_mtu, 0);
    if (!plan) {
        return nullptr;
    }
    const std::array keys{ak::test::controller_key(key_id, ak::test::rfc_test1_public)};
    auto v = ak::hull::SignatureVerifier::create(keys);
    if (!v) {
        return nullptr;
    }
    auto shared = std::make_shared<ak::hull::SignatureVerifier>(std::move(*v));
    std::vector<net::NetTransport*> transports{&r->idle};
    net::Ipv6Address self{};
    std::ranges::copy(vtep_bytes(1), self.begin());
    auto role = net::NetRole::create(
        {.vtep = self,
         .server_id = 1,
         .mtu = *plan,
         .queue_size = net::NetParams{}.queue_size,
         .tx_budget = net::NetParams{}.tx_budget,
         .vtep_config = {},
         .tunnel = std::nullopt,
         .mtu_grace = {},
         .clock = {},
         .metadata = std::nullopt,
         .flows = {},
         .budgets = {.nic_entries = std::max(nics, net::NetRoleConfig::Budgets{}.nic_entries),
                     .held_deltas = net::NetRoleConfig::Budgets{}.held_deltas}},
        transports,
        [shared](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                 std::uint16_t id) {
            const auto start = Clock::now();
            const bool ok = shared->verify(msg, sig, id).has_value();
            verify_time += Clock::now() - start;
            return ok;
        },
        r->underlay, nullptr);
    if (!role) {
        std::println(stderr, "stream_scale_bench: {}", role.error());
        return nullptr;
    }
    r->role = std::move(*role);
    return r;
}

struct Latency {
    std::string_view name;
    std::size_t deltas{0};
    std::size_t records{0};
    std::vector<double> us;           // each delta's apply time
    std::vector<double> unsigned_us;  // the same less the signature check
};

struct Spread {
    double per_second{0};
    double p50{0};
    double p99{0};
    double max{0};
};

auto spread(std::vector<double>& us) -> Spread {
    std::ranges::sort(us);
    double total = 0;
    for (const double u : us) {
        total += u;
    }
    const auto at = [&us](double q) {
        return us.at(
            std::min(us.size() - 1, static_cast<std::size_t>(q * static_cast<double>(us.size()))));
    };
    return {.per_second = static_cast<double>(us.size()) / (total / 1e6),
            .p50 = at(0.50),
            .p99 = at(0.99),
            .max = us.back()};
}

auto report(Latency& l) -> void {
    const auto all = spread(l.us);
    const auto rest = spread(l.unsigned_us);
    std::println(
        "{:<10} {:>7} deltas of {} record(s): {:>6.0f} deltas/s, apply p50 {:.1f} us, "
        "p99 {:.1f} us, max {:.1f} us",
        l.name, l.deltas, l.records, all.per_second, all.p50, all.p99, all.max);
    std::println(
        "{:<10} less the signature check: {:>6.0f} deltas/s, apply p50 {:.1f} us, "
        "p99 {:.1f} us, max {:.1f} us",
        "", rest.per_second, rest.p50, rest.p99, rest.max);
}

// Applies pre-signed deltas in order, timing each.
auto run(Rig& r, std::string_view name, std::size_t records,
         const std::vector<std::vector<std::byte>>& deltas) -> bool {
    Latency l{
        .name = name, .deltas = deltas.size(), .records = records, .us = {}, .unsigned_us = {}};
    l.us.reserve(deltas.size());
    l.unsigned_us.reserve(deltas.size());
    for (const auto& d : deltas) {
        const auto verified = verify_time;
        const auto start = Clock::now();
        const auto status = r.role->vpc_stream(d);
        const auto took = Clock::now() - start;
        l.us.push_back(std::chrono::duration<double, std::micro>(took).count());
        l.unsigned_us.push_back(
            std::chrono::duration<double, std::micro>(took - (verify_time - verified)).count());
        if (status != ak::helm::oar::Status::ok) {
            std::println(stderr, "stream_scale_bench: {}: a delta was refused", name);
            return false;
        }
    }
    report(l);
    return true;
}

auto bench(std::size_t nics, std::size_t vnis, std::size_t delta_count) -> bool {
    const auto rss_start = resident_bytes();
    auto r = make_rig(nics, vnis);
    if (!r) {
        return false;
    }
    const auto rss_role = resident_bytes();
    std::println("role: {} NICs in {} VPC(s), {} per VPC, {} VTEPs", nics, vnis, r->per_vni,
                 vtep_count);

    // Snapshots, one VPC at a time (signing is outside the timed region).
    double slowest = 0;
    const auto verified = verify_time;
    for (std::size_t v = 0; v < vnis; ++v) {
        const auto before = r->applying;
        if (!r->snapshot(v, first_sequence, 1)) {
            std::println(stderr,
                         "stream_scale_bench: VPC {} snapshot refused (counters: {} "
                         "refused, {} over budget)",
                         v, r->role->streams().counters().refused,
                         r->role->streams().counters().refused_over_budget);
            return false;
        }
        slowest = std::max(slowest, std::chrono::duration<double>(r->applying - before).count());
    }
    const double took = std::chrono::duration<double>(r->applying).count();
    const std::size_t parts = vnis * (1 + (2 * ((r->per_vni + part_records - 1) / part_records)));
    malloc_trim(0);
    const auto rss_loaded = resident_bytes();
    const auto held = rss_loaded - rss_role;
    std::println(
        "snapshot:  {:.2f} s to sign-check, apply and publish {} records in {} parts "
        "({:.2f} us/record; {:.2f} s of it signature checks); slowest VPC {:.2f} s",
        took, nics * 2, parts, took * 1e6 / static_cast<double>(nics * 2),
        std::chrono::duration<double>(verify_time - verified).count(), slowest);
    std::println(
        "memory:    {:.1f} MiB resident for the streams ({:.0f} bytes per NIC with its "
        "address); role alone {:.1f} MiB",
        mib(held), static_cast<double>(held) / static_cast<double>(nics),
        mib(rss_role - rss_start));

    // Moves: NIC k to the next VTEP over, spread over every VPC.
    std::vector<std::uint64_t> seq(vnis, first_sequence);
    std::vector<std::vector<std::byte>> deltas;
    deltas.reserve(delta_count);
    const std::uint32_t stride = 7919;  // a prime: spreads the NICs touched
    for (std::size_t i = 0; i < delta_count; ++i) {
        const std::size_t v = i % vnis;
        const auto local = static_cast<std::uint32_t>((i * stride) % r->per_vni);
        const auto n = r->nic(v, local);
        auto d = frame(Rig::vni_of(v), proto::StreamKind::delta);
        d.from_sequence = d.to_sequence = ++seq[v];
        d.records = {binding(n, home_vtep(n.global + 1 + static_cast<std::uint32_t>(i)))};
        deltas.push_back(sign(std::move(d)));
    }
    bool ok = run(*r, "move", 1, deltas);

    // Remove and add back: NIC k and its address go, then return.
    deltas.clear();
    for (std::size_t i = 0; i < delta_count; ++i) {
        const std::size_t pair = i / 2;
        const std::size_t v = pair % vnis;
        const auto n = r->nic(v, static_cast<std::uint32_t>((pair * stride + 1) % r->per_vni));
        const auto bound = binding(n, home_vtep(n.global));
        auto d = frame(Rig::vni_of(v), proto::StreamKind::delta);
        d.from_sequence = d.to_sequence = ++seq[v];
        if (i % 2 == 0) {
            d.records = {st::remove_of(address(n)), st::remove_of(bound)};
        } else {
            d.records = {bound, address(n)};
        }
        deltas.push_back(sign(std::move(d)));
    }
    ok = run(*r, "remove-add", 2, deltas) && ok;
    deltas.clear();
    deltas.shrink_to_fit();
    malloc_trim(0);

    // A newer snapshot of the first VPC replaces its state.
    reset_peak();
    const auto rss_before = resident_bytes();
    const auto before = r->applying;
    if (!r->snapshot(0, seq[0] + 1, 2)) {
        std::println(stderr, "stream_scale_bench: the resnapshot was refused");
        return false;
    }
    const double again = std::chrono::duration<double>(r->applying - before).count();
    std::println(
        "resnapshot: {:.2f} s for {} NICs; peak {:.1f} MiB above the steady state "
        "while both states lived",
        again, r->per_vni, mib(peak_bytes() > rss_before ? peak_bytes() - rss_before : 0));
    const auto& c = r->role->streams().counters();
    if (c.refused != 0 || c.deltas_held != 0 || c.deltas_dropped != 0) {
        std::println(stderr, "stream_scale_bench: {} refused, {} held, {} dropped", c.refused,
                     c.deltas_held, c.deltas_dropped);
        ok = false;
    }
    return ok;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    std::size_t nics = default_nics;
    std::size_t vnis = default_vnis;
    std::size_t deltas = default_deltas;
    bool usage = argc % 2 == 0;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view flag{argv[i]};
        const auto value = std::strtoull(argv[i + 1], nullptr, 10);
        if (flag == "--nics") {
            nics = value;
        } else if (flag == "--vnis") {
            vnis = value;
        } else if (flag == "--deltas") {
            deltas = value;
        } else {
            usage = true;
        }
    }
    if (usage || vnis == 0 || nics < vnis || nics / vnis > max_nics_per_vni || nics % vnis != 0 ||
        deltas < 2) {
        std::println(stderr,
                     "usage: stream_scale_bench [--nics N] [--vnis V] [--deltas N]\n"
                     "       (N a multiple of V, at most {} NICs per VPC)",
                     max_nics_per_vni);
        return 2;
    }
    return bench(nics, vnis, deltas) ? EXIT_SUCCESS : EXIT_FAILURE;
}
