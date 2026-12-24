// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Edge benchmark (vpc-internet-gateways task 11, Requirements 11.1 and
// 11.4): what one edge role's forwarding path costs with a full regional
// table.
//
//   edge_bench [--entries N] [--frames N]
//   edge_bench --port DEV --peer DEV [--io packet|xdp] [--entries N] [--seconds S]
//   edge_bench --bulk on [--entries N]
//
// The table holds `--entries` entries (default 1,048,576, the Requirement
// 11.1 floor): one /12 IPv4 pool, an internet gateway for each of 256
// VPCs, one NAT gateway address with 63 port blocks, and Elastic IPs for
// the rest, owned by 2,047 host VTEPs (the TunnelPeers cap). It reports
// how long the snapshot took to build and install and the resident
// memory of the table, then of the per-address meters once every address
// has carried traffic.
//
// Table mode (the default, what ctest runs small) calls the forwarder
// directly on 64-byte frames, with a counting underlay and outside port:
//
//   outbound        from_host, each frame from the next Elastic IP's NIC
//                   (spread over the whole table, so most lookups miss
//                   the CPU caches)
//   outbound-hot    from_host, one NIC
//   inbound         from_outside, each frame to the next Elastic IP
//   inbound-hot     from_outside, one Elastic IP
//   nat-return      from_outside to the NAT gateway address, each frame
//                   to the next of its 64,512 ports
//
// Bulk mode (fleet-scale-networking task 16, Requirement 10.4) loads the
// same table as an edge slice over the bulk channel: every part of the
// snapshot is encoded and signed like the controller does, put in a
// harbor FrameStore on 127.0.0.1 behind TLS, and announced by a
// FrameNotice. Timed from the first fetch to the installed table, each
// notice goes through a BulkFetcher over TlsFrameSource (one TLS
// connection per frame, as the role makes them; the digest is checked
// against the notice), then the role's decode and Ed25519 check, then
// EdgeTable::submit. It reports the fetch time, the bytes and rate, and
// the decode, verify and install time.
//
// Port mode drives real ports: the edge's outside port on `--port`, a
// PacketSocketPort with `--io packet` (the default) or an XdpPort with
// `--io xdp` (task 16), and a PacketSocketPort on `--peer` (the
// "internet"), normally the two ends of a veth pair, at 64, 512 and 1,500
// bytes (whole Ethernet frames with the FCS, so 60, 508 and 1,496 bytes
// reach the socket). Needs CAP_NET_RAW (and for XDP CAP_NET_ADMIN and
// CAP_BPF); for example, as root:
//
//   ip link add eb0 type veth peer name eb1
//   ip link set eb0 up; ip link set eb1 up
//   edge_bench --port eb0 --peer eb1
//   edge_bench --port eb0 --peer eb1 --io xdp
//
//   inbound    a generator thread sends to every Elastic IP in turn from
//              the peer; the edge thread receives from the port, forwards
//              (from_outside) and, as the role's underlay would, encodes
//              Geneve and seals the frame with ChaCha20-Poly1305
//   outbound   the edge thread opens a sealed Geneve datagram from a
//              host, decodes it, forwards (from_host) and sends it out
//              the port; a sink thread on the peer counts arrivals
//
// Each line gives frames per second on the edge thread's busy time (one
// core) and where that time went in nanoseconds per frame: port (the
// socket rings and system calls), crypto (Geneve and the AEAD), table
// (the forwarder: parse, lookup, rewrite, meters). The figures include a
// few clock reads per frame. The real WireGuard path adds the transport
// header, padding and the UDP socket, which this leaves out; the figures
// in .kiro/specs/vpc-internet-gateways/design.md ("Edge benchmark") come
// from a Release build with the defaults.

#include <malloc.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <numeric>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <openssl/evp.h>

#include "ed25519_test_support.hpp"
#include "edge_packets.hpp"
#include "harbor/frame_store.hpp"
#include "hull/signature_verifier.hpp"
#include "oar/net/bulk_fetch.hpp"
#include "oar/net/edge/edge_forwarder.hpp"
#include "oar/net/edge/edge_table.hpp"
#include "oar/net/edge/packet_socket_port.hpp"
#include "oar/net/edge/xdp_port.hpp"
#include "oar/net/geneve.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/wireguard.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/frame_notice.hpp"
#include "tls_test_support.hpp"

namespace {

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace geneve = ak::oar::net::geneve;
namespace pk = ak::oar::net::packet;
namespace proto = ak::proto;
namespace wg = ak::oar::net::wg;
namespace ep = ak::test::edge;
using proto::EdgeEntry;
using proto::EdgeEntryKind;
using Clock = std::chrono::steady_clock;

constexpr std::size_t default_entries = net::default_edge_capacity;
constexpr std::size_t default_frames = 2'000'000;
constexpr std::uint32_t vpcs = 256;
constexpr std::uint32_t host_count = 2047;  // TunnelPeers holds 2,048, one is the other edge
constexpr std::uint64_t igw_base = 0x6000'0000;
constexpr std::uint64_t natgw = 0x6100'0000;
constexpr std::uint64_t nic_base = 0x10'0000;
constexpr std::uint16_t nat_blocks = 63;
constexpr std::uint16_t nat_block_ports = 1024;
constexpr std::uint16_t nat_first_port = 1024;
constexpr std::uint32_t nat_ports = std::uint32_t{nat_blocks} * nat_block_ports;  // 64,512
constexpr std::size_t fixed_entries = 1 + vpcs + 1 + nat_blocks;  // pool, gateways, NAT
constexpr std::uint32_t pool_base = 44U << 24U;                   // 44.0.0.0/12
constexpr std::uint8_t pool_length = 12;
constexpr std::uint32_t pool_size = 1U << 20U;
constexpr std::uint32_t nat_public = pool_base + pool_size - 2;  // 44.15.255.254
constexpr std::size_t ethernet_fcs = 4;
constexpr std::size_t udp_headers = 14 + 20 + 8;
constexpr std::uint16_t remote_port = 443;
constexpr std::uint16_t client_port = 40000;
constexpr std::size_t host_samples = 4096;  // sealed host datagrams in port mode
constexpr std::size_t rx_budget = 256;

auto ip4(std::uint32_t a) -> ep::Ip4 {
    return ep::ip4(static_cast<std::uint8_t>(a >> 24U), static_cast<std::uint8_t>(a >> 16U),
                   static_cast<std::uint8_t>(a >> 8U), static_cast<std::uint8_t>(a));
}

auto pad(const ep::Ip4& a) -> proto::Ipv6Address {
    proto::Ipv6Address out{};
    std::ranges::copy(a, out.begin());
    return out;
}

auto vtep(std::uint32_t n) -> net::Ipv6Address {  // fd00::<n>, n from 1
    net::Ipv6Address v{};
    v[0] = std::byte{0xFD};
    v[14] = static_cast<std::byte>(n >> 8U);
    v[15] = static_cast<std::byte>(n);
    return v;
}

const auto remote = ep::ip4(198, 51, 100, 20);

// Elastic IP `i`: public 44.0.0.0 + i, VPC 1 + i % 256, private
// 10.1.0.0 + i / 256 in it, NIC nic_base + i on host 1 + i % 2047.
struct Nic {
    std::uint32_t vni;
    ep::Ip4 pub;
    ep::Ip4 priv;
    std::uint64_t id;
    net::Ipv6Address owner;
};

auto nic(std::uint32_t i) -> Nic {
    return {.vni = 1 + (i % vpcs),
            .pub = ip4(pool_base + i),
            .priv = ip4((10U << 24U) + (1U << 16U) + (i / vpcs)),
            .id = nic_base + i,
            .owner = vtep(1 + (i % host_count))};
}

const auto nat_priv = ep::ip4(10, 200, 0, 1);

auto block_owner(std::uint16_t block) -> net::Ipv6Address {
    return vtep(1 + block);
}

auto entries(std::size_t total) -> std::vector<EdgeEntry> {
    std::vector<EdgeEntry> out;
    out.reserve(total);
    EdgeEntry pool{};
    pool.kind = EdgeEntryKind::pool;
    pool.family = proto::edge_family_ipv4;
    pool.length = pool_length;
    pool.public_address = pad(ip4(pool_base));
    out.push_back(pool);
    for (std::uint32_t v = 1; v <= vpcs; ++v) {
        EdgeEntry g{};
        g.kind = EdgeEntryKind::internet_gateway;
        g.family = proto::edge_family_none;
        g.vni = v;
        g.id = igw_base + v;
        out.push_back(g);
    }
    EdgeEntry nat{};
    nat.kind = EdgeEntryKind::address;
    nat.family = proto::edge_family_ipv4;
    nat.length = 32;
    nat.vni = 1;
    nat.public_address = pad(ip4(nat_public));
    nat.private_address = pad(nat_priv);
    nat.id = natgw;
    out.push_back(nat);
    for (std::uint16_t b = 0; b < nat_blocks; ++b) {
        EdgeEntry e{};
        e.kind = EdgeEntryKind::nat_block;
        e.family = proto::edge_family_ipv4;
        e.length = 32;
        e.vni = 1;
        e.public_address = nat.public_address;
        e.id = natgw;
        e.owner_vtep = block_owner(b);
        e.port = static_cast<std::uint16_t>(nat_first_port + (b * nat_block_ports));
        out.push_back(e);
    }
    for (std::uint32_t i = 0; out.size() < total; ++i) {
        const auto n = nic(i);
        EdgeEntry e{};
        e.kind = EdgeEntryKind::address;
        e.family = proto::edge_family_ipv4;
        e.length = 32;
        e.vni = n.vni;
        e.public_address = pad(n.pub);
        e.private_address = pad(n.priv);
        e.id = n.id;
        e.owner_vtep = n.owner;
        out.push_back(e);
    }
    return out;
}

auto resident_bytes() -> std::size_t {
    std::ifstream statm{"/proc/self/statm"};
    std::size_t total = 0;
    std::size_t resident = 0;
    statm >> total >> resident;
    return resident * static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
}

auto mib(std::size_t bytes) -> double {
    return static_cast<double>(bytes) / (1024.0 * 1024.0);
}

auto seconds_since(Clock::time_point start) -> double {
    return std::chrono::duration<double>(Clock::now() - start).count();
}

// The table as a snapshot in max_edge_entries parts, as the controller
// sends it.
auto snapshot_parts(std::size_t total) -> std::vector<proto::EdgeMapping> {
    auto all = entries(total);
    const std::size_t parts = (all.size() + proto::max_edge_entries - 1) / proto::max_edge_entries;
    std::vector<proto::EdgeMapping> out;
    out.reserve(parts);
    for (std::size_t p = 0; p < parts; ++p) {
        proto::EdgeMapping m{};
        m.server_id = 1;
        m.key_id = 1;
        m.kind = proto::EdgeMappingKind::snapshot;
        m.part = static_cast<std::uint16_t>(p);
        m.part_count = static_cast<std::uint16_t>(parts);
        m.snapshot_id = 1;
        m.to_sequence = 1;
        const auto first = p * proto::max_edge_entries;
        const auto last = std::min(all.size(), first + proto::max_edge_entries);
        m.entries.assign(all.begin() + static_cast<std::ptrdiff_t>(first),
                         all.begin() + static_cast<std::ptrdiff_t>(last));
        out.push_back(std::move(m));
    }
    return out;
}

// Submits the snapshot's parts and installs them.
auto load(net::EdgeTable& table, std::size_t total) -> bool {
    for (const auto& m : snapshot_parts(total)) {
        if (!table.submit(m).has_value()) {
            return false;
        }
    }
    table.poll();
    return table.entries() == total;
}

auto forwarder_config() -> edge::EdgeForwarderConfig {
    edge::EdgeForwarderConfig c{};
    c.outside4 = ep::ip4(192, 0, 2, 7);
    c.outside_mac = {std::byte{0x02}, std::byte{0xED}, std::byte{0},
                     std::byte{0},    std::byte{0},    std::byte{1}};
    c.next_hop_mac = {std::byte{0x02}, std::byte{0xAA}, std::byte{0},
                      std::byte{0},    std::byte{0},    std::byte{1}};
    c.gateway_mac = {std::byte{0x02}, std::byte{0x47}, std::byte{0},
                     std::byte{0},    std::byte{0},    std::byte{1}};
    return c;
}

// A UDP frame of `wire` bytes on the wire (FCS included).
auto udp_frame(const ep::Ip4& src, const ep::Ip4& dst, std::uint16_t sport, std::uint16_t dport,
               std::size_t wire) -> std::vector<std::byte> {
    const std::size_t payload = wire - ethernet_fcs - udp_headers;
    return ep::ethernet(ep::ipv4_packet(src, dst, pk::ipproto_udp, ep::udp(sport, dport, payload)));
}

constexpr std::size_t ip_src = 14 + 12;
constexpr std::size_t ip_dst = 14 + 16;
constexpr std::size_t udp_dport = 14 + 20 + 2;

// The forwarder reads neither checksum (it updates them incrementally),
// so the cases rewrite addresses and ports in place.
auto set_ip(std::span<std::byte> f, std::size_t at, const ep::Ip4& a) -> void {
    std::ranges::copy(a, f.begin() + static_cast<std::ptrdiff_t>(at));
}

// Visits every Elastic IP once per `count` steps in a scattered order: a
// stride coprime to the count.
struct Spread {
    std::uint32_t count;
    std::uint32_t stride;
    std::uint32_t at{0};

    explicit Spread(std::uint32_t n) : count{n}, stride{coprime_stride(n)} {}
    auto next() -> std::uint32_t {
        at = static_cast<std::uint32_t>((std::uint64_t{at} + stride) % count);
        return at;
    }

    static auto coprime_stride(std::uint32_t n) -> std::uint32_t {
        std::uint32_t s = 2'654'435'761U % n;
        while (std::gcd(s, n) != 1) {
            ++s;
        }
        return s;
    }
};

class CountingHosts final : public net::Underlay {
public:
    auto send(const net::RemoteFrame& /*f*/) -> void override { ++frames; }
    std::size_t frames{0};
};

class CountingOutside final : public edge::OutsidePort {
public:
    auto send(std::span<const std::byte> /*frame*/) -> bool override {
        ++frames;
        return true;
    }
    std::size_t frames{0};
};

struct Line {
    std::string_view name;
    std::size_t frames;
    double seconds;
    std::size_t arrived;
    std::size_t want;
};

auto report(const Line& l) -> bool {
    const double fps = static_cast<double>(l.frames) / l.seconds;
    std::println("{:<14} {:>10} frames {:>12.0f} frames/s {:>7.1f} ns/frame{}", l.name, l.frames,
                 fps, 1e9 / fps, l.arrived == l.want ? "" : "  WRONG COUNT");
    if (l.arrived != l.want) {
        std::println("    arrived {}, want {}", l.arrived, l.want);
    }
    return l.arrived == l.want;
}

struct TableRig {
    net::EdgeTable table;
    CountingHosts hosts;
    CountingOutside outside;
    edge::EdgeForwarder fwd;
    edge::EdgeClock::time_point now{std::chrono::seconds{100}};
    std::uint32_t nics;

    explicit TableRig(std::size_t total)
        : table{total},
          fwd{table, hosts, outside, forwarder_config()},
          nics{static_cast<std::uint32_t>(total - fixed_entries)} {}

    auto outbound(std::size_t frames, bool hot, std::string_view name) -> bool {
        auto f = udp_frame(nic(0).priv, remote, client_port, remote_port, 64);
        const auto before = outside.frames;
        Spread s{nics};
        const auto start = Clock::now();
        for (std::size_t i = 0; i < frames; ++i) {
            const auto n = nic(hot ? 0 : s.next());
            set_ip(f, ip_src, n.priv);
            fwd.from_host(
                {.peer = n.owner,
                 .peer_is_edge = false,
                 .vni = n.vni,
                 .nics = {.src = geneve::NicId{n.id}, .dst = geneve::NicId{igw_base + n.vni}},
                 .frame = f},
                now);
        }
        return report({name, frames, seconds_since(start), outside.frames - before, frames});
    }

    auto inbound(std::size_t frames, bool hot, std::string_view name) -> bool {
        auto f = udp_frame(remote, nic(0).pub, remote_port, client_port, 64);
        const auto before = hosts.frames;
        Spread s{nics};
        const auto start = Clock::now();
        for (std::size_t i = 0; i < frames; ++i) {
            set_ip(f, ip_dst, nic(hot ? 0 : s.next()).pub);
            f[14 + 8] = std::byte{64};  // the TTL the edge lowers
            fwd.from_outside(f, now);
        }
        return report({name, frames, seconds_since(start), hosts.frames - before, frames});
    }

    auto nat_return(std::size_t frames) -> bool {
        const auto nat_address = ip4(nat_public);
        auto f = udp_frame(remote, nat_address, remote_port, nat_first_port, 64);
        const auto before = hosts.frames;
        const auto start = Clock::now();
        for (std::size_t i = 0; i < frames; ++i) {
            set_ip(f, ip_dst, nat_address);  // the forwarder rewrote it
            ep::put16(f, udp_dport, static_cast<std::uint16_t>(nat_first_port + (i % nat_ports)));
            f[14 + 8] = std::byte{64};
            fwd.from_outside(f, now);
        }
        return report({"nat-return", frames, seconds_since(start), hosts.frames - before, frames});
    }

    // One frame to and from every Elastic IP, so every meter exists.
    auto touch_all() -> void {
        auto in = udp_frame(remote, nic(0).pub, remote_port, client_port, 64);
        for (std::uint32_t i = 0; i < nics; ++i) {
            set_ip(in, ip_dst, nic(i).pub);
            in[14 + 8] = std::byte{64};
            fwd.from_outside(in, now);
        }
    }
};

auto table_mode(std::size_t total, std::size_t frames) -> bool {
    const auto rss_start = resident_bytes();
    auto r = std::make_unique<TableRig>(total);
    const auto start = Clock::now();
    if (!load(r->table, total)) {
        std::println(stderr, "edge_bench: the snapshot was refused");
        return false;
    }
    const double took = seconds_since(start);
    malloc_trim(0);
    const auto rss_table = resident_bytes();
    std::println("table: {} entries ({} Elastic IPs, {} VPCs, {} NAT ports, {} hosts)", total,
                 r->nics, vpcs, nat_ports, host_count);
    std::println("snapshot: {:.2f} s to submit {} parts and install", took,
                 (total + proto::max_edge_entries - 1) / proto::max_edge_entries);
    std::println("table memory: {:.1f} MiB resident, {:.0f} bytes per entry",
                 mib(rss_table - rss_start),
                 static_cast<double>(rss_table - rss_start) / static_cast<double>(total));
    r->touch_all();
    const auto rss_meters = resident_bytes();
    std::println("meters: {:.1f} MiB resident for {} addresses with traffic, {:.0f} bytes each",
                 mib(rss_meters - rss_table), r->fwd.meters().size(),
                 static_cast<double>(rss_meters - rss_table) /
                     static_cast<double>(std::max<std::size_t>(1, r->fwd.meters().size())));
    bool all = r->fwd.meters().size() == r->nics;
    all = r->outbound(frames, false, "outbound") && all;
    all = r->outbound(frames, true, "outbound-hot") && all;
    all = r->inbound(frames, false, "inbound") && all;
    all = r->inbound(frames, true, "inbound-hot") && all;
    all = r->nat_return(frames) && all;
    const auto& c = r->fwd.counters();
    if (c.edge_drop_owner + c.edge_drop_no_entry + c.edge_drop_no_block + c.edge_drop_gateway +
            c.edge_drop_malformed + c.edge_drop_spoofed + c.edge_drop_rate !=
        0) {
        std::println(stderr, "edge_bench: the forwarder dropped frames it should have passed");
        all = false;
    }
    return all;
}

// ---- Bulk mode ---------------------------------------------------------------

auto bulk_mode(std::size_t total) -> bool {
    // The store and the role's client certificate, from one test CA.
    ak::test::TestCa ca{"edge bench CA"};
    const auto store_pem = ca.issue("frame-store", "IP:127.0.0.1");
    const auto role_pem = ca.issue("oar-net", "IP:127.0.0.1");
    const ak::tls::Config server{.role = ak::tls::Role::server,
                                 .ca_pem = ca.cert_pem(),
                                 .cert_pem = store_pem.cert,
                                 .key_pem = store_pem.key,
                                 .peer_name = {}};
    const ak::tls::Config client{.role = ak::tls::Role::client,
                                 .ca_pem = ca.cert_pem(),
                                 .cert_pem = role_pem.cert,
                                 .key_pem = role_pem.key,
                                 .peer_name = {}};
    auto store = ak::harbor::FrameStore::create(server, "127.0.0.1", 0);
    auto source = net::TlsFrameSource::create(client);
    const std::array keys{ak::test::controller_key(1, ak::test::rfc_test1_public)};
    auto verifier = ak::hull::SignatureVerifier::create(keys);
    if (!store || !source || !verifier) {
        std::println(stderr, "edge_bench: bulk channel setup failed");
        return false;
    }

    // The controller's part: encode, sign, store and announce every part.
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    std::vector<proto::FrameNotice> notices;
    std::size_t bytes = 0;
    for (const auto& m : snapshot_parts(total)) {
        auto frame = proto::encode_edge_mapping(m);
        if (!frame) {
            std::println(stderr, "edge_bench: encode refused a part");
            return false;
        }
        proto::set_edge_mapping_signature(*frame,
                                          signer.sign(proto::edge_mapping_signed_bytes(*frame)));
        proto::FrameNotice n{.kind = proto::FrameKind::edge_mapping,
                             .vni_or_scope = 1,
                             .sequence_or_version = 1,
                             .size = static_cast<std::uint32_t>(frame->size()),
                             .sha256 = {}};
        unsigned len = 0;
        static_cast<void>(EVP_Digest(frame->data(), frame->size(),
                                     reinterpret_cast<unsigned char*>(n.sha256.data()), &len,
                                     EVP_sha256(), nullptr));
        bytes += frame->size();
        static_cast<void>((*store)->put(*std::move(frame)));
        notices.push_back(n);
    }

    net::BulkFetchConfig config;
    config.endpoints = {{.host = "127.0.0.1", .port = (*store)->port()}};
    net::BulkFetcher fetcher{**source, std::move(config)};
    net::EdgeTable table{total};
    const auto rss_start = resident_bytes();
    Clock::duration fetching{0};
    Clock::duration applying{0};
    const auto start = Clock::now();
    for (const auto& n : notices) {
        const auto fetch_start = Clock::now();
        auto r = fetcher.fetch(n);
        const auto fetched = Clock::now();
        fetching += fetched - fetch_start;
        if (r.outcome != net::FetchOutcome::fetched) {
            std::println(stderr, "edge_bench: a fetch fell back");
            return false;
        }
        // The edge role's part: decode, check the signature, submit.
        auto m = proto::decode_edge_mapping(r.frame);
        if (!m ||
            !verifier->verify(proto::edge_mapping_signed_bytes(r.frame), m->signature, m->key_id) ||
            !table.submit(*m).has_value()) {
            std::println(stderr, "edge_bench: a part was refused");
            return false;
        }
        applying += Clock::now() - fetched;
    }
    const auto install_start = Clock::now();
    table.poll();
    const auto end = Clock::now();
    applying += end - install_start;
    if (table.entries() != total) {
        std::println(stderr, "edge_bench: {} of {} entries installed", table.entries(), total);
        return false;
    }
    malloc_trim(0);
    const auto rss_table = resident_bytes();
    const auto secs = [](Clock::duration d) { return std::chrono::duration<double>(d).count(); };
    const auto& c = fetcher.counters();
    std::println("bulk: {} entries in {} frames, {:.1f} MiB, over TLS from a FrameStore", total,
                 notices.size(), mib(bytes));
    std::println("fetch: {:.2f} s ({:.1f} MiB/s, {:.1f} ms per frame, {} attempts, {} fell back)",
                 secs(fetching), mib(bytes) / secs(fetching),
                 secs(fetching) * 1e3 / static_cast<double>(notices.size()), c.attempts,
                 c.fallbacks);
    std::println("apply: {:.2f} s to decode, check signatures, submit and install", secs(applying));
    std::println(
        "total: {:.2f} s from the first notice to the installed table; table memory "
        "{:.1f} MiB resident",
        secs(end - start), mib(rss_table > rss_start ? rss_table - rss_start : 0));
    return (*store)->served() == notices.size();
}

// ---- Port mode ---------------------------------------------------------------

using Ns = std::chrono::nanoseconds;

// The role's underlay, roughly: Geneve encode, then ChaCha20-Poly1305
// over it into a datagram buffer. Timed on its own.
class SealingHosts final : public net::Underlay {
public:
    explicit SealingHosts(wg::Aead aead) : _aead{std::move(aead)}, _out(1U << 16U) {}

    auto send(const net::RemoteFrame& f) -> void override {
        const auto start = Clock::now();
        const auto payload = geneve::encode({.vni = f.vni, .nics = f.nics, .oam = false}, f.frame);
        if (payload && _aead.seal(++_counter, *payload,
                                  std::span{_out}.first(payload->size() + wg::tag_size))) {
            ++frames;
        }
        crypto += Clock::now() - start;
    }

    std::size_t frames{0};
    Ns crypto{0};

private:
    wg::Aead _aead;
    std::vector<std::byte> _out;
    std::uint64_t _counter{0};
};

// The real port, with its send() time taken out of the forwarder's.
class TimedPort final : public edge::OutsidePort {
public:
    explicit TimedPort(edge::FramePort& port) : _port{&port} {}
    auto send(std::span<const std::byte> frame) -> bool override {
        const auto start = Clock::now();
        const bool ok = _port->send(frame);
        if (ok) {
            ++frames;
        } else {
            ++refused;
        }
        port_time += Clock::now() - start;
        return ok;
    }
    std::size_t frames{0};
    std::size_t refused{0};
    Ns port_time{0};

private:
    edge::FramePort* _port;
};

struct Split {
    std::size_t frames{0};
    Ns busy{0};
    Ns crypto{0};
    Ns table{0};  // forwarder time, crypto and port sends taken out
};

// `through` frames went through end to end in `seconds` of wall time:
// for inbound that is what the generator offered (the edge drops what it
// cannot take), for outbound what the edge sent.
auto report_split(std::string_view name, std::size_t size, const Split& s, std::size_t through,
                  double seconds) -> void {
    const double n = static_cast<double>(std::max<std::size_t>(1, s.frames));
    const double busy = static_cast<double>(s.busy.count()) / n;
    const double crypto = static_cast<double>(s.crypto.count()) / n;
    const double table = static_cast<double>(s.table.count()) / n;
    const double port = busy - crypto - table;
    std::println(
        "{:<9} {:>5} B {:>9} frames {:>6.2f} Mpps/core  ns/frame: port {:>6.0f} crypto {:>6.0f} "
        "table {:>5.0f} total {:>6.0f}   {} {:.2f} Mpps",
        name, size, s.frames, 1e3 / busy, port, crypto, table, busy,
        name == "inbound" ? "offered" : "wall", static_cast<double>(through) / seconds / 1e6);
}

auto open_port(const std::string& dev) -> std::unique_ptr<edge::PacketSocketPort> {
    edge::PacketSocketConfig config{};
    config.interface = dev;
    auto p = edge::PacketSocketPort::create(config);
    if (!p) {
        std::println(stderr, "edge_bench: {}: {}", dev, p.error());
        return nullptr;
    }
    return std::move(*p);
}

auto key(std::uint8_t fill) -> std::array<std::byte, wg::key_size> {
    std::array<std::byte, wg::key_size> k{};
    k.fill(std::byte{fill});
    return k;
}

// Inbound at one size: the generator floods the peer port for `seconds`.
auto port_inbound(net::EdgeTable& table, edge::FramePort& edge_port, edge::PacketSocketPort& peer,
                  std::uint32_t nics, std::size_t size, double seconds) -> bool {
    auto aead = wg::Aead::create(key(1), true);
    if (!aead) {
        return false;
    }
    SealingHosts sink{std::move(*aead)};
    TimedPort out{edge_port};
    edge::EdgeForwarder fwd{table, sink, out, forwarder_config()};

    std::atomic<bool> stop{false};
    std::size_t generated = 0;
    std::thread gen{[&] {
        auto f = udp_frame(remote, nic(0).pub, remote_port, client_port, size);
        Spread s{nics};
        while (!stop.load(std::memory_order_relaxed)) {
            for (std::size_t i = 0; i < rx_budget; ++i) {
                set_ip(f, ip_dst, nic(s.next()).pub);
                if (!peer.send(f)) {
                    break;
                }
                ++generated;
            }
            peer.flush();
        }
    }};

    Split split;
    const auto now = edge::EdgeClock::now();
    const auto start = Clock::now();
    const auto end = start + std::chrono::duration<double>(seconds);
    while (Clock::now() < end) {
        const auto t0 = Clock::now();
        const Ns crypto_before = sink.crypto;
        Ns table_time{0};
        const auto got = edge_port.receive(rx_budget, [&](std::span<std::byte> frame) {
            const auto f0 = Clock::now();
            fwd.from_outside(frame, now);
            table_time += Clock::now() - f0;
        });
        if (got == 0) {
            continue;  // idle: not the edge's cost
        }
        split.frames += got;
        split.busy += Clock::now() - t0;
        const Ns crypto_time = sink.crypto - crypto_before;
        split.crypto += crypto_time;
        split.table += table_time - crypto_time;
    }
    stop = true;
    gen.join();
    report_split("inbound", size, split, generated, seconds_since(start));
    return split.frames > 0 && sink.frames == fwd.counters().in_packets;
}

// Outbound at one size: sealed Geneve datagrams from hosts, out the port.
auto port_outbound(net::EdgeTable& table, edge::FramePort& edge_port, edge::PacketSocketPort& peer,
                   std::uint32_t nics, std::size_t size, double seconds) -> bool {
    auto sealer = wg::Aead::create(key(2), true);
    auto opener = wg::Aead::create(key(2), false);
    if (!sealer || !opener) {
        return false;
    }
    struct Sealed {
        std::uint32_t nic;
        std::uint64_t counter;
        std::vector<std::byte> datagram;
    };
    std::vector<Sealed> sealed;
    Spread s{nics};
    for (std::size_t i = 0; i < host_samples; ++i) {
        const auto index = s.next();
        const auto n = nic(index);
        const auto inner = udp_frame(n.priv, remote, client_port, remote_port, size);
        const auto payload = geneve::encode(
            {.vni = n.vni,
             .nics = {.src = geneve::NicId{n.id}, .dst = geneve::NicId{igw_base + n.vni}},
             .oam = false},
            inner);
        if (!payload) {
            return false;
        }
        Sealed x{.nic = index, .counter = i + 1, .datagram = {}};
        x.datagram.resize(payload->size() + wg::tag_size);
        if (!sealer->seal(x.counter, *payload, x.datagram)) {
            return false;
        }
        sealed.push_back(std::move(x));
    }

    CountingHosts unused;
    TimedPort out{edge_port};
    edge::EdgeForwarder fwd{table, unused, out, forwarder_config()};
    std::atomic<bool> stop{false};
    std::size_t arrived = 0;
    std::thread counter{[&] {
        while (!stop.load(std::memory_order_relaxed)) {
            arrived += peer.receive(rx_budget, [](std::span<std::byte> /*frame*/) {});
        }
    }};

    Split split;
    std::vector<std::byte> plain(1U << 16U);
    const auto now = edge::EdgeClock::now();
    const auto start = Clock::now();
    const auto end = start + std::chrono::duration<double>(seconds);
    std::size_t next = 0;
    while (Clock::now() < end) {
        const auto t0 = Clock::now();
        Ns crypto_time{0};
        Ns table_time{0};
        const Ns port_before = out.port_time;
        for (std::size_t i = 0; i < rx_budget; ++i) {
            const auto& x = sealed[next];
            next = (next + 1) % sealed.size();
            const auto c0 = Clock::now();
            const auto text = std::span{plain}.first(x.datagram.size() - wg::tag_size);
            if (!opener->open(x.counter, x.datagram, text)) {
                return false;
            }
            const auto g = geneve::decode(text);
            const auto c1 = Clock::now();
            crypto_time += c1 - c0;
            if (!g || !g->nics) {
                return false;
            }
            const auto n = nic(x.nic);
            fwd.from_host(
                {.peer = n.owner,
                 .peer_is_edge = false,
                 .vni = g->vni,
                 .nics = *g->nics,
                 .frame = std::span{plain}.subspan(
                     static_cast<std::size_t>(g->inner.data() - plain.data()), g->inner.size())},
                now);
            table_time += Clock::now() - c1;
        }
        edge_port.flush();  // in busy, not in crypto or table: port time
        split.frames += rx_budget;
        split.busy += Clock::now() - t0;
        split.crypto += crypto_time;
        split.table += table_time - (out.port_time - port_before);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{200});
    stop = true;
    counter.join();
    report_split("outbound", size, split, split.frames, seconds_since(start));
    std::println("          sent {}, ring full {}, arrived at the peer {}", out.frames, out.refused,
                 arrived);
    return out.frames > 0 && arrived > 0;
}

auto port_mode(std::size_t total, const std::string& dev, const std::string& peer_dev,
               double seconds, bool xdp) -> bool {
    auto table = std::make_unique<net::EdgeTable>(total);
    if (!load(*table, total)) {
        std::println(stderr, "edge_bench: the snapshot was refused");
        return false;
    }
    std::unique_ptr<edge::FramePort> edge_port;
    if (xdp) {
        edge::XdpPortConfig config{};
        config.interface = dev;
        auto p = edge::XdpPort::create(config);
        if (!p) {
            std::println(stderr, "edge_bench: {}: {}", dev, p.error());
            return false;
        }
        std::println("AF_XDP on {}: {}, {} mode", dev, (*p)->zero_copy() ? "zero-copy" : "copy",
                     (*p)->driver_mode() ? "driver" : "generic");
        edge_port = std::move(*p);
    } else {
        edge_port = open_port(dev);
    }
    auto peer = open_port(peer_dev);
    if (!edge_port || !peer) {
        return false;
    }
    const auto nics = static_cast<std::uint32_t>(total - fixed_entries);
    std::println("ports {} (edge) and {} (peer), {} entries, {:.1f} s per case", dev, peer_dev,
                 total, seconds);
    bool all = true;
    for (const std::size_t size : {std::size_t{64}, std::size_t{512}, std::size_t{1500}}) {
        all = port_inbound(*table, *edge_port, *peer, nics, size, seconds) && all;
        all = port_outbound(*table, *edge_port, *peer, nics, size, seconds) && all;
    }
    return all;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    std::size_t total = default_entries;
    std::size_t frames = default_frames;
    double seconds = 3.0;
    std::string port;
    std::string peer;
    std::string io{"packet"};
    bool bulk = false;
    bool usage = argc % 2 == 0;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view flag{argv[i]};
        const char* value = argv[i + 1];
        if (flag == "--entries") {
            total = std::strtoull(value, nullptr, 10);
        } else if (flag == "--frames") {
            frames = std::strtoull(value, nullptr, 10);
        } else if (flag == "--seconds") {
            seconds = std::strtod(value, nullptr);
        } else if (flag == "--port") {
            port = value;
        } else if (flag == "--peer") {
            peer = value;
        } else if (flag == "--io") {
            io = value;
        } else if (flag == "--bulk") {
            bulk = std::string_view{value} == "on";
            usage = usage || !bulk;
        } else {
            usage = true;
        }
    }
    const std::size_t max_total = fixed_entries + pool_size - 2;  // the NAT address is in the pool
    if (usage || frames == 0 || seconds <= 0 || port.empty() != peer.empty() ||
        (io != "packet" && io != "xdp") || (bulk && !port.empty()) ||
        total <= fixed_entries + host_samples || total > max_total) {
        std::println(stderr,
                     "usage: edge_bench [--entries {}..{}] [--frames N]\n"
                     "       edge_bench --port DEV --peer DEV [--io packet|xdp] [--entries N] "
                     "[--seconds S]\n"
                     "       edge_bench --bulk on [--entries N]",
                     fixed_entries + host_samples + 1, max_total);
        return 2;
    }
    const bool ok = bulk           ? bulk_mode(total)
                    : port.empty() ? table_mode(total, frames)
                                   : port_mode(total, port, peer, seconds, io == "xdp");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
