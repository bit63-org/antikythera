// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 9 (Requirements 1.1, 1.3, 13.3):
// two host network roles and two edge roles, in process, over the
// WireGuard tunnel, with the controller's signed frames and the internet
// played by the test at each edge's outside port. Elastic IP in and out,
// NAT out and back, egress-only both ways, hairpin between two Elastic IPs,
// one edge stopped mid-stream with traffic going on through the other,
// and a hostile host sending as another host's NIC and from NAT ports it
// does not own.
//
// The harness is net_role_test's (fake virtio transports, a queued
// underlay) cut down to what these cases need, in a file of its own so
// net_role_test stays the host role's.

#define BOOST_TEST_MODULE internet_gateway_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "ed25519_test_support.hpp"
#include "edge_packets.hpp"
#include "hull/signature_verifier.hpp"
#include "net_frames.hpp"
#include "oar/net/edge/edge_role.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/net_role.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/wireguard.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/map_update.hpp"
#include "proto/tunnel_peers.hpp"
#include "proto/vpc_config.hpp"
#include "test_support.hpp"
#include "virtio_driver_support.hpp"

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace oar = ak::helm::oar;
namespace vio = ak::oar::virtio;
namespace proto = ak::proto;
namespace pk = ak::oar::net::packet;
namespace nb = ak::oar::net::neighbor;
namespace ep = ak::test::edge;
using ak::test::GuestRam;
using ak::test::RecordingInterrupts;
using ak::test::unit_timeout_seconds;
using ak::test::VirtioDriver;
using net::geneve::NicId;
using oar::Status;

namespace {

// ---- the VPC and its addresses ----------------------------------------------

constexpr std::uint16_t key_id = 1;
constexpr std::uint32_t vpc = 0x00AB'CD01;
constexpr std::uint64_t public_subnet = 0x5B01;   // 10.0.0.0/24, 2001:db8:ff00:100::/64
constexpr std::uint64_t private_subnet = 0x5B02;  // 10.0.1.0/24
constexpr std::uint64_t igw = 0x6001;
constexpr std::uint64_t eigw = 0x6002;
constexpr std::uint64_t natgw = 0x6003;
constexpr std::uint16_t nat_block = 4;  // ports 5120-6143, owned by host A
constexpr std::uint16_t block_first = 1024 + (nat_block * 1024);
constexpr std::uint16_t block_last = block_first + 1023;

// Host A (fn0 nic_a public, fn1 nic_p private), host B (fn0 nic_c public,
// fn1 nic_q private), edges 1 and 2.
constexpr std::uint64_t nic_a = 0x11;
constexpr std::uint64_t nic_p = 0x22;
constexpr std::uint64_t nic_c = 0x33;
constexpr std::uint64_t nic_q = 0x44;
constexpr std::uint8_t tail_a = 1;
constexpr std::uint8_t tail_b = 2;
constexpr std::uint8_t tail_e1 = 3;
constexpr std::uint8_t tail_e2 = 4;
constexpr std::array<std::uint8_t, 4> tails{tail_a, tail_b, tail_e1, tail_e2};
constexpr std::array<std::uint64_t, 4> servers{7, 8, 9, 10};
constexpr std::size_t host_a = 0;
constexpr std::size_t host_b = 1;
constexpr std::size_t edge_1 = 2;
constexpr std::size_t edge_2 = 3;

constexpr std::uint32_t underlay_mtu = 1500;
constexpr std::size_t function_count = 2;
constexpr oar::FunctionNumber fn0 = 0;
constexpr oar::FunctionNumber fn1 = 1;
constexpr std::uint64_t vm_one = 0x101;
constexpr std::uint16_t rx = net::virtio_net_rx_queue;
constexpr std::uint16_t tx = net::virtio_net_tx_queue;
constexpr std::size_t hdr = net::virtio_net_hdr_size;
constexpr auto keepalive = std::chrono::milliseconds{1000};
constexpr std::uint16_t guest_port = 4000;
constexpr std::uint16_t remote_port = 443;
constexpr std::size_t eth = 14;

constexpr std::uint64_t driver_features =
    vio::feature_bit(vio::feature_version_1) | vio::feature_bit(net::virtio_net_f_mac) |
    vio::feature_bit(net::virtio_net_f_mtu) | vio::feature_bit(net::virtio_net_f_status);

auto vtep(std::uint8_t tail) -> net::Ipv6Address {
    net::Ipv6Address a{};
    a[0] = std::byte{0xfd};
    a[15] = std::byte{tail};
    return a;
}

auto mac_of(std::uint64_t nic) -> net::MacAddress {
    return {std::byte{0x02}, std::byte{0}, std::byte{0},
            std::byte{0},    std::byte{0}, static_cast<std::byte>(nic)};
}

auto gateway_mac() -> net::MacAddress {
    return {std::byte{0x02}, std::byte{0}, std::byte{0},
            std::byte{0},    std::byte{0}, std::byte{0xFE}};
}

auto router_mac() -> net::MacAddress {
    return {std::byte{0x02}, std::byte{0xAA}, std::byte{0},
            std::byte{0},    std::byte{0},    std::byte{1}};
}

auto port_mac(std::size_t e) -> net::MacAddress {
    return {std::byte{0x02}, std::byte{0xED}, std::byte{0},
            std::byte{0},    std::byte{0},    static_cast<std::byte>(e)};
}

auto guest4(std::uint64_t nic) -> ep::Ip4 {
    const bool priv = nic == nic_p || nic == nic_q;
    return ep::ip4(10, 0, priv ? 1 : 0, static_cast<std::uint8_t>(nic));
}

// 2001:db8:ff00:<subnet>::<host>: the VPC's /56 is 2001:db8:ff00:100::.
auto public6(std::uint8_t host) -> net::Ipv6Address {
    net::Ipv6Address a{std::byte{0x20}, std::byte{0x01}, std::byte{0x0D}, std::byte{0xB8},
                       std::byte{0xFF}, std::byte{0x00}, std::byte{0x01}, std::byte{0x00}};
    a[15] = std::byte{host};
    return a;
}

auto far6() -> net::Ipv6Address {  // 2400::1, outside every pool
    net::Ipv6Address a{std::byte{0x24}, std::byte{0x00}};
    a[15] = std::byte{1};
    return a;
}

auto outside6(std::uint8_t host) -> net::Ipv6Address {  // 2001:db8:1::<host>
    net::Ipv6Address a{std::byte{0x20}, std::byte{0x01}, std::byte{0x0D},
                       std::byte{0xB8}, std::byte{0x00}, std::byte{0x01}};
    a[15] = std::byte{host};
    return a;
}

const auto remote = ep::ip4(198, 51, 100, 20);
const auto pub_a = ep::ip4(203, 0, 113, 9);
const auto pub_nat = ep::ip4(203, 0, 113, 10);
const auto pub_c = ep::ip4(203, 0, 113, 11);
const auto nat_private = ep::ip4(10, 0, 0, 10);

auto pad(const ep::Ip4& a) -> proto::Ipv6Address {
    proto::Ipv6Address out{};
    std::ranges::copy(a, out.begin());
    return out;
}

// ---- frames -------------------------------------------------------------------

auto with_macs(const net::MacAddress& dst, const net::MacAddress& src,
               std::span<const std::byte> ip, std::uint16_t type = nb::ethertype_ipv4)
    -> std::vector<std::byte> {
    std::vector<std::byte> f;
    f.insert(f.end(), dst.begin(), dst.end());
    f.insert(f.end(), src.begin(), src.end());
    f.push_back(static_cast<std::byte>(type >> 8U));
    f.push_back(static_cast<std::byte>(type & 0xFFU));
    f.insert(f.end(), ip.begin(), ip.end());
    return f;
}

// UDP from a guest to an IPv4 destination, through the VPC router.
auto guest_udp(std::uint64_t nic, const ep::Ip4& dst, std::uint16_t sport = guest_port,
               std::uint16_t dport = remote_port) -> std::vector<std::byte> {
    return with_macs(gateway_mac(), mac_of(nic),
                     ep::ipv4_packet(guest4(nic), dst, pk::ipproto_udp, ep::udp(sport, dport, 32)));
}

// UDP from the internet as the upstream router hands it to edge `e`.
auto internet_udp(std::size_t e, const ep::Ip4& src, const ep::Ip4& dst, std::uint16_t sport,
                  std::uint16_t dport) -> std::vector<std::byte> {
    return with_macs(port_mac(e), router_mac(),
                     ep::ipv4_packet(src, dst, pk::ipproto_udp, ep::udp(sport, dport, 32)));
}

auto udp6(const net::MacAddress& dst_mac, const net::MacAddress& src_mac,
          const net::Ipv6Address& src, const net::Ipv6Address& dst, std::uint16_t sport,
          std::uint16_t dport) -> std::vector<std::byte> {
    const std::vector<std::byte> payload(32, std::byte{0x5A});
    return ak::test::frames::ipv6(dst_mac, src_mac, src, dst, pk::ipproto_udp,
                                  ak::test::frames::udp(sport, dport, payload));
}

struct Seen {
    ep::Ip4 src{};
    ep::Ip4 dst{};
    std::uint16_t sport{0};
    std::uint16_t dport{0};
};

// The IPv4 addresses and UDP ports of a frame.
auto seen4(std::span<const std::byte> f) -> Seen {
    BOOST_REQUIRE(f.size() >= eth + 28);
    Seen s;
    std::ranges::copy(f.subspan(eth + 12, 4), s.src.begin());
    std::ranges::copy(f.subspan(eth + 16, 4), s.dst.begin());
    s.sport = ep::get16(f, eth + 20);
    s.dport = ep::get16(f, eth + 22);
    return s;
}

// ---- the controller -------------------------------------------------------------

auto signer() -> const ak::test::TestSigner& {
    static const ak::test::TestSigner s{ak::test::rfc_test1_secret};
    return s;
}

auto verifier() -> net::MapVerifier {
    const std::array keys{ak::test::controller_key(key_id, ak::test::rfc_test1_public)};
    auto v = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(v.has_value());
    auto shared = std::make_shared<ak::hull::SignatureVerifier>(std::move(*v));
    return [shared](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                    std::uint16_t id) { return shared->verify(msg, sig, id).has_value(); };
}

auto signed_map(std::uint64_t server) -> std::vector<std::byte> {
    proto::MapUpdate m{};
    m.server_id = server;
    m.key_id = key_id;
    m.vni = vpc;
    m.map_version = 1;
    for (const auto& [nic, tail, subnet] :
         {std::tuple{nic_a, tail_a, public_subnet}, std::tuple{nic_p, tail_a, private_subnet},
          std::tuple{nic_c, tail_b, public_subnet}, std::tuple{nic_q, tail_b, private_subnet}}) {
        m.entries.push_back({.nic_id = nic,
                             .mac = mac_of(nic),
                             .owner_vtep = vtep(tail),
                             .security_groups_enforced = false,
                             .subnet_id = subnet});
    }
    for (const std::uint64_t nic : {nic_a, nic_c, nic_p, nic_q}) {  // ascending addresses
        const auto a = guest4(nic);
        m.ipv4.push_back({.nic_id = nic, .address = {a[0], a[1], a[2], a[3]}});
    }
    m.ipv6.push_back({.nic_id = nic_a, .address = public6(nic_a)});
    auto bytes = proto::encode_map_update(m);
    BOOST_REQUIRE(bytes.has_value());
    proto::set_map_update_signature(*bytes, signer().sign(proto::map_update_signed_bytes(*bytes)));
    return *bytes;
}

// The public subnet routes 0.0.0.0/0 to the igw and ::/0 to the eigw; the
// private one 0.0.0.0/0 to the NAT gateway. Only host A owns a block.
auto signed_vpc(std::uint64_t server, bool owns_block) -> std::vector<std::byte> {
    proto::VpcConfigFrame c{};
    c.server_id = server;
    c.key_id = key_id;
    c.vni = vpc;
    c.config_version = 1;
    c.gateway_mac = gateway_mac();
    c.ipv4_blocks = {
        {.prefix = {std::byte{10}, std::byte{0}, std::byte{0}, std::byte{0}}, .length = 16}};
    auto block6 = public6(0);
    c.ipv6_block = block6;
    c.subnets = {{.subnet_id = public_subnet,
                  .table = 1,
                  .ipv4_prefix = {std::byte{10}, std::byte{0}, std::byte{0}, std::byte{0}},
                  .ipv4_length = 24,
                  .ipv6_prefix = block6},
                 {.subnet_id = private_subnet,
                  .table = 2,
                  .ipv4_prefix = {std::byte{10}, std::byte{0}, std::byte{1}, std::byte{0}},
                  .ipv4_length = 24,
                  .ipv6_prefix = std::nullopt}};
    proto::VpcRoute local4{.kind = proto::RouteKind::local,
                           .family = proto::RouteFamily::ipv4,
                           .length = 16,
                           .prefix = {},
                           .target_nic = 0};
    local4.prefix[0] = std::byte{10};
    const proto::VpcRoute local6{.kind = proto::RouteKind::local,
                                 .family = proto::RouteFamily::ipv6,
                                 .length = 56,
                                 .prefix = block6,
                                 .target_nic = 0};
    const auto default_to = [](proto::RouteKind kind, proto::RouteFamily family,
                               std::uint64_t target) {
        return proto::VpcRoute{
            .kind = kind, .family = family, .length = 0, .prefix = {}, .target_nic = target};
    };
    c.tables = {
        {.table = 1,
         .main = true,
         .routes = {default_to(proto::RouteKind::igw, proto::RouteFamily::ipv4, igw), local4,
                    default_to(proto::RouteKind::eigw, proto::RouteFamily::ipv6, eigw), local6}},
        {.table = 2,
         .main = false,
         .routes = {default_to(proto::RouteKind::nat, proto::RouteFamily::ipv4, natgw), local4,
                    local6}}};
    c.gateways = {{.gateway_id = igw, .kind = proto::GatewayKind::igw},
                  {.gateway_id = eigw, .kind = proto::GatewayKind::eigw},
                  {.gateway_id = natgw,
                   .kind = proto::GatewayKind::nat,
                   .subnet_id = public_subnet,
                   .addresses = {{nat_private[0], nat_private[1], nat_private[2], nat_private[3]}},
                   .blocks = {}}};
    if (owns_block) {
        c.gateways.back().blocks = {{.address_index = 0, .block = nat_block}};
    }
    c.dns4 = {{std::byte{10}, std::byte{0}, std::byte{0}, std::byte{2}}};
    c.domain = "ec2.internal";
    c.lease_seconds = 3600;
    auto bytes = proto::encode_vpc_config(c);
    BOOST_REQUIRE_MESSAGE(bytes.has_value(), static_cast<int>(bytes.error()));
    proto::set_vpc_config_signature(*bytes, signer().sign(proto::vpc_config_signed_bytes(*bytes)));
    return *bytes;
}

// Every node's peers: everyone else, the edges flagged.
auto signed_peers(std::size_t self, const std::array<net::wg::Key, 4>& keys)
    -> std::vector<std::byte> {
    proto::TunnelPeers t{};
    t.server_id = servers[self];
    t.key_id = key_id;
    t.vtep = vtep(tails[self]);
    t.peers_version = 1;
    for (std::size_t i = 0; i < tails.size(); ++i) {
        if (i != self) {
            t.peers.push_back({.vtep = vtep(tails[i]),
                               .mode = proto::TunnelMode::wireguard,
                               .spi = 0,
                               .key = keys[i],
                               .edge = i == edge_1 || i == edge_2});
        }
    }
    auto bytes = proto::encode_tunnel_peers(t);
    BOOST_REQUIRE(bytes.has_value());
    proto::set_tunnel_peers_signature(*bytes,
                                      signer().sign(proto::tunnel_peers_signed_bytes(*bytes)));
    return *bytes;
}

auto edge_entries() -> std::vector<proto::EdgeEntry> {
    using proto::EdgeEntry;
    using proto::EdgeEntryKind;
    std::vector<EdgeEntry> out;
    EdgeEntry pool4{};
    pool4.kind = EdgeEntryKind::pool;
    pool4.family = proto::edge_family_ipv4;
    pool4.length = 24;
    pool4.public_address = pad(ep::ip4(203, 0, 113, 0));
    out.push_back(pool4);
    EdgeEntry pool6{};
    pool6.kind = EdgeEntryKind::pool;
    pool6.family = proto::edge_family_ipv6;
    pool6.length = 40;
    pool6.public_address = public6(0);
    pool6.public_address[6] = std::byte{0};
    out.push_back(pool6);
    for (const auto& [kind, id] : {std::pair{EdgeEntryKind::internet_gateway, igw},
                                   std::pair{EdgeEntryKind::egress_only_gateway, eigw}}) {
        EdgeEntry g{};
        g.kind = kind;
        g.family = proto::edge_family_none;
        g.vni = vpc;
        g.id = id;
        out.push_back(g);
    }
    const auto addr4 = [](const ep::Ip4& pub, const ep::Ip4& priv, std::uint64_t id,
                          const net::Ipv6Address& owner) {
        EdgeEntry e{};
        e.kind = EdgeEntryKind::address;
        e.family = proto::edge_family_ipv4;
        e.length = 32;
        e.vni = vpc;
        e.public_address = pad(pub);
        e.private_address = pad(priv);
        e.id = id;
        e.owner_vtep = owner;
        return e;
    };
    out.push_back(addr4(pub_a, guest4(nic_a), nic_a, vtep(tail_a)));
    out.push_back(addr4(pub_nat, nat_private, natgw, {}));
    out.push_back(addr4(pub_c, guest4(nic_c), nic_c, vtep(tail_b)));
    EdgeEntry block{};
    block.kind = EdgeEntryKind::nat_block;
    block.family = proto::edge_family_ipv4;
    block.length = 32;
    block.vni = vpc;
    block.public_address = pad(pub_nat);
    block.id = natgw;
    block.owner_vtep = vtep(tail_a);
    block.port = block_first;
    out.push_back(block);
    EdgeEntry a6{};
    a6.kind = EdgeEntryKind::address;
    a6.family = proto::edge_family_ipv6;
    a6.length = 128;
    a6.vni = vpc;
    a6.public_address = public6(nic_a);
    a6.private_address = public6(nic_a);
    a6.id = nic_a;
    a6.owner_vtep = vtep(tail_a);
    out.push_back(a6);
    return out;
}

auto signed_edge_mapping(std::uint64_t server) -> std::vector<std::byte> {
    proto::EdgeMapping m{};
    m.server_id = server;
    m.key_id = key_id;
    m.kind = proto::EdgeMappingKind::snapshot;
    m.part_count = 1;
    m.snapshot_id = 1;
    m.to_sequence = 1;
    m.entries = edge_entries();
    auto bytes = proto::encode_edge_mapping(m);
    BOOST_REQUIRE(bytes.has_value());
    proto::set_edge_mapping_signature(*bytes,
                                      signer().sign(proto::edge_mapping_signed_bytes(*bytes)));
    return *bytes;
}

// ---- the nodes --------------------------------------------------------------------

class FakeTransport final : public net::NetTransport {
public:
    [[nodiscard]] auto memory() -> const vio::GuestMemory& override { return ram.memory(); }
    [[nodiscard]] auto interrupts() -> vio::InterruptSink& override { return irq; }
    [[nodiscard]] auto bind(vio::PciFunction& function)
        -> std::expected<void, std::string> override {
        served = &function;
        return {};
    }

    GuestRam ram;
    RecordingInterrupts irq;
    vio::PciFunction* served{nullptr};
};

// The underlay out of one node: datagrams queue until the fabric carries
// them.
class Wire final : public net::DatagramSender {
public:
    struct Datagram {
        net::Ipv6Address dst{};
        std::vector<std::byte> payload;
    };
    auto send_to(const net::Ipv6Address& dst, std::uint16_t /*dst_port*/,
                 std::uint16_t /*flow_port*/, std::span<const std::byte> payload) -> bool override {
        sent.push_back({dst, {payload.begin(), payload.end()}});
        return true;
    }
    std::vector<Datagram> sent;
};

// The internet at one edge's outside port.
struct Port final : edge::OutsidePort {
    std::vector<std::vector<std::byte>> sent;
    auto send(std::span<const std::byte> frame) -> bool override {
        sent.emplace_back(frame.begin(), frame.end());
        return true;
    }
    // Frames sent since the last call that carry IP (not ARP or ND).
    auto take_ip() -> std::vector<std::vector<std::byte>> {
        std::vector<std::vector<std::byte>> out;
        for (auto& f : sent) {
            const auto type = ep::get16(f, 12);
            const bool nd = type == nb::ethertype_ipv6 && f.size() > eth + 40 &&
                            std::to_integer<std::uint8_t>(f[eth + 6]) == nb::ipproto_icmpv6;
            if (type == nb::ethertype_ipv4 || (type == nb::ethertype_ipv6 && !nd)) {
                out.push_back(std::move(f));
            }
        }
        sent.clear();
        return out;
    }
};

struct Host {
    Host(std::uint64_t server, std::uint8_t tail) {
        auto plan =
            net::plan_mtu(underlay_mtu, static_cast<std::uint32_t>(net::tunnel_overhead_budget));
        BOOST_REQUIRE(plan.has_value());
        std::vector<net::NetTransport*> raw;
        for (auto& t : transports) {
            raw.push_back(&t);
        }
        auto r = net::NetRole::create({.vtep = vtep(tail),
                                       .server_id = server,
                                       .mtu = *plan,
                                       .queue_size = ak::test::test_queue_size,
                                       .tx_budget = 256,
                                       .vtep_config = {.keepalive_interval = keepalive},
                                       .tunnel = net::TunnelConfig{},
                                       .mtu_grace = {},
                                       .clock = {},
                                       .metadata = std::nullopt,
                                       .flows = {}},
                                      raw, verifier(), wire, nullptr);
        BOOST_REQUIRE_MESSAGE(r.has_value(), r.error());
        role = std::move(*r);
    }

    auto plug(oar::FunctionNumber fn, std::uint64_t nic) -> void {
        BOOST_REQUIRE(role->prepare_function(
                          {.fn = fn,
                           .type = ak::helm::FunctionType::nic_vf,
                           .vm_id = vm_one,
                           .config = oar::NicConfig{
                               .nic_id = nic, .vni = vpc, .mac = mac_of(nic)}}) == Status::ok);
        drivers[fn] = std::make_unique<VirtioDriver>(transports[fn].ram, role->function(fn)->pci());
        BOOST_REQUIRE(drivers[fn]->bring_up(driver_features, {rx, tx}));
    }

    auto send(oar::FunctionNumber fn, const std::vector<std::byte>& f) -> void {
        std::vector<std::byte> bytes(hdr);
        bytes.insert(bytes.end(), f.begin(), f.end());
        std::vector<vio::Gpa> at;
        drivers[fn]->post(tx, {{.len = static_cast<std::uint32_t>(bytes.size())}}, &at);
        transports[fn].ram.put_bytes(at[0], bytes);
        BOOST_REQUIRE(drivers[fn]->notify(tx));
    }

    auto post(oar::FunctionNumber fn) -> void {
        std::vector<vio::Gpa> g;
        const auto len = static_cast<std::uint32_t>(hdr + role->function(fn)->max_frame());
        drivers[fn]->post(rx, {{.len = len, .writable = true}}, &g);
        gpas[fn].push_back(g[0]);
    }

    // The next frame `fn`'s guest received, if any.
    auto take(oar::FunctionNumber fn) -> std::optional<std::vector<std::byte>> {
        auto& driver = *drivers[fn];
        auto& seen = taken[fn];
        if (driver.used_idx(rx) == seen) {
            return std::nullopt;
        }
        const auto slot = static_cast<std::uint16_t>(seen % ak::test::test_queue_size);
        const auto len = driver.used_len(rx, slot);
        const vio::Gpa gpa = gpas[fn].at(seen);
        ++seen;
        return transports[fn].ram.bytes(gpa + hdr, len - hdr);
    }

    [[nodiscard]] auto counters() const -> const net::SwitchCounters& {
        return role->vswitch().counters();
    }

    std::array<FakeTransport, function_count> transports;
    Wire wire;
    std::unique_ptr<net::NetRole> role;
    std::array<std::unique_ptr<VirtioDriver>, function_count> drivers;
    std::array<std::vector<vio::Gpa>, function_count> gpas;
    std::array<std::uint16_t, function_count> taken{};
};

struct Edge {
    Edge(std::size_t number, std::uint64_t server, std::uint8_t tail) : index{number} {
        auto plan =
            net::plan_mtu(underlay_mtu, static_cast<std::uint32_t>(net::tunnel_overhead_budget));
        BOOST_REQUIRE(plan.has_value());
        edge::EdgeConfig c;
        c.interface = "eth1";
        c.outside4 = ep::ip4(192, 0, 2, static_cast<std::uint8_t>(index + 5));
        c.prefix4 = 24;
        c.next_hop4 = ep::ip4(192, 0, 2, 1);
        c.outside6 = outside6(static_cast<std::uint8_t>(index + 5));
        c.prefix6 = 64;
        c.next_hop6 = outside6(1);
        c.capacity = 64;
        auto r = edge::EdgeRole::create({.vtep = vtep(tail),
                                         .server_id = server,
                                         .mtu = *plan,
                                         .vtep_config = {.keepalive_interval = keepalive},
                                         .tunnel = net::TunnelConfig{},
                                         .edge = std::move(c),
                                         .outside_mac = port_mac(index),
                                         .clock = {},
                                         .epoch = 0},
                                        verifier(), wire, port, nullptr);
        BOOST_REQUIRE_MESSAGE(r.has_value(), (r ? "" : r.error()));
        role = std::move(*r);
    }

    // The upstream router answers the role's ARP and ND for it.
    auto resolve_router(net::VtepClock::time_point now) -> void {
        static_cast<void>(role->tick(now));
        std::vector<std::byte> arp;
        ak::wire::Writer w{arp};
        w.bytes(port_mac(index));
        w.bytes(router_mac());
        w.be16(nb::ethertype_arp);
        w.be16(1);
        w.be16(nb::ethertype_ipv4);
        w.u8(6);
        w.u8(4);
        w.be16(nb::arp_op_reply);
        w.bytes(router_mac());
        w.bytes(ep::ip4(192, 0, 2, 1));
        w.bytes(port_mac(index));
        w.bytes(ep::ip4(192, 0, 2, static_cast<std::uint8_t>(index + 5)));
        role->outside(arp, now);
        std::vector<std::byte> body;
        ak::wire::Writer b{body};
        b.u8(0x60);  // solicited, override
        b.u8(0);
        b.be16(0);
        b.bytes(outside6(1));
        b.u8(2);  // target link-layer address
        b.u8(1);
        b.bytes(router_mac());
        auto na = pk::build_icmpv6(port_mac(index), router_mac(), outside6(1),
                                   outside6(static_cast<std::uint8_t>(index + 5)),
                                   nb::icmpv6_neighbor_advertisement, 0, body, nb::nd_hop_limit);
        role->outside(na, now);
        BOOST_REQUIRE(role->link().next_hop_resolved());
        port.sent.clear();
    }

    [[nodiscard]] auto counters() -> const edge::EdgeCounters& {
        return role->forwarder().counters();
    }

    std::size_t index;
    Wire wire;
    Port port;
    std::unique_ptr<edge::EdgeRole> role;
};

// Two hosts, two edges, and the underlay between them. A stopped node
// neither ticks nor receives: its datagrams are lost.
struct Fabric {
    Fabric() {
        std::array<net::wg::Key, 4> publics{};
        for (std::size_t i = 0; i < tails.size(); ++i) {
            const auto k = net::wg::generate_private_key();
            BOOST_REQUIRE(k.has_value());
            const auto p = net::wg::public_key(k->span());
            BOOST_REQUIRE(p.has_value());
            publics[i] = *p;
            const auto st =
                i < edge_1 ? hosts[i].role->set_tunnel_key({.private_key = k->span()})
                           : edges[i - edge_1].role->set_tunnel_key({.private_key = k->span()});
            BOOST_REQUIRE(st == Status::ok);
        }
        for (std::size_t i = 0; i < tails.size(); ++i) {
            const auto frame = signed_peers(i, publics);
            BOOST_REQUIRE((i < edge_1 ? hosts[i].role->tunnel_peers(frame)
                                      : edges[i - edge_1].role->tunnel_peers(frame)) == Status::ok);
        }
        for (std::size_t h = 0; h < hosts.size(); ++h) {
            auto& role = *hosts[h].role;
            BOOST_REQUIRE(role.map_update(signed_map(servers[h])) == Status::ok);
            BOOST_REQUIRE(role.vpc_config(signed_vpc(servers[h], h == host_a)) == Status::ok);
        }
        for (std::size_t e = 0; e < edges.size(); ++e) {
            BOOST_REQUIRE(edges[e].role->edge_mapping(signed_edge_mapping(servers[edge_1 + e])) ==
                          Status::ok);
            static_cast<void>(edges[e].role->poll());
            edges[e].resolve_router(clock);
        }
        hosts[host_a].plug(fn0, nic_a);
        hosts[host_a].plug(fn1, nic_p);
        hosts[host_b].plug(fn0, nic_c);
        hosts[host_b].plug(fn1, nic_q);
        // Keepalives start the handshakes; a second round runs over them.
        pump();
        clock += keepalive;
        pump();
    }

    auto wire_of(std::size_t n) -> Wire& { return n < edge_1 ? hosts[n].wire : edges[n - 2].wire; }

    // Ticks every running node and carries datagrams until the underlay is
    // quiet.
    auto pump() -> void {
        for (std::size_t n = 0; n < tails.size(); ++n) {
            if (!up[n]) {
                continue;
            }
            if (n < edge_1) {
                static_cast<void>(hosts[n].role->tick(clock));
            } else {
                static_cast<void>(edges[n - edge_1].role->tick(clock));
            }
        }
        for (int round = 0; round < 16; ++round) {
            bool quiet = true;
            for (std::size_t from = 0; from < tails.size(); ++from) {
                auto sent = std::move(wire_of(from).sent);
                wire_of(from).sent.clear();
                for (const auto& d : sent) {
                    quiet = false;
                    for (std::size_t to = 0; to < tails.size(); ++to) {
                        if (d.dst != vtep(tails[to]) || !up[to] || !up[from]) {
                            continue;
                        }
                        if (to < edge_1) {
                            static_cast<void>(
                                hosts[to].role->receive(d.payload, vtep(tails[from]), clock));
                        } else {
                            static_cast<void>(edges[to - edge_1].role->receive(
                                d.payload, vtep(tails[from]), clock));
                        }
                    }
                }
            }
            if (quiet) {
                return;
            }
        }
    }

    // The internet sends `f` to edge `e`'s outside port.
    auto from_internet(std::size_t e, std::vector<std::byte> f) -> void {
        edges[e].role->outside(f, clock);
        pump();
    }

    // Which edge sent IP out its port since the last look, with the frame.
    auto egress() -> std::optional<std::pair<std::size_t, std::vector<std::byte>>> {
        std::optional<std::pair<std::size_t, std::vector<std::byte>>> out;
        for (std::size_t e = 0; e < edges.size(); ++e) {
            auto frames = edges[e].port.take_ip();
            BOOST_REQUIRE(frames.size() <= 1U);
            if (!frames.empty()) {
                BOOST_REQUIRE(!out.has_value());
                out.emplace(e, std::move(frames[0]));
            }
        }
        return out;
    }

    std::array<Host, 2> hosts{Host{servers[0], tail_a}, Host{servers[1], tail_b}};
    std::array<Edge, 2> edges{Edge{0, servers[2], tail_e1}, Edge{1, servers[3], tail_e2}};
    std::array<bool, 4> up{true, true, true, true};
    net::VtepClock::time_point clock{net::VtepClock::now()};
};

}  // namespace

BOOST_AUTO_TEST_SUITE(internet_gateways, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_fabric_comes_up) {
    Fabric f;
    for (auto& h : f.hosts) {
        BOOST_TEST(h.role->vswitch().healthy_edges().size() == 2U);
        BOOST_TEST(h.role->vtep().peers().size() == 3U);
    }
    for (auto& e : f.edges) {
        BOOST_TEST(e.role->tunnel()->counters().sessions_established >= 1U);
        BOOST_TEST(e.role->edge_status()->entries == edge_entries().size());
        BOOST_TEST((e.role->health()->state == oar::HealthState::ok));
    }
}

BOOST_AUTO_TEST_CASE(elastic_ip_out_and_in) {
    Fabric f;
    auto& a = f.hosts[host_a];
    // Out: the edge the host picked sends it from the Elastic IP.
    a.send(fn0, guest_udp(nic_a, remote));
    f.pump();
    auto out = f.egress();
    BOOST_REQUIRE(out.has_value());
    auto s = seen4(out->second);
    BOOST_TEST((s.src == pub_a));
    BOOST_TEST((s.dst == remote));
    BOOST_TEST(s.sport == guest_port);
    BOOST_TEST(ep::checksums_ok(out->second));
    BOOST_TEST(std::ranges::equal(std::span{out->second}.first(6), router_mac()));

    // In, through either edge: the guest sees its private address.
    for (std::size_t e = 0; e < f.edges.size(); ++e) {
        a.post(fn0);
        f.from_internet(e, internet_udp(e, remote, pub_a, remote_port, guest_port));
        auto got = a.take(fn0);
        BOOST_REQUIRE(got.has_value());
        s = seen4(*got);
        BOOST_TEST((s.src == remote));
        BOOST_TEST((s.dst == guest4(nic_a)));
        BOOST_TEST(s.dport == guest_port);
        BOOST_TEST(ep::checksums_ok(*got));
        BOOST_TEST(std::ranges::equal(std::span{*got}.first(6), mac_of(nic_a)));
    }
    BOOST_TEST(a.counters().rx_gateway == 2U);
}

BOOST_AUTO_TEST_CASE(nat_out_and_back) {
    Fabric f;
    auto& a = f.hosts[host_a];
    a.send(fn1, guest_udp(nic_p, remote));
    f.pump();
    auto out = f.egress();
    BOOST_REQUIRE(out.has_value());
    const auto s = seen4(out->second);
    BOOST_TEST((s.src == pub_nat));
    BOOST_TEST(s.sport >= block_first);
    BOOST_TEST(s.sport <= block_last);
    BOOST_TEST(ep::checksums_ok(out->second));
    BOOST_TEST(a.counters().tx_nat == 1U);

    // The reply, through either edge, reaches the guest that sent.
    for (std::size_t e = 0; e < f.edges.size(); ++e) {
        a.post(fn1);
        f.from_internet(e, internet_udp(e, remote, pub_nat, remote_port, s.sport));
        auto got = a.take(fn1);
        BOOST_REQUIRE(got.has_value());
        const auto back = seen4(*got);
        BOOST_TEST((back.src == remote));
        BOOST_TEST((back.dst == guest4(nic_p)));
        BOOST_TEST(back.dport == guest_port);
        BOOST_TEST(ep::checksums_ok(*got));
    }
    BOOST_TEST(a.counters().rx_nat == 2U);

    // Nothing comes back on a port no flow holds. The port stays inside
    // host A's block: one past block_last belongs to no host, and the
    // edge drops that before host A can count it.
    const std::uint16_t unheld = s.sport == block_last ? s.sport - 1 : s.sport + 1;
    a.post(fn1);
    f.from_internet(0, internet_udp(0, remote, pub_nat, remote_port, unheld));
    BOOST_TEST(!a.take(fn1).has_value());
    BOOST_TEST(a.counters().rx_drop_nat_no_flow == 1U);
    // nat_usage shows the flow on host A.
    const auto usage = a.role->nat_usage(0);
    BOOST_REQUIRE(usage.has_value());
    BOOST_REQUIRE(usage->entries.size() == 1U);
    BOOST_TEST(usage->entries[0].flows_in_use == 1U);
    BOOST_TEST(usage->entries[0].blocks_held == 1U);

    // Host B holds no block: its private NIC's traffic is dropped there.
    f.hosts[host_b].send(fn1, guest_udp(nic_q, remote));
    f.pump();
    BOOST_TEST(!f.egress().has_value());
    BOOST_TEST(f.hosts[host_b].counters().tx_drop_nat_ports == 1U);
}

BOOST_AUTO_TEST_CASE(egress_only_both_ways) {
    Fabric f;
    auto& a = f.hosts[host_a];
    a.send(fn0,
           udp6(gateway_mac(), mac_of(nic_a), public6(nic_a), far6(), guest_port, remote_port));
    f.pump();
    auto out = f.egress();
    BOOST_REQUIRE(out.has_value());
    // Unchanged addresses: IPv6 is routed, not translated.
    BOOST_TEST(std::ranges::equal(std::span{out->second}.subspan(eth + 8, 16), public6(nic_a)));
    BOOST_TEST(std::ranges::equal(std::span{out->second}.subspan(eth + 24, 16), far6()));

    // The reply comes in through either edge.
    for (std::size_t e = 0; e < f.edges.size(); ++e) {
        a.post(fn0);
        f.from_internet(
            e, udp6(port_mac(e), router_mac(), far6(), public6(nic_a), remote_port, guest_port));
        BOOST_TEST(a.take(fn0).has_value());
    }
    // Unsolicited: the edge forwards it (it keeps no state), the host's
    // egress-only check drops it.
    a.post(fn0);
    f.from_internet(
        0, udp6(port_mac(0), router_mac(), far6(), public6(nic_a), remote_port + 1, guest_port));
    BOOST_TEST(!a.take(fn0).has_value());
    BOOST_TEST(a.counters().rx_drop_eigw_unsolicited == 1U);
}

BOOST_AUTO_TEST_CASE(hairpin_between_elastic_ips) {
    Fabric f;
    auto& a = f.hosts[host_a];
    auto& b = f.hosts[host_b];
    b.post(fn0);
    a.send(fn0, guest_udp(nic_a, pub_c));
    f.pump();
    BOOST_TEST(!f.egress().has_value());  // never out to the internet
    auto got = b.take(fn0);
    BOOST_REQUIRE(got.has_value());
    const auto s = seen4(*got);
    BOOST_TEST((s.src == pub_a));  // as from the internet
    BOOST_TEST((s.dst == guest4(nic_c)));
    BOOST_TEST(ep::checksums_ok(*got));
    BOOST_TEST(f.edges[0].counters().edge_hairpin + f.edges[1].counters().edge_hairpin == 1U);
}

BOOST_AUTO_TEST_CASE(an_edge_stops_mid_stream) {
    Fabric f;
    auto& a = f.hosts[host_a];
    // A NAT flow and an Elastic IP flow, each through whichever edge the
    // host picked.
    a.send(fn1, guest_udp(nic_p, remote));
    f.pump();
    auto first = f.egress();
    BOOST_REQUIRE(first.has_value());
    const auto nat_port = seen4(first->second).sport;
    const std::size_t lost = first->first;
    const std::size_t kept = 1 - lost;

    // That edge stops. Within the keepalive timeout the hosts leave it.
    f.up[edge_1 + lost] = false;
    for (unsigned i = 0; i <= net::VtepConfig{}.keepalive_misses; ++i) {
        f.clock += keepalive;
        f.pump();
    }
    for (auto& h : f.hosts) {
        BOOST_TEST((h.role->vswitch().healthy_edges() == std::vector{vtep(tails[edge_1 + kept])}));
    }
    f.edges[lost].port.sent.clear();

    // The same flow goes on through the other edge, with the same port:
    // the mapping lives on the host, the edges keep no state.
    a.send(fn1, guest_udp(nic_p, remote));
    f.pump();
    auto next = f.egress();
    BOOST_REQUIRE(next.has_value());
    BOOST_TEST(next->first == kept);
    BOOST_TEST(seen4(next->second).sport == nat_port);
    a.post(fn1);
    f.from_internet(kept, internet_udp(kept, remote, pub_nat, remote_port, nat_port));
    BOOST_TEST(a.take(fn1).has_value());

    // Elastic IP traffic both ways too.
    a.send(fn0, guest_udp(nic_a, remote));
    f.pump();
    next = f.egress();
    BOOST_REQUIRE(next.has_value());
    BOOST_TEST(next->first == kept);
    a.post(fn0);
    f.from_internet(kept, internet_udp(kept, remote, pub_a, remote_port, guest_port));
    BOOST_TEST(a.take(fn0).has_value());
}

BOOST_AUTO_TEST_CASE(a_hostile_host_is_refused_at_the_edge) {
    Fabric f;
    auto& b = *f.hosts[host_b].role;
    const auto owner_drops = [&f] {
        return f.edges[0].counters().edge_drop_owner + f.edges[1].counters().edge_drop_owner;
    };
    const auto refused = [&f] {
        std::uint64_t n = 0;
        for (auto& e : f.edges) {
            n += e.counters().edge_drop_owner + e.counters().edge_drop_no_block +
                 e.counters().edge_drop_no_public;
        }
        return n;
    };
    const auto at = [](std::size_t e) { return vtep(tails[edge_1 + e]); };

    // Host B sends as host A's NIC, from that NIC's address.
    b.vtep().send({.vtep = at(0),
                   .vni = vpc,
                   .nics = {.src = NicId{nic_a}, .dst = NicId{igw}},
                   .frame = guest_udp(nic_a, remote)});
    f.pump();
    BOOST_TEST(owner_drops() == 1U);

    // As its own NIC but from host A's NIC's address.
    auto spoofed = guest_udp(nic_a, remote);
    b.vtep().send({.vtep = at(1),
                   .vni = vpc,
                   .nics = {.src = NicId{nic_c}, .dst = NicId{igw}},
                   .frame = spoofed});
    f.pump();
    BOOST_TEST(refused() == 2U);

    // NAT traffic from ports in host A's block, and from ports in no block.
    for (const std::uint16_t port : {static_cast<std::uint16_t>(block_first + 7),
                                     static_cast<std::uint16_t>(block_last + 100)}) {
        b.vtep().send({.vtep = at(0),
                       .vni = vpc,
                       .nics = {.src = NicId{natgw}, .dst = NicId{igw}},
                       .frame = with_macs(gateway_mac(), gateway_mac(),
                                          ep::ipv4_packet(nat_private, remote, pk::ipproto_udp,
                                                          ep::udp(port, remote_port, 32)))});
        f.pump();
    }
    BOOST_TEST(refused() == 4U);
    BOOST_TEST(!f.egress().has_value());  // nothing reached the internet

    // Host A sending the same NAT traffic from its own block goes out.
    f.hosts[host_a].role->vtep().send(
        {.vtep = at(0),
         .vni = vpc,
         .nics = {.src = NicId{natgw}, .dst = NicId{igw}},
         .frame = with_macs(gateway_mac(), gateway_mac(),
                            ep::ipv4_packet(nat_private, remote, pk::ipproto_udp,
                                            ep::udp(block_first + 7, remote_port, 32)))});
    f.pump();
    BOOST_TEST(f.egress().has_value());
}

BOOST_AUTO_TEST_SUITE_END()
