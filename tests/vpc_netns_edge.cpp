// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// One edge role for the network-namespace internet gateway test
// (tests/vpc_netns_edge.sh, vpc-internet-gateways task 10), as
// tests/vpc_netns_role is the host roles'. The production EdgeRole on a
// real UdpEndpoint with the WireGuard tunnel and the outside port its
// operator file names (`io`: AF_PACKET or AF_XDP), as ak-oar-net --edge
// runs it,
// but playing helm and the controller for itself: it keys its tunnel and
// applies the controller's signed TunnelPeers and EdgeMapping frames
// (signed with the RFC 8032 test key, which the role trusts), so every
// frame still crosses the role's verification.
//
//   vpc_netns_edge --edge N --config FILE --host1 ADDR --host2 ADDR
//                  --edge1 ADDR --edge2 ADDR
//
// --edge (1 or 2) picks this role's VTEP (--edge1 or --edge2) and server
// ID (200 + N); its WireGuard key is vpc_netns_role's for role 3 + N, and
// the hosts' are theirs for roles 1 and 2, so nobody exchanges keys. The
// peers are both hosts and the other edge, flagged edge. FILE is the
// edge's operator file (edge_config.hpp).
//
// The edge table, for vpc_netns_role's VPC (VNI 0xAB0001) with --edge1 and
// --edge2: the internet gateway 0x6001 and egress-only gateway 0x6002;
// NIC 0x11 (10.0.1.17, role 1) with an Elastic IP and its public IPv6
// 2001:db8:ff00:101::11; the NAT gateway 0x6003 (10.0.1.10) with a public
// address whose block 4 role 1 owns and block 5 role 2. The public
// addresses follow the mode in FILE:
//
//   routed   pool 203.0.113.0/24, Elastic IP 203.0.113.17, NAT 203.0.113.10
//   on-link  pool 192.168.77.128/25 (the upper half of the outside LAN),
//            Elastic IP 192.168.77.145, NAT 192.168.77.138
//
// and both modes route 2001:db8:ff00::/40.
//
// Once everything is applied it prints "ready" on stdout, then runs until
// SIGTERM or SIGINT and prints the forwarder's and the outside link's
// non-zero counters on stderr as it exits.
//
// --control FIFO (fleet-scale-networking task 15,
// tests/edge_groups_netns.sh) reads commands, one per line, each with an
// ID the answer on stdout repeats, playing the controller's part in
// moving between edge groups:
//
//   group ID G V [peer] ADDR...  applies a signed EdgeGroup: group G at
//                 version V with edge roles ADDR..., flagged peer (another
//                 group, a forward target) or this role's own; "done ID"
//   forward ID G  a delta that replaces the Elastic IP's address entry
//                 with a forward entry to group G (forward mode), and role
//                 1's NAT block with a forward_block entry to G (task 20);
//                 "done ID"
//   address ID    a delta that puts the address entry and the block back
//                 and removes the forward ones; "done ID"
//   status ID     "status ID forwarded=F transit=T in=I": the forwarder's
//                 packets sent on to another group, taken from one, and
//                 delivered to hosts

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <ranges>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <arpa/inet.h>

#include "ed25519_test_support.hpp"
#include "edge_group_support.hpp"
#include "hull/signature_verifier.hpp"
#include "oar/net/edge/edge_config.hpp"
#include "oar/net/edge/edge_role.hpp"
#include "oar/net/edge/frame_port.hpp"
#include "oar/net/xdp_endpoint.hpp"
#include "oar/net/mtu.hpp"
#include "oar/net/udp_endpoint.hpp"
#include "oar/net/wireguard.hpp"
#include "proto/edge_group.hpp"
#include "proto/edge_mapping.hpp"
#include "proto/tunnel_peers.hpp"

namespace {

namespace net = ak::oar::net;
namespace edge = ak::oar::net::edge;
namespace proto = ak::proto;
using ak::helm::oar::Status;

constexpr std::string_view log_name = "vpc_netns_edge";
constexpr int exit_usage = 2;
constexpr std::uint16_t key_id = 1;
constexpr std::uint32_t vni = 0x00AB'0001;
constexpr std::uint64_t server_base = 200;  // edge N is server 200 + N
constexpr std::uint32_t underlay_mtu = 1500;
constexpr std::uint16_t geneve_port = 6081;
constexpr std::uint64_t igw = 0x6001;
constexpr std::uint64_t eigw = 0x6002;
constexpr std::uint64_t nat_gateway = 0x6003;
constexpr std::uint64_t eip_nic = 0x11;
constexpr std::uint8_t eip_host = 17;  // 10.0.1.17
constexpr std::uint8_t nat_host = 10;  // 10.0.1.10
constexpr std::uint16_t first_block_port = 1024;
constexpr std::uint16_t block_ports = 1024;
constexpr std::uint8_t first_owned_block = 4;  // role 1; role 2 owns the next
constexpr int first_edge_role = 4;             // vpc_netns_role's key numbering
constexpr std::size_t udp_buffer_size = 65536;
constexpr std::size_t udp_budget = 64;
constexpr std::size_t outside_budget = 256;
constexpr std::uint8_t on_link_base = 128;  // 192.168.77.128/25

volatile std::sig_atomic_t stop = 0;

auto on_signal(int /*sig*/) -> void {
    stop = 1;
}

auto signer() -> const ak::test::TestSigner& {
    static const ak::test::TestSigner s{ak::test::rfc_test1_secret};
    return s;
}

// vpc_netns_role's deterministic key for role N.
auto private_key(int role) -> net::wg::Key {
    net::wg::Key k{};
    k.fill(static_cast<std::byte>(0x40 + role));
    return k;
}

auto parse_ipv6(const std::string& s) -> std::optional<net::Ipv6Address> {
    net::Ipv6Address a{};
    if (::inet_pton(AF_INET6, s.c_str(), a.data()) != 1) {
        return std::nullopt;
    }
    return a;
}

auto v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> proto::Ipv6Address {
    proto::Ipv6Address out{};
    out[0] = std::byte{a};
    out[1] = std::byte{b};
    out[2] = std::byte{c};
    out[3] = std::byte{d};
    return out;
}

// 2001:db8:ff00::, the pool's prefix.
auto pool6_prefix() -> proto::Ipv6Address {
    return {std::byte{0x20}, std::byte{0x01}, std::byte{0x0D},
            std::byte{0xB8}, std::byte{0xFF}, std::byte{0x00}};
}

// 2001:db8:ff00:10S::<host>, as vpc_netns_role numbers subnet S.
auto public6(std::uint8_t subnet, std::uint8_t host) -> proto::Ipv6Address {
    auto a = pool6_prefix();
    a[6] = std::byte{0x01};
    a[7] = std::byte{subnet};
    a[15] = std::byte{host};
    return a;
}

struct PeerKey {
    net::Ipv6Address vtep;
    net::wg::Key key;
    bool edge{false};
};

auto peers_frame(std::uint64_t server, const net::Ipv6Address& self, std::vector<PeerKey> peers)
    -> std::optional<std::vector<std::byte>> {
    proto::TunnelPeers t{};
    t.server_id = server;
    t.key_id = key_id;
    t.vtep = self;
    t.peers_version = 1;
    std::ranges::sort(peers, {}, &PeerKey::vtep);
    for (const auto& p : peers) {
        t.peers.push_back({.vtep = p.vtep,
                           .mode = proto::TunnelMode::wireguard,
                           .spi = 0,
                           .key = p.key,
                           .edge = p.edge});
    }
    auto bytes = proto::encode_tunnel_peers(t);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_tunnel_peers_signature(*bytes,
                                      signer().sign(proto::tunnel_peers_signed_bytes(*bytes)));
    return *bytes;
}

auto public4(bool on_link, std::uint8_t host) -> proto::Ipv6Address {
    return on_link ? v4(192, 168, 77, static_cast<std::uint8_t>(on_link_base + host))
                   : v4(203, 0, 113, host);
}

// The Elastic IP's address entry.
auto eip_entry(bool on_link, const net::Ipv6Address& host1) -> proto::EdgeEntry {
    proto::EdgeEntry eip{};
    eip.kind = proto::EdgeEntryKind::address;
    eip.family = proto::edge_family_ipv4;
    eip.length = 32;
    eip.vni = vni;
    eip.public_address = public4(on_link, eip_host);
    eip.private_address = v4(10, 0, 1, eip_host);
    eip.id = eip_nic;
    eip.owner_vtep = host1;
    return eip;
}

auto signed_mapping(proto::EdgeMapping m) -> std::optional<std::vector<std::byte>> {
    auto bytes = proto::encode_edge_mapping(m);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_edge_mapping_signature(*bytes,
                                      signer().sign(proto::edge_mapping_signed_bytes(*bytes)));
    return *bytes;
}

// A delta at `sequence` (task 15's moves).
auto delta_frame(std::uint64_t server, std::uint64_t sequence, std::vector<proto::EdgeEntry> es)
    -> std::optional<std::vector<std::byte>> {
    proto::EdgeMapping m{};
    m.server_id = server;
    m.key_id = key_id;
    m.kind = proto::EdgeMappingKind::delta;
    m.part_count = 1;
    m.from_sequence = sequence;
    m.to_sequence = sequence;
    m.entries = std::move(es);
    return signed_mapping(std::move(m));
}

// NAT block `i` of the address (0: role 1's, 1: role 2's).
auto nat_block(bool on_link, std::uint8_t i, const net::Ipv6Address& owner) -> proto::EdgeEntry {
    proto::EdgeEntry block{};
    block.kind = proto::EdgeEntryKind::nat_block;
    block.family = proto::edge_family_ipv4;
    block.length = 32;
    block.vni = vni;
    block.public_address = public4(on_link, nat_host);
    block.id = nat_gateway;
    block.owner_vtep = owner;
    block.port =
        static_cast<std::uint16_t>(first_block_port + ((first_owned_block + i) * block_ports));
    return block;
}

auto host1_block(bool on_link, const net::Ipv6Address& host1) -> proto::EdgeEntry {
    return nat_block(on_link, 0, host1);
}

auto mapping_frame(std::uint64_t server, bool on_link, const net::Ipv6Address& host1,
                   const net::Ipv6Address& host2) -> std::optional<std::vector<std::byte>> {
    using proto::EdgeEntry;
    using proto::EdgeEntryKind;
    const auto pub = [on_link](std::uint8_t host) { return public4(on_link, host); };
    std::vector<EdgeEntry> entries;
    EdgeEntry pool4{};
    pool4.kind = EdgeEntryKind::pool;
    pool4.family = proto::edge_family_ipv4;
    pool4.length = on_link ? 25 : 24;
    pool4.public_address = on_link ? v4(192, 168, 77, on_link_base) : v4(203, 0, 113, 0);
    entries.push_back(pool4);
    EdgeEntry pool6{};
    pool6.kind = EdgeEntryKind::pool;
    pool6.family = proto::edge_family_ipv6;
    pool6.length = 40;
    pool6.public_address = pool6_prefix();
    entries.push_back(pool6);
    for (const auto& [kind, id] : {std::pair{EdgeEntryKind::internet_gateway, igw},
                                   std::pair{EdgeEntryKind::egress_only_gateway, eigw}}) {
        EdgeEntry g{};
        g.kind = kind;
        g.family = proto::edge_family_none;
        g.vni = vni;
        g.id = id;
        entries.push_back(g);
    }
    const EdgeEntry eip = eip_entry(on_link, host1);
    entries.push_back(eip);
    EdgeEntry nat = eip;
    nat.public_address = pub(nat_host);
    nat.private_address = v4(10, 0, 1, nat_host);
    nat.id = nat_gateway;
    nat.owner_vtep = {};
    entries.push_back(nat);
    for (std::uint8_t i = 0; i < 2; ++i) {
        entries.push_back(nat_block(on_link, i, i == 0 ? host1 : host2));
    }
    EdgeEntry a6{};
    a6.kind = EdgeEntryKind::address;
    a6.family = proto::edge_family_ipv6;
    a6.length = 128;
    a6.vni = vni;
    a6.public_address = public6(1, static_cast<std::uint8_t>(eip_nic));  // subnet A
    a6.private_address = a6.public_address;
    a6.id = eip_nic;
    a6.owner_vtep = host1;
    entries.push_back(a6);

    proto::EdgeMapping m{};
    m.server_id = server;
    m.key_id = key_id;
    m.kind = proto::EdgeMappingKind::snapshot;
    m.part_count = 1;
    m.snapshot_id = 1;
    m.to_sequence = 1;
    m.entries = std::move(entries);
    return signed_mapping(std::move(m));
}

auto print_counters(const edge::EdgeCounters& c, const edge::OutsideLinkCounters& l) -> void {
    const std::array<std::pair<std::string_view, std::uint64_t>, 26> named{{
        {"out_packets", c.out_packets},
        {"in_packets", c.in_packets},
        {"edge_drop_from_edge", c.edge_drop_from_edge},
        {"edge_drop_gateway", c.edge_drop_gateway},
        {"edge_drop_malformed", c.edge_drop_malformed},
        {"edge_drop_owner", c.edge_drop_owner},
        {"edge_drop_no_public", c.edge_drop_no_public},
        {"edge_drop_no_entry", c.edge_drop_no_entry},
        {"edge_drop_no_block", c.edge_drop_no_block},
        {"edge_drop_spoofed", c.edge_drop_spoofed},
        {"edge_drop_own", c.edge_drop_own},
        {"edge_drop_rate", c.edge_drop_rate},
        {"edge_drop_ttl", c.edge_drop_ttl},
        {"edge_drop_too_big", c.edge_drop_too_big},
        {"edge_frag", c.edge_frag},
        {"edge_ptb_sent", c.edge_ptb_sent},
        {"edge_time_exceeded_sent", c.edge_time_exceeded_sent},
        {"edge_hairpin", c.edge_hairpin},
        {"edge_forwarded", c.edge_forwarded},
        {"edge_transit_in", c.edge_transit_in},
        {"edge_drop_no_transit", c.edge_drop_no_transit},
        {"edge_drop_loop", c.edge_drop_loop},
        {"arp_replies", l.arp_replies},
        {"unresolved", l.unresolved},
        {"gratuitous_arp", l.gratuitous_arp},
        {"not_owned", l.not_owned},
    }};
    for (const auto& [name, value] : named) {
        if (value != 0) {
            std::println(stderr, "{}: {} {}", log_name, name, value);
        }
    }
}

struct Options {
    int edge{0};
    std::string config;
    std::optional<net::Ipv6Address> host1;
    std::optional<net::Ipv6Address> host2;
    std::optional<net::Ipv6Address> edge1;
    std::optional<net::Ipv6Address> edge2;
    std::string xdp_underlay;  // AF_XDP underlay on this netdev (task 16b)
    std::string control;       // command FIFO (fleet-scale-networking task 15)
};

auto parse(int argc, char** argv) -> std::optional<Options> {
    Options o;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view arg{argv[i]};
        const std::string value{argv[i + 1]};
        if (arg == "--edge") {
            o.edge = value == "1" ? 1 : value == "2" ? 2 : 0;
        } else if (arg == "--config") {
            o.config = value;
        } else if (arg == "--host1") {
            o.host1 = parse_ipv6(value);
        } else if (arg == "--host2") {
            o.host2 = parse_ipv6(value);
        } else if (arg == "--edge1") {
            o.edge1 = parse_ipv6(value);
        } else if (arg == "--edge2") {
            o.edge2 = parse_ipv6(value);
        } else if (arg == "--xdp-underlay") {
            o.xdp_underlay = value;
        } else if (arg == "--control") {
            o.control = value;
        } else {
            return std::nullopt;
        }
    }
    if (argc % 2 == 0 || o.edge == 0 || o.config.empty() || !o.host1 || !o.host2 || !o.edge1 ||
        !o.edge2) {
        return std::nullopt;
    }
    return o;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const auto opts = parse(argc, argv);
    if (!opts) {
        std::println(stderr,
                     "usage: {} --edge N --config FILE --host1 ADDR --host2 ADDR --edge1 ADDR "
                     "--edge2 ADDR [--xdp-underlay IFNAME] [--control FIFO]",
                     log_name);
        return exit_usage;
    }
    const std::uint64_t server = server_base + static_cast<std::uint64_t>(opts->edge);
    const net::Ipv6Address self = opts->edge == 1 ? *opts->edge1 : *opts->edge2;
    const net::Ipv6Address other = opts->edge == 1 ? *opts->edge2 : *opts->edge1;

    auto config = edge::load_edge_config(opts->config);
    if (!config) {
        std::println(stderr, "{}: {}", log_name, config.error());
        return exit_usage;
    }
    const bool on_link = config->mode == edge::EdgeMode::on_link;
    const auto plan = net::plan_mtu(underlay_mtu, net::tunnel_overhead_budget);
    if (!plan) {
        std::println(stderr, "{}: MTU plan: {}", log_name, net::to_string(plan.error()));
        return EXIT_FAILURE;
    }
    const std::array keys{ak::test::controller_key(key_id, ak::test::rfc_test1_public)};
    auto verifier = ak::hull::SignatureVerifier::create(keys);
    if (!verifier) {
        std::println(stderr, "{}: controller key refused", log_name);
        return EXIT_FAILURE;
    }
    auto shared = std::make_shared<ak::hull::SignatureVerifier>(std::move(*verifier));
    auto udp = net::UdpEndpoint::create({.bind = self,
                                         .port = geneve_port,
                                         .scope_id = 0,
                                         .source_port_base = net::flow_port_base,
                                         .source_ports = 0});
    if (!udp) {
        std::println(stderr, "{}: underlay: {}", log_name, udp.error());
        return EXIT_FAILURE;
    }
    std::unique_ptr<net::DatagramEndpoint> underlay;
    if (opts->xdp_underlay.empty()) {
        underlay = std::move(*udp);
    } else {
        net::XdpEndpointConfig xdp;
        xdp.interface = opts->xdp_underlay;
        xdp.vtep = self;
        xdp.port = geneve_port;
        xdp.source_ports = 0;
        auto endpoint = net::XdpEndpoint::create(xdp, std::move(*udp));
        if (!endpoint) {
            std::println(stderr, "{}: AF_XDP underlay on {}: {}", log_name, opts->xdp_underlay,
                         endpoint.error());
            return EXIT_FAILURE;
        }
        std::println(stderr, "{}: underlay AF_XDP on {}", log_name, opts->xdp_underlay);
        underlay = std::move(*endpoint);
    }
    auto opened = edge::open_frame_port(config->interface, config->io, config->queue);
    if (!opened) {
        std::println(stderr, "{}: outside port {}: {}", log_name, config->interface,
                     opened.error());
        return EXIT_FAILURE;
    }
    std::println(stderr, "{}: outside port {}", log_name, opened->description);
    auto port = std::move(opened->port);
    auto role = edge::EdgeRole::create(
        {.vtep = self,
         .server_id = server,
         .mtu = *plan,
         .vtep_config = {},
         .tunnel = net::TunnelConfig{},
         .edge = std::move(*config),
         .outside_mac = port->mac(),
         .clock = {},
         .epoch = 0},
        [shared](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                 std::uint16_t id) { return shared->verify(msg, sig, id).has_value(); },
        *underlay, *port, nullptr);
    if (!role) {
        std::println(stderr, "{}: {}", log_name, role.error());
        return EXIT_FAILURE;
    }

    // helm's part: this VTEP's key, then the controller's frames.
    std::vector<PeerKey> peer_keys;
    for (const auto& [vtep, key_role, is_edge] :
         {std::tuple{*opts->host1, 1, false}, std::tuple{*opts->host2, 2, false},
          std::tuple{other, first_edge_role + (2 - opts->edge), true}}) {
        const auto pub = net::wg::public_key(private_key(key_role));
        if (!pub) {
            std::println(stderr, "{}: no public key", log_name);
            return EXIT_FAILURE;
        }
        peer_keys.push_back({.vtep = vtep, .key = *pub, .edge = is_edge});
    }
    const auto peers = peers_frame(server, self, peer_keys);
    const auto mapping = mapping_frame(server, on_link, *opts->host1, *opts->host2);
    if (!peers || !mapping) {
        std::println(stderr, "{}: building the controller's frames failed", log_name);
        return EXIT_FAILURE;
    }
    const auto own_key = private_key(first_edge_role + opts->edge - 1);
    if ((*role)->set_tunnel_key({.private_key = own_key}) != Status::ok ||
        (*role)->tunnel_peers(*peers) != Status::ok ||
        (*role)->edge_mapping(*mapping) != Status::ok) {
        std::println(stderr, "{}: the role refused a frame", log_name);
        return EXIT_FAILURE;
    }
    static_cast<void>((*role)->poll());

    int control = -1;
    if (!opts->control.empty()) {
        // Read-write, so the FIFO never reports end of file between writers.
        control = ::open(opts->control.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (control < 0) {
            std::println(stderr, "{}: control {}: {}", log_name, opts->control,
                         std::strerror(errno));
            return EXIT_FAILURE;
        }
    }
    std::uint64_t sequence = 1;  // the snapshot's
    std::string pending;
    const auto command = [&](std::string_view line) {
        std::vector<std::string> words;
        for (const auto w : std::views::split(line, ' ')) {
            if (!std::ranges::empty(w)) {
                words.emplace_back(w.begin(), w.end());
            }
        }
        if (words.size() < 2) {
            std::println("unknown {}", line);
            return;
        }
        const auto& verb = words[0];
        const auto& id = words[1];
        bool ok = false;
        if (verb == "group" && words.size() >= 4) {
            const bool peer = words.size() > 4 && words[4] == "peer";
            std::vector<proto::VtepAddress> roles;
            for (std::size_t i = peer ? 5 : 4; i < words.size(); ++i) {
                if (const auto a = parse_ipv6(words[i]); a) {
                    roles.push_back(*a);
                }
            }
            const auto frame = ak::test::edge_group::signed_frame(
                signer(), key_id, static_cast<std::uint32_t>(std::stoul(words[2])),
                std::stoull(words[3]), peer ? proto::edge_group_flag_peer : 0, std::move(roles));
            ok = frame && (*role)->edge_group(*frame) == Status::ok;
        } else if ((verb == "forward" && words.size() == 3) || verb == "address") {
            const auto eip = eip_entry(on_link, *opts->host1);
            proto::EdgeEntry fwd{};
            fwd.kind = proto::EdgeEntryKind::forward;
            fwd.family = proto::edge_family_ipv4;
            fwd.length = 32;
            fwd.public_address = eip.public_address;
            fwd.id = verb == "forward" ? std::stoul(words[2]) : 0;
            // Role 1's NAT block goes with it (task 20): forwarded by port
            // block to the same group, and back.
            const auto block = host1_block(on_link, *opts->host1);
            proto::EdgeEntry fwd_block = block;
            fwd_block.kind = proto::EdgeEntryKind::forward_block;
            fwd_block.vni = 0;
            fwd_block.id = fwd.id;
            fwd_block.owner_vtep = {};
            std::vector<proto::EdgeEntry> es;
            if (verb == "forward") {
                es = {fwd, proto::detail::edge_remove_key(eip), fwd_block,
                      proto::detail::edge_remove_key(block)};
            } else {
                es = {eip, proto::detail::edge_remove_key(fwd), block,
                      proto::detail::edge_remove_key(fwd_block)};
            }
            const auto frame = delta_frame(server, ++sequence, std::move(es));
            ok = frame && (*role)->edge_mapping(*frame) == Status::ok;
        } else if (verb == "status") {
            const auto& c = (*role)->forwarder().counters();
            std::println("status {} forwarded={} transit={} in={}", id, c.edge_forwarded,
                         c.edge_transit_in, c.in_packets);
            (void)std::fflush(stdout);
            return;
        } else {
            std::println("unknown {}", line);
            (void)std::fflush(stdout);
            return;
        }
        std::println("{} {}", ok ? "done" : "refused", id);
        (void)std::fflush(stdout);
    };

    (void)std::signal(SIGTERM, on_signal);
    (void)std::signal(SIGINT, on_signal);
    std::println("ready {}", plan->guest_mtu);
    (void)std::fflush(stdout);

    std::vector<std::byte> datagram(udp_buffer_size);
    auto next_tick = net::VtepClock::now();
    bool more = false;
    while (stop == 0) {
        std::array<pollfd, 3> fds{pollfd{.fd = underlay->poll_fd(), .events = POLLIN, .revents = 0},
                                  pollfd{.fd = port->poll_fd(), .events = POLLIN, .revents = 0},
                                  pollfd{.fd = control, .events = POLLIN, .revents = 0}};
        const auto wait =
            std::chrono::ceil<std::chrono::milliseconds>(next_tick - net::VtepClock::now());
        // The receive ring hands blocks over on its own 1 ms timer: wake
        // at least that often.
        const int timeout =
            more ? 0 : static_cast<int>(std::clamp<std::int64_t>(wait.count(), 0, 1));
        if (::poll(fds.data(), fds.size(), timeout) < 0 && errno != EINTR) {
            std::println(stderr, "{}: poll: {}", log_name, std::strerror(errno));
            return EXIT_FAILURE;
        }
        const auto now = net::VtepClock::now();
        if ((fds[2].revents & POLLIN) != 0) {
            std::array<char, 512> buf{};
            const auto n = ::read(control, buf.data(), buf.size());
            if (n > 0) {
                pending.append(buf.data(), static_cast<std::size_t>(n));
                for (auto nl = pending.find('\n'); nl != std::string::npos;
                     nl = pending.find('\n')) {
                    command(std::string_view{pending}.substr(0, nl));
                    pending.erase(0, nl + 1);
                }
            }
        }
        bool busy = false;
        if ((fds[0].revents & POLLIN) != 0) {
            busy = (*role)->pump(*underlay, datagram, udp_budget, now) == udp_budget;
        }
        const auto outside = port->receive(
            outside_budget, [&](std::span<std::byte> frame) { (*role)->outside(frame, now); });
        busy = busy || outside == outside_budget;
        port->flush();
        if (now >= next_tick) {
            next_tick = (*role)->tick(now);
            port->flush();
        }
        busy = (*role)->poll() != 0 || busy;
        underlay->flush();
        more = busy;
    }
    print_counters((*role)->forwarder().counters(), (*role)->link().counters());
    return EXIT_SUCCESS;
}
