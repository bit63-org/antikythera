// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// One network role for the network-namespace VPC test (tests/vpc_netns.sh,
// vpc-subnets-routing task 7). A NetRole on a real UdpEndpoint with the
// WireGuard tunnel, whose ports are TAP devices instead of virtio
// functions: the script moves each TAP into a guest namespace, where a
// real Linux stack (dhclient, ping, TCP, traceroute) is the guest.
//
// The process plays helm and the controller for itself. It keys its
// tunnel, then applies the controller's signed TunnelPeers, MapUpdate v4
// and VpcConfig v2 frames for the fixed VPC below (signed with the RFC 8032
// test key, which the role trusts), so every frame still crosses the
// role's verification.
//
//   vpc_netns_role --role N --vtep1 ADDR --vtep2 ADDR [--vtep3 ADDR]
//                  [--control FIFO] [--security on]
//                  [--tap NAME=NIC_ID,MAC[@NETNS] ...]
//                  [--guest-port REP,veth,NS:IF=NIC_ID ...]
//                  [--storage-target NETNS] [--storage-access NIC_ID=PORTS ...]
//
// --role (1 or 2, or 3 with --vtep3) picks this role's VTEP and server ID;
// the others are its WireGuard peers. Each --tap opens an existing TAP device NAME in this
// network namespace, gives it MAC and the planned guest MTU, and attaches
// it as NIC_ID, which must be one of this role's NICs below with that MAC.
// With @NETNS the TAP is already in that named namespace, configured: the
// role opens it there and leaves its MAC and MTU alone (a restarted role,
// or a TAP the script set up in its guest's namespace).
// Each --guest-port (dpu-profiles task 7, tests/guest_port_netns.sh) is
// the card's way to a guest NIC instead: REP is a representor stand-in,
// one end of a veth pair whose other end IF is in the guest's namespace
// NS, and the role reads it as a GuestPort, one more function after its
// idle virtio-net one. Once the frames are applied the process prepares
// that function for NIC_ID as helm would, so the role sets IF's MAC from
// the "card" (ip link) and attaches the port.
// --storage-target (dpu-profiles task 8) makes the storage target's TUN in
// the named namespace NETNS (where the card's oar-blk would listen), and
// each --storage-access then opens the target to a guest port's NIC on
// PORTS (iscsi, nvme-tcp or both) once it is prepared, as helm would per
// attachment.
// Once everything is applied it prints "ready MTU" (the guest MTU) on
// stdout, then runs until SIGTERM or SIGINT and prints the VSwitch's
// non-zero counters on stderr as it exits, with each TAP's security meter.
//
// --control (fleet-scale-networking task 4, tests/certified_netns.sh)
// reads commands, one per line, from FIFO, each with an ID the answer on
// stdout repeats:
//
//   credential ID installs this role's controller credential, as helm
//                 would forward it; "done ID"
//   certified ID  installs the credential too and applies a TunnelPeers
//                 frame with no peers, so every peer must be certified;
//                 "done ID"
//   lists ID      applies a TunnelPeers frame listing every peer again;
//                 "done ID"
//   status ID     "status ID certified=C list=L sessions=S": the tunnel's
//                 peers by kind, and how many can send
//
// and (fleet-scale-networking task 8, tests/stream_netns.sh) moves the
// live VPC between frames and a stream:
//
//   stream ID     applies a VpcStream snapshot describing the same VPC
//                 (without --security or edges), each a newer sequence;
//                 the VNI moves to stream mode; "done ID"
//   frames ID     applies the MapUpdate and VpcConfig again at the next
//                 versions; the VNI moves back to frames; "done ID"
//   mode ID       "mode ID stream" or "mode ID frames"
//
// and (fleet-scale-networking task 15, tests/edge_groups_netns.sh):
//
//   group ID G V ADDR...  applies a signed EdgeGroup: group G at version V
//                 whose edge roles are ADDR..., which replace the edges
//                 TunnelPeers flags; "done ID"
//
// --bulk-store NETNS@ADDR (fleet-scale-networking task 12a,
// tests/bulk_netns.sh) runs a frame store (harbor's FrameStore) for this
// role on ADDR in network namespace NETNS, with a throwaway CA that
// issues the store's and the role's certificates, and adds the bulk
// channel's verbs. The process plays the controller's side of
// Requirement 6.3: a delta over max_inline_frame_size goes by notice
// while the role reports its channel up, anything else inline.
//
//   bulk-on ID    starts the role's bulk channel to the store; "done ID"
//   send SIZE ID  the next stream delta, SIZE "big" (500 NICs, about 22
//                 KiB) or "small" (10 NICs): "sent ID notice" when it
//                 went to the store and by notice, "sent ID inline"
//   resend ID     the controller's answer to a report of a channel down
//                 or a stream behind: every delta past the role's
//                 sequence, inline; "resent ID N"
//   fault N ID    the store cuts the body of its next N answers mid
//                 transfer (0 clears); "done ID"
//   bulk ID       "bulk ID up=U seq=S pending=P fetched=F fallbacks=B
//                 superseded=X probes=R"
//
// The VPC (tests/vpc_netns.sh uses the same values):
//
//   VNI 0xAB0001, gateway MAC 02:00:00:00:00:fe, blocks 10.0.0.0/16 and
//   fd10::/56, one main table with the two local routes.
//   subnet A 0x5A01  10.0.1.0/24  fd10:0:0:1::/64
//   subnet B 0x5A02  10.0.2.0/24  fd10:0:0:2::/64
//   subnet M 0x5A03  10.0.3.0/24  fd10:0:0:3::/64
//   NIC 0x11  02:00:00:00:00:11  role 1  A  10.0.1.17  fd10:0:0:1::11
//   NIC 0x22  02:00:00:00:00:22  role 2  B  10.0.2.34  fd10:0:0:2::22
//   NIC 0x33  02:00:00:00:00:33  role 1  B  10.0.2.51  fd10:0:0:2::33
//   NIC 0x44  02:00:00:00:00:44  role 3  A  10.0.1.68  fd10:0:0:1::44 (with --vtep3)
//   NIC 0x55  02:00:00:00:00:55  role 1  M  10.0.3.85  fd10:0:0:3::55
//                                (an appliance: source/destination check off)
//
// --edge1 ADDR --edge2 ADDR (vpc-internet-gateways task 10,
// tests/vpc_netns_edge.sh) adds the two edge roles (tests/vpc_netns_edge,
// roles 4 and 5 for their keys) to the peers, flagged edge, gives the VPC
// public IPv6 (2001:db8:ff00:100::/56, subnet S at 2001:db8:ff00:10S::/64)
// and its gateways, and routes:
//
//   internet gateway 0x6001, egress-only gateway 0x6002
//   NAT gateway 0x6003 in subnet A at 10.0.1.10; role 1 owns block 4
//   (ports 5120-6143), role 2 block 5 (6144-7167)
//   subnet A (table 2): 0.0.0.0/0 to the igw, ::/0 to the eigw
//   subnet B (table 3): 0.0.0.0/0 to the NAT gateway
//
// --security on (vpc-security-groups task 8) makes every NIC enforce
// security groups and applies this SecurityPolicy, version 1:
//
//   group 1 clients    out: everything, both families
//   group 2 servers    in:  TCP 7000-7009, UDP 7001, ICMP echo from clients
//   group 3 appliance  in:  TCP and UDP from 10.0.0.0/16
//                      out: TCP and UDP to 10.0.0.0/16 (no ICMP rule)
//   0x11 clients; 0x22 servers; 0x33 clients and servers; 0x55 appliance
//   every NIC: UDP stream 60 s, unreplied 30 s (the shortest allowed);
//   flow limits 0x22 256, 0x33 64 (the SYN flood's two ends)
//
// and steers IPv4 between subnets A and B through the appliance: A takes
// table 2 (10.0.2.0/24 to 0x55) and B table 3 (10.0.1.0/24 to 0x55), both
// with the local routes; M keeps the main table.

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <ranges>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "ed25519_test_support.hpp"
#include "edge_group_support.hpp"
#include "hull/signature_verifier.hpp"
#include "oar/net/mtu.hpp"
#include "oar/net/net_role.hpp"
#include "oar/net/udp_endpoint.hpp"
#include "oar/net/wireguard.hpp"
#include "proto/map_update.hpp"
#include "proto/security_policy.hpp"
#include "proto/tunnel_peers.hpp"
#include "proto/vpc_config.hpp"
#include "harbor/frame_store.hpp"
#include "oar/net/bulk_fetch.hpp"
#include "proto/frame_notice.hpp"
#include "proto/vpc_stream.hpp"
#include "proto/vtep_credential.hpp"
#include "tls_test_support.hpp"
#include "vpc_stream_support.hpp"

namespace {

namespace net = ak::oar::net;
namespace proto = ak::proto;
namespace vio = ak::oar::virtio;
using ak::helm::oar::Status;

constexpr std::string_view log_name = "vpc_netns_role";
constexpr int exit_usage = 2;
constexpr std::uint16_t key_id = 1;
constexpr std::uint32_t vni = 0x00AB'0001;
constexpr std::uint64_t server_base = 100;  // role N is server 100 + N
constexpr std::uint32_t underlay_mtu = 1500;
constexpr std::uint16_t geneve_port = 6081;
constexpr std::uint64_t subnet_a = 0x5A01;
constexpr std::uint64_t subnet_b = 0x5A02;
constexpr std::uint64_t subnet_m = 0x5A03;
constexpr std::uint64_t appliance = 0x55;
constexpr std::uint64_t igw = 0x6001;
constexpr std::uint64_t eigw = 0x6002;
constexpr std::uint64_t nat_gateway = 0x6003;
constexpr std::uint8_t nat_host = 10;       // 10.0.1.10
constexpr std::uint8_t nat_block_base = 3;  // role N owns block 3 + N
constexpr int first_edge_role = 4;          // edge N uses role 3 + N's key
constexpr std::uint16_t main_table = 1;
constexpr std::uint16_t table_a = 2;
constexpr std::uint16_t table_b = 3;
constexpr std::uint64_t sg_clients = 1;
constexpr std::uint64_t sg_servers = 2;
constexpr std::uint64_t sg_appliance = 3;
constexpr std::uint16_t server_ports_from = 7000;
constexpr std::uint16_t server_ports_to = 7009;
constexpr std::uint16_t udp_server_port = 7001;
constexpr std::uint8_t icmp_echo_request = 8;
constexpr std::uint16_t udp_stream_seconds = 60;
constexpr std::uint16_t udp_seconds = 30;
constexpr std::uint32_t server_flow_limit = 256;
constexpr std::uint32_t flooder_flow_limit = 64;
constexpr std::uint8_t subnet_length = 24;
constexpr std::uint8_t block_length = 16;
constexpr std::uint8_t ula_length = 56;
constexpr std::uint32_t lease_seconds = 3600;
constexpr std::size_t udp_buffer_size = 65536;
constexpr std::size_t udp_budget = 64;
constexpr std::size_t tap_budget = 64;
constexpr std::size_t subnet_byte = 7;  // of an address in fd10::/56
constexpr std::size_t ipv6_last = 15;
constexpr std::size_t mac_last = 5;
constexpr std::size_t mac_text_size = 17;
constexpr std::size_t mac_stride = 3;
constexpr int base_hex = 16;
constexpr vio::Gpa ram_base = 0x1000'0000;
constexpr std::size_t ram_size = 0x10000;

struct Nic {
    std::uint64_t id;
    int role;
    std::uint8_t subnet;  // 1 for A, 2 for B, 3 for M: the third octet and the /64
};
constexpr std::array<Nic, 5> nics{
    {{0x11, 1, 1}, {0x22, 2, 2}, {0x33, 1, 2}, {0x44, 3, 1}, {appliance, 1, 3}}};
constexpr std::uint64_t credential_life = 86'400;
constexpr std::uint64_t credential_backdate = 60;

auto subnet_id(std::uint8_t subnet) -> std::uint64_t {
    return subnet == 1 ? subnet_a : subnet == 2 ? subnet_b : subnet_m;
}

auto mac_of(std::uint64_t nic) -> net::MacAddress {
    net::MacAddress m{};
    m[0] = std::byte{0x02};
    m[mac_last] = static_cast<std::byte>(nic);
    return m;
}

auto ipv4_of(const Nic& n) -> proto::Ipv4Address {
    return {std::byte{10}, std::byte{0}, std::byte{n.subnet}, static_cast<std::byte>(n.id)};
}

// With edges the VPC's IPv6 is public (edge pools route it); fd10::/56
// otherwise. Set once from the options, before any frame is built.
bool public_ipv6 = false;

auto ula(std::uint8_t subnet) -> proto::Ipv6Address {
    proto::Ipv6Address a{};
    if (public_ipv6) {
        // 2001:db8:ff00:10S::/64
        a = {std::byte{0x20}, std::byte{0x01}, std::byte{0x0D}, std::byte{0xB8},
             std::byte{0xFF}, std::byte{0x00}, std::byte{0x01}, std::byte{subnet}};
        return a;
    }
    a[0] = std::byte{0xFD};
    a[1] = std::byte{0x10};
    a[subnet_byte] = std::byte{subnet};
    return a;
}

auto ipv6_of(const Nic& n) -> proto::Ipv6Address {
    auto a = ula(n.subnet);
    a[ipv6_last] = static_cast<std::byte>(n.id);
    return a;
}

auto signer() -> const ak::test::TestSigner& {
    static const ak::test::TestSigner s{ak::test::rfc_test1_secret};
    return s;
}

// A deterministic WireGuard private key per role, so each role knows its
// peer's public key without an exchange.
auto private_key(int role) -> net::wg::Key {
    net::wg::Key k{};
    k.fill(static_cast<std::byte>(0x40 + role));
    return k;
}

// `vteps` holds role N's VTEP at N - 1; NICs of roles not running are left
// out.
auto map_frame(std::uint64_t server, const std::vector<net::Ipv6Address>& vteps, bool security,
               std::uint64_t version = 1) -> std::optional<std::vector<std::byte>> {
    proto::MapUpdate m{};
    m.server_id = server;
    m.key_id = key_id;
    m.vni = vni;
    m.map_version = version;
    for (const Nic& n : nics) {  // ascending IDs
        if (static_cast<std::size_t>(n.role) > vteps.size()) {
            continue;
        }
        m.entries.push_back({.nic_id = n.id,
                             .mac = mac_of(n.id),
                             .owner_vtep = vteps.at(static_cast<std::size_t>(n.role - 1)),
                             .source_dest_check = n.id != appliance,
                             .security_groups_enforced = security,
                             .subnet_id = subnet_id(n.subnet)});
        m.ipv4.push_back({.nic_id = n.id, .address = ipv4_of(n)});
        m.ipv6.push_back({.nic_id = n.id, .address = ipv6_of(n)});
    }
    // Role 3's NIC sits in subnet A, so with it the addresses are no longer
    // in NIC order; the frame wants them ascending.
    std::ranges::sort(m.ipv4, {}, &proto::GuestIpv4::address);
    std::ranges::sort(m.ipv6, {}, &proto::GuestIpv6::address);
    auto bytes = proto::encode_map_update(m);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_map_update_signature(*bytes, signer().sign(proto::map_update_signed_bytes(*bytes)));
    return *bytes;
}

auto vpc_frame(std::uint64_t server, bool security, int gateway_role, std::uint64_t version = 1)
    -> std::optional<std::vector<std::byte>> {
    proto::VpcConfigFrame c{};
    c.server_id = server;
    c.key_id = key_id;
    c.vni = vni;
    c.config_version = version;
    c.gateway_mac = mac_of(0xFE);
    c.ipv4_blocks = {{.prefix = {std::byte{10}, std::byte{0}, std::byte{0}, std::byte{0}},
                      .length = block_length}};
    c.ipv6_block = ula(0);
    for (const std::uint8_t s : {std::uint8_t{1}, std::uint8_t{2}, std::uint8_t{3}}) {
        const bool own_table = security || gateway_role != 0;
        const std::uint16_t table = !own_table || s == 3 ? main_table : s == 1 ? table_a : table_b;
        c.subnets.push_back(
            {.subnet_id = subnet_id(s),
             .table = table,
             .ipv4_prefix = {std::byte{10}, std::byte{0}, std::byte{s}, std::byte{0}},
             .ipv4_length = subnet_length,
             .ipv6_prefix = ula(s)});
    }
    proto::VpcRoute local4{.kind = proto::RouteKind::local,
                           .family = proto::RouteFamily::ipv4,
                           .length = block_length,
                           .prefix = {},
                           .target_nic = 0};
    local4.prefix[0] = std::byte{10};
    const proto::VpcRoute local6{.kind = proto::RouteKind::local,
                                 .family = proto::RouteFamily::ipv6,
                                 .length = ula_length,
                                 .prefix = ula(0),
                                 .target_nic = 0};
    c.tables = {{.table = main_table, .main = true, .routes = {local4, local6}}};
    if (gateway_role != 0) {
        const auto to = [](proto::RouteKind kind, proto::RouteFamily family, std::uint64_t id) {
            return proto::VpcRoute{
                .kind = kind, .family = family, .length = 0, .prefix = {}, .target_nic = id};
        };
        proto::VpcRouteTable a{
            .table = table_a,
            .main = false,
            .routes = {local4, local6, to(proto::RouteKind::igw, proto::RouteFamily::ipv4, igw),
                       to(proto::RouteKind::eigw, proto::RouteFamily::ipv6, eigw)}};
        proto::VpcRouteTable b{
            .table = table_b,
            .main = false,
            .routes = {local4, local6,
                       to(proto::RouteKind::nat, proto::RouteFamily::ipv4, nat_gateway)}};
        for (auto* t : {&a, &b}) {
            std::ranges::sort(t->routes, proto::detail::vpc_route_key_less);
            c.tables.push_back(std::move(*t));
        }
        c.gateways = {
            {.gateway_id = igw, .kind = proto::GatewayKind::igw},
            {.gateway_id = eigw, .kind = proto::GatewayKind::eigw},
            {.gateway_id = nat_gateway,
             .kind = proto::GatewayKind::nat,
             .subnet_id = subnet_a,
             .addresses = {{std::byte{10}, std::byte{0}, std::byte{1}, std::byte{nat_host}}},
             .blocks = {{.address_index = 0,
                         .block = static_cast<std::uint8_t>(nat_block_base + gateway_role)}}}};
    } else if (security) {
        // Each of A and B reaches the other's IPv4 prefix through the
        // appliance.
        for (const auto& [table, other] :
             {std::pair{table_a, std::uint8_t{2}}, std::pair{table_b, std::uint8_t{1}}}) {
            proto::VpcRoute steer{.kind = proto::RouteKind::nic,
                                  .family = proto::RouteFamily::ipv4,
                                  .length = subnet_length,
                                  .prefix = {},
                                  .target_nic = appliance};
            steer.prefix[0] = std::byte{10};
            steer.prefix[2] = std::byte{other};
            proto::VpcRouteTable t{
                .table = table, .main = false, .routes = {local4, local6, steer}};
            std::ranges::sort(t.routes, proto::detail::vpc_route_key_less);
            c.tables.push_back(std::move(t));
        }
    }
    c.dns4 = {{std::byte{10}, std::byte{0}, std::byte{0}, std::byte{2}}};
    c.domain = "ec2.internal";
    c.lease_seconds = lease_seconds;
    auto bytes = proto::encode_vpc_config(c);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_vpc_config_signature(*bytes, signer().sign(proto::vpc_config_signed_bytes(*bytes)));
    return *bytes;
}

// The plain VPC (no security, no gateways) of map_frame() and vpc_frame()
// as one VpcStream snapshot ending at `sequence`. It names no server.
auto stream_frame(const std::vector<net::Ipv6Address>& vteps, std::uint64_t sequence)
    -> std::optional<std::vector<std::byte>> {
    namespace st = ak::test::stream;
    using T = proto::StreamRecordType;
    constexpr std::string_view domain = "ec2.internal";
    const auto local = static_cast<std::uint8_t>(proto::StreamRouteKind::local);
    const auto gateway = mac_of(0xFE);
    net::VniState records{vni, 1, false};  // sorts the snapshot's records
    const auto put = [&records](T type, std::vector<std::byte> body) {
        records.apply({.type = type, .op = proto::StreamOp::put, .body = std::move(body)});
    };
    put(T::vpc_settings, st::Body{}
                             .bytes(gateway)
                             .u8(1)  // one IPv4 block
                             .u8(1)  // an IPv6 block
                             .u8(1)  // one DNS server
                             .u8(0)
                             .u8(domain.size())
                             .u8(0)
                             .le32(lease_seconds)
                             .le32(0)
                             .bytes(ula(0))
                             .bytes({10, 0, 0, 0})
                             .u8(block_length)
                             .zero(3)
                             .bytes({10, 0, 0, 2})
                             .text(domain)
                             .take());
    put(T::route_table, st::Body{}.le16(main_table).u8(proto::vpc_table_flag_main).zero(5).take());
    put(T::route, st::Body{}
                      .le16(main_table)
                      .u8(static_cast<std::uint8_t>(proto::RouteFamily::ipv4))
                      .u8(block_length)
                      .bytes({10, 0, 0, 0})
                      .zero(12)
                      .u8(local)
                      .zero(3)
                      .le64(0)
                      .take());
    put(T::route, st::Body{}
                      .le16(main_table)
                      .u8(static_cast<std::uint8_t>(proto::RouteFamily::ipv6))
                      .u8(ula_length)
                      .bytes(ula(0))
                      .u8(local)
                      .zero(3)
                      .le64(0)
                      .take());
    for (const std::uint8_t sub : {std::uint8_t{1}, std::uint8_t{2}, std::uint8_t{3}}) {
        put(T::subnet, st::Body{}
                           .le64(subnet_id(sub))
                           .bytes({10, 0, sub, 0})
                           .le16(main_table)
                           .u8(proto::vpc_subnet_flag_ipv6)
                           .u8(subnet_length)
                           .bytes(ula(sub))
                           .take());
    }
    for (const Nic& n : nics) {
        if (static_cast<std::size_t>(n.role) > vteps.size()) {
            continue;
        }
        const std::uint8_t flags = n.id == appliance ? proto::map_entry_no_source_dest_check : 0;
        put(T::nic_binding, st::Body{}
                                .le64(n.id)
                                .le64(subnet_id(n.subnet))
                                .bytes(vteps.at(static_cast<std::size_t>(n.role - 1)))
                                .bytes(mac_of(n.id))
                                .u8(flags)
                                .u8(0)
                                .take());
        put(T::ipv4_address, st::Body{}.bytes(ipv4_of(n)).le64(n.id).take());
        put(T::ipv6_address, st::Body{}.bytes(ipv6_of(n)).le64(n.id).take());
    }
    proto::VpcStream f{.key_id = key_id,
                       .vpc_id = vni,
                       .vni = vni,
                       .incarnation = 1,
                       .cell_scope = 0,
                       .kind = proto::StreamKind::snapshot,
                       .lookup = false,
                       .part = 0,
                       .part_count = 1,
                       .snapshot_id = sequence,
                       .from_sequence = 0,
                       .to_sequence = sequence,
                       .records = records.records(),
                       .signature = {}};
    auto bytes = proto::encode_vpc_stream(f);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_vpc_stream_signature(*bytes, signer().sign(proto::vpc_stream_signed_bytes(*bytes)));
    return *bytes;
}

// A stream delta from `sequence` adding `count` NICs on role 2's VTEP in
// subnet A, numbered from `first` (no traffic goes to them: they make the
// frame the size a large VPC's change would be).
auto stream_delta(const std::vector<net::Ipv6Address>& vteps, std::uint64_t sequence,
                  std::uint32_t first, std::uint32_t count)
    -> std::optional<std::vector<std::byte>> {
    namespace st = ak::test::stream;
    proto::VpcStream f{.key_id = key_id,
                       .vpc_id = vni,
                       .vni = vni,
                       .incarnation = 1,
                       .cell_scope = 0,
                       .kind = proto::StreamKind::delta,
                       .lookup = false,
                       .part = 0,
                       .part_count = 1,
                       .snapshot_id = 0,
                       .from_sequence = sequence,
                       .to_sequence = sequence,
                       .records = {},
                       .signature = {}};
    for (std::uint32_t n = first; n < first + count; ++n) {
        const net::MacAddress mac{std::byte{0x02},
                                  std::byte{0x10},
                                  std::byte{0},
                                  static_cast<std::byte>(n >> 16U),
                                  static_cast<std::byte>(n >> 8U),
                                  static_cast<std::byte>(n)};
        f.records.push_back({.type = proto::StreamRecordType::nic_binding,
                             .op = proto::StreamOp::put,
                             .body = st::Body{}
                                         .le64(0x100000U + n)
                                         .le64(subnet_id(1))
                                         .bytes(vteps.at(1))
                                         .bytes(mac)
                                         .u8(0)
                                         .u8(0)
                                         .take()});
    }
    auto bytes = proto::encode_vpc_stream(f);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_vpc_stream_signature(*bytes, signer().sign(proto::vpc_stream_signed_bytes(*bytes)));
    return *bytes;
}

auto rule(std::uint8_t protocol, std::uint16_t from, std::uint16_t to, std::uint8_t family,
          std::uint8_t length) -> proto::SecurityRule {
    proto::SecurityRule r{.protocol = protocol,
                          .flags = 0,
                          .family = family,
                          .length = length,
                          .from = from,
                          .to = to,
                          .peer = {}};
    if (length != 0) {
        r.peer[0] = std::byte{10};  // 10.0.0.0/16
    }
    return r;
}

auto from_clients(std::uint8_t protocol, std::uint16_t from, std::uint16_t to)
    -> proto::SecurityRule {
    return {.protocol = protocol,
            .flags = proto::security_rule_peer_group,
            .family = proto::security_family_group,
            .length = 0,
            .from = from,
            .to = to,
            .peer = proto::security_group_peer(sg_clients)};
}

auto everything(std::uint8_t family) -> proto::SecurityRule {
    auto r = rule(0, 0, 0, family, 0);
    r.flags = proto::security_rule_all_protocols;
    return r;
}

auto security_frame(std::uint64_t server) -> std::optional<std::vector<std::byte>> {
    constexpr std::uint16_t all_ports = 0xFFFF;
    const auto v4 = proto::security_family_ipv4;
    proto::SecurityPolicy p{.server_id = server, .key_id = key_id, .vni = vni, .policy_version = 1};
    p.groups = {
        {.group_id = sg_clients,
         .inbound = {},
         .outbound = {everything(v4), everything(proto::security_family_ipv6)}},
        {.group_id = sg_servers,
         .inbound = {from_clients(proto::security_protocol_icmp, icmp_echo_request,
                                  proto::security_icmp_any),
                     from_clients(proto::security_protocol_tcp, server_ports_from, server_ports_to),
                     from_clients(proto::security_protocol_udp, udp_server_port, udp_server_port)},
         .outbound = {}},
        {.group_id = sg_appliance,
         .inbound = {rule(proto::security_protocol_tcp, 0, all_ports, v4, block_length),
                     rule(proto::security_protocol_udp, 0, all_ports, v4, block_length)},
         .outbound = {rule(proto::security_protocol_tcp, 0, all_ports, v4, block_length),
                      rule(proto::security_protocol_udp, 0, all_ports, v4, block_length)}}};
    const auto rule_less = [](const proto::SecurityRule& a, const proto::SecurityRule& b) {
        return proto::detail::security_rule_bytes(a) < proto::detail::security_rule_bytes(b);
    };
    for (auto& g : p.groups) {
        std::ranges::sort(g.inbound, rule_less);
        std::ranges::sort(g.outbound, rule_less);
    }
    p.members = {{.nic_id = 0x11, .groups = {sg_clients}},
                 {.nic_id = 0x22, .groups = {sg_servers}},
                 {.nic_id = 0x33, .groups = {sg_clients, sg_servers}},
                 {.nic_id = appliance, .groups = {sg_appliance}}};
    for (const Nic& n : nics) {
        p.tracking.push_back({.nic_id = n.id,
                              .tcp_established = proto::default_tcp_established_timeout,
                              .udp_stream = udp_stream_seconds,
                              .udp = udp_seconds,
                              .max_flows = n.id == 0x22   ? server_flow_limit
                                           : n.id == 0x33 ? flooder_flow_limit
                                                          : 0});
    }
    auto bytes = proto::encode_security_policy(p);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_security_policy_signature(
        *bytes, signer().sign(proto::security_policy_signed_bytes(*bytes)));
    return *bytes;
}

struct PeerKey {
    net::Ipv6Address vtep;
    net::wg::Key key;
    bool edge{false};
};

auto peers_frame(std::uint64_t server, const net::Ipv6Address& self, std::vector<PeerKey> peers,
                 std::uint64_t version) -> std::optional<std::vector<std::byte>> {
    proto::TunnelPeers t{};
    t.server_id = server;
    t.key_id = key_id;
    t.vtep = self;
    t.peers_version = version;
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

// This role's credential, as the controller would sign it and helm forward
// it: valid from a minute ago for a day.
auto credential_frame(std::uint64_t server, const net::Ipv6Address& self, const net::wg::Key& key,
                      std::uint64_t serial) -> std::optional<std::vector<std::byte>> {
    const auto now =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
    proto::VtepCredential c{.key_id = key_id,
                            .server_id = server,
                            .cell_id = 0,
                            .modes = proto::tunnel_mode_bit(proto::TunnelMode::wireguard),
                            .slot = 0,
                            .key_epoch = 1,
                            .vtep = self,
                            .public_key = key,
                            .not_before = now - credential_backdate,
                            .not_after = now + credential_life,
                            .serial = serial,
                            .signature = {}};
    auto bytes = proto::encode_vtep_credential(c);
    if (!bytes) {
        return std::nullopt;
    }
    proto::set_credential_signature(*bytes, signer().sign(proto::credential_signed_bytes(*bytes)));
    return *bytes;
}

// The role wants at least one virtio function; this one is never driven.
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

// A TAP device as a VSwitch port: frames for the NIC are written to it,
// and frames the guest's stack sends are read from it.
class TapPort final : public net::RxPort {
public:
    TapPort(std::uint64_t id, int tap) : nic{id}, fd{tap} {}
    auto deliver(std::span<const std::byte> frame) -> net::RxResult override {
        if (::write(fd, frame.data(), frame.size()) < 0) {
            return net::RxResult::no_buffer;  // a full TAP queue, as a congested link
        }
        return net::RxResult::delivered;
    }
    std::uint64_t nic;
    int fd;
};

auto parse_mac(std::string_view s) -> std::optional<net::MacAddress> {
    if (s.size() != mac_text_size) {
        return std::nullopt;
    }
    net::MacAddress mac{};
    for (std::size_t i = 0; i < mac.size(); ++i) {
        std::uint8_t b = 0;
        const char* first = s.data() + (i * mac_stride);
        const auto [p, ec] = std::from_chars(first, first + 2, b, base_hex);
        if (ec != std::errc{} || p != first + 2 ||
            (i + 1 < mac.size() && s[(i * mac_stride) + 2] != ':')) {
            return std::nullopt;
        }
        mac[i] = std::byte{b};
    }
    return mac;
}

auto parse_ipv6(const std::string& s) -> std::optional<net::Ipv6Address> {
    net::Ipv6Address a{};
    if (::inet_pton(AF_INET6, s.c_str(), a.data()) != 1) {
        return std::nullopt;
    }
    return a;
}

// Opens the TAP device `name`, then sets its MAC and MTU.
auto open_tap(const std::string& name, const net::MacAddress& mac, std::uint32_t mtu)
    -> std::optional<int> {
    const int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return std::nullopt;
    }
    ifreq ifr{};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    name.copy(ifr.ifr_name, IFNAMSIZ - 1);
    const int sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    bool ok = sock >= 0 && ::ioctl(fd, TUNSETIFF, &ifr) == 0;
    if (ok && mtu == 0) {  // already configured
        ::close(sock);
        return fd;
    }
    if (ok) {
        ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
        std::memcpy(ifr.ifr_hwaddr.sa_data, mac.data(), mac.size());
        ok = ::ioctl(sock, SIOCSIFHWADDR, &ifr) == 0;
    }
    if (ok) {
        ifr.ifr_mtu = static_cast<int>(mtu);
        ok = ::ioctl(sock, SIOCSIFMTU, &ifr) == 0;
    }
    const int saved = errno;
    if (sock >= 0) {
        ::close(sock);
    }
    if (!ok) {
        ::close(fd);
        errno = saved;
        return std::nullopt;
    }
    return fd;
}

// Opens the configured TAP `name` in the named network namespace `netns`
// (it stays bound to the descriptor whatever namespace this process is
// in), then returns to this process's own namespace.
auto open_tap_in(const std::string& netns, const std::string& name) -> std::optional<int> {
    const int self = ::open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    const int other = ::open(("/run/netns/" + netns).c_str(), O_RDONLY | O_CLOEXEC);
    std::optional<int> fd;
    if (self >= 0 && other >= 0 && ::setns(other, CLONE_NEWNET) == 0) {
        fd = open_tap(name, {}, 0);
        const int saved = errno;
        if (::setns(self, CLONE_NEWNET) != 0) {
            std::println(stderr, "{}: cannot return to this namespace", log_name);
            std::abort();
        }
        errno = saved;
    }
    const int saved = errno;
    for (const int f : {self, other}) {
        if (f >= 0) {
            ::close(f);
        }
    }
    errno = saved;
    return fd;
}

// The frame store for --bulk-store: listening on `addr` in `netns` (the
// socket stays there whatever namespace this process is in), with
// certificates from a throwaway CA that also issues the role's.
struct BulkStore {
    ak::test::TestCa ca{"netns role CA"};
    std::unique_ptr<ak::harbor::FrameStore> store;
    ak::tls::Config role_tls;
    std::string addr;
};

auto start_store(const std::string& netns, const std::string& addr) -> std::unique_ptr<BulkStore> {
    auto out = std::make_unique<BulkStore>();
    const auto store_pem = out->ca.issue("frame-store", "IP:" + addr);
    const auto role_pem = out->ca.issue("oar-net", "IP:" + addr);
    out->addr = addr;
    out->role_tls = {.role = ak::tls::Role::client,
                     .ca_pem = out->ca.cert_pem(),
                     .cert_pem = role_pem.cert,
                     .key_pem = role_pem.key,
                     .peer_name = {}};
    const ak::tls::Config server{.role = ak::tls::Role::server,
                                 .ca_pem = out->ca.cert_pem(),
                                 .cert_pem = store_pem.cert,
                                 .key_pem = store_pem.key,
                                 .peer_name = {}};
    const int self = ::open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    const int other = ::open(("/run/netns/" + netns).c_str(), O_RDONLY | O_CLOEXEC);
    if (self >= 0 && other >= 0 && ::setns(other, CLONE_NEWNET) == 0) {
        auto s = ak::harbor::FrameStore::create(server, addr, 0);
        if (::setns(self, CLONE_NEWNET) != 0) {
            std::println(stderr, "{}: cannot return to this namespace", log_name);
            std::abort();
        }
        if (s) {
            out->store = std::move(*s);
        } else {
            std::println(stderr, "{}: frame store: {}", log_name, s.error());
        }
    }
    for (const int f : {self, other}) {
        if (f >= 0) {
            ::close(f);
        }
    }
    return out->store ? std::move(out) : nullptr;
}

auto notice_for(std::span<const std::byte> frame, std::uint64_t sequence) -> proto::FrameNotice {
    proto::FrameNotice n{.kind = proto::FrameKind::vpc_stream,
                         .vni_or_scope = vni,
                         .sequence_or_version = sequence,
                         .size = static_cast<std::uint32_t>(frame.size()),
                         .sha256 = {}};
    unsigned len = 0;
    static_cast<void>(EVP_Digest(frame.data(), frame.size(),
                                 reinterpret_cast<unsigned char*>(n.sha256.data()), &len,
                                 EVP_sha256(), nullptr));
    return n;
}

volatile std::sig_atomic_t stop = 0;

auto on_signal(int /*sig*/) -> void {
    stop = 1;
}

auto usage() -> int {
    std::println(stderr,
                 "usage: {} --role N --vtep1 ADDR --vtep2 ADDR [--vtep3 ADDR] "
                 "[--edge1 ADDR --edge2 ADDR] [--control FIFO] "
                 "[--security on] [--tap NAME=NIC_ID,MAC[@NETNS] ...]",
                 log_name);
    return exit_usage;
}

auto print_counters(const net::SwitchCounters& c) -> void {
    // Enough to tell a routing failure from a delivery one, and the
    // gateway paths' drops.
    const std::array<std::pair<std::string_view, std::uint64_t>, 42> named{{
        {"tx_frames", c.tx_frames},
        {"storage_tx", c.storage_tx},
        {"storage_rx", c.storage_rx},
        {"storage_drop_denied", c.storage_drop_denied},
        {"storage_inject_refused", c.storage_inject_refused},
        {"tx_local", c.tx_local},
        {"tx_remote", c.tx_remote},
        {"tx_routed", c.tx_routed},
        {"tx_drop_no_route", c.tx_drop_no_route},
        {"tx_drop_no_neighbor", c.tx_drop_no_neighbor},
        {"tx_drop_ttl", c.tx_drop_ttl},
        {"tx_drop_cross_subnet", c.tx_drop_cross_subnet},
        {"tx_drop_arp_other_subnet", c.tx_drop_arp_other_subnet},
        {"tx_drop_ip_spoofed", c.tx_drop_ip_spoofed},
        {"tx_drop_ip_dst", c.tx_drop_ip_dst},
        {"tx_drop_security", c.tx_drop_security},
        {"dhcp4_replies", c.dhcp4_replies},
        {"dhcp6_replies", c.dhcp6_replies},
        {"rx_frames", c.rx_frames},
        {"rx_drop_route_mismatch", c.rx_drop_route_mismatch},
        {"rx_drop_cross_subnet", c.rx_drop_cross_subnet},
        {"rx_drop_ip_dst", c.rx_drop_ip_dst},
        {"rx_drop_security", c.rx_drop_security},
        {"rx_delivered", c.rx_delivered},
        {"deliver_failed", c.deliver_failed},
        {"tx_gateway", c.tx_gateway},
        {"tx_drop_no_edge", c.tx_drop_no_edge},
        {"tx_drop_eigw_flow", c.tx_drop_eigw_flow},
        {"tx_nat", c.tx_nat},
        {"tx_drop_no_igw", c.tx_drop_no_igw},
        {"tx_drop_nat_ports", c.tx_drop_nat_ports},
        {"tx_drop_nat_protocol", c.tx_drop_nat_protocol},
        {"tx_drop_nat_flow", c.tx_drop_nat_flow},
        {"rx_gateway", c.rx_gateway},
        {"rx_drop_not_edge", c.rx_drop_not_edge},
        {"rx_drop_edge_gateway", c.rx_drop_edge_gateway},
        {"rx_drop_edge_src_inside", c.rx_drop_edge_src_inside},
        {"rx_drop_edge_dst", c.rx_drop_edge_dst},
        {"rx_drop_edge_no_route", c.rx_drop_edge_no_route},
        {"rx_drop_eigw_unsolicited", c.rx_drop_eigw_unsolicited},
        {"rx_nat", c.rx_nat},
        {"rx_drop_nat_no_flow", c.rx_drop_nat_no_flow},
    }};
    for (const auto& [name, value] : named) {
        if (value != 0) {
            std::println(stderr, "{}: {} {}", log_name, name, value);
        }
    }
}

// A NIC's security meter, one line per non-zero field: "meter NIC NAME N".
auto print_meter(std::uint64_t nic, const net::security::SecurityMeter& m) -> void {
    const std::array<std::pair<std::string_view, std::uint64_t>, 10> named{{
        {"allowed_out", m.allowed_out},
        {"allowed_in", m.allowed_in},
        {"drop_out_rule", m.drop_out_rule},
        {"drop_in_rule", m.drop_in_rule},
        {"drop_no_group", m.drop_no_group},
        {"drop_fragment", m.drop_fragment},
        {"drop_flow_limit", m.drop_flow_limit},
        {"drop_flow_budget", m.drop_flow_budget},
        {"flows_evicted", m.flows_evicted},
        {"flows_in_use", m.flows_in_use},
    }};
    for (const auto& [name, value] : named) {
        if (value != 0) {
            std::println(stderr, "{}: meter {:#x} {} {}", log_name, nic, name, value);
        }
    }
}

struct Options {
    int role{0};
    bool security{false};
    std::optional<net::Ipv6Address> vtep1;
    std::optional<net::Ipv6Address> vtep2;
    std::optional<net::Ipv6Address> vtep3;
    std::optional<net::Ipv6Address> edge1;
    std::optional<net::Ipv6Address> edge2;
    std::string control;
    std::string store_netns;  // --bulk-store NETNS@ADDR
    std::string store_addr;
    struct Tap {
        std::string name;
        std::uint64_t nic{0};
        net::MacAddress mac{};
        std::string netns;  // empty: this process's namespace
    };
    std::vector<Tap> taps;
    std::vector<std::pair<net::GuestPortSpec, std::uint64_t>> guest_ports;
    std::string storage_target;  // a named namespace
    std::vector<std::pair<std::uint64_t, net::StorageAccess>> storage_access;
};

auto parse(int argc, char** argv) -> std::optional<Options> {
    Options o;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string_view arg{argv[i]};
        const std::string value{argv[i + 1]};
        if (arg == "--role") {
            o.role = value == "1" ? 1 : value == "2" ? 2 : value == "3" ? 3 : 0;
        } else if (arg == "--vtep1") {
            o.vtep1 = parse_ipv6(value);
        } else if (arg == "--vtep2") {
            o.vtep2 = parse_ipv6(value);
        } else if (arg == "--vtep3") {
            o.vtep3 = parse_ipv6(value);
            if (!o.vtep3) {
                return std::nullopt;
            }
        } else if (arg == "--edge1" || arg == "--edge2") {
            (arg == "--edge1" ? o.edge1 : o.edge2) = parse_ipv6(value);
            if (!(arg == "--edge1" ? o.edge1 : o.edge2)) {
                return std::nullopt;
            }
        } else if (arg == "--control") {
            o.control = value;
        } else if (arg == "--bulk-store") {
            const auto at = value.find('@');
            if (at == std::string::npos || at == 0 || value.find('/') != std::string::npos ||
                !parse_ipv6(value.substr(at + 1))) {
                return std::nullopt;
            }
            o.store_netns = value.substr(0, at);
            o.store_addr = value.substr(at + 1);
        } else if (arg == "--security") {
            if (value != "on") {
                return std::nullopt;
            }
            o.security = true;
        } else if (arg == "--guest-port") {
            const auto eq = value.rfind('=');
            if (eq == std::string::npos) {
                return std::nullopt;
            }
            auto spec = net::parse_guest_port_spec(std::string_view{value}.substr(0, eq));
            const std::string id = value.substr(eq + 1);
            char* end = nullptr;
            const auto nic = std::strtoull(id.c_str(), &end, 0);
            if (!spec || spec->kind != net::GuestNicKind::veth || end == id.c_str() ||
                *end != '\0') {
                return std::nullopt;
            }
            o.guest_ports.emplace_back(std::move(*spec), nic);
        } else if (arg == "--storage-target") {
            if (value.empty() || value.find('/') != std::string::npos) {
                return std::nullopt;
            }
            o.storage_target = value;
        } else if (arg == "--storage-access") {
            const auto eq = value.find('=');
            if (eq == std::string::npos) {
                return std::nullopt;
            }
            const std::string id = value.substr(0, eq);
            const std::string_view ports = std::string_view{value}.substr(eq + 1);
            char* end = nullptr;
            const auto nic = std::strtoull(id.c_str(), &end, 0);
            net::StorageAccess a{.iscsi = ports == "iscsi" || ports == "both",
                                 .nvme_tcp = ports == "nvme-tcp" || ports == "both"};
            if (end == id.c_str() || *end != '\0' || !a.any()) {
                return std::nullopt;
            }
            o.storage_access.emplace_back(nic, a);
        } else if (arg == "--tap") {
            const auto eq = value.find('=');
            const auto comma = value.find(',');
            if (eq == std::string::npos || comma == std::string::npos || comma < eq) {
                return std::nullopt;
            }
            Options::Tap t{.name = value.substr(0, eq), .nic = 0, .mac = {}, .netns = {}};
            const std::string id = value.substr(eq + 1, comma - eq - 1);
            char* end = nullptr;
            t.nic = std::strtoull(id.c_str(), &end, 0);
            std::string_view mac_text = std::string_view{value}.substr(comma + 1);
            if (const auto at = mac_text.find('@'); at != std::string_view::npos) {
                t.netns = std::string{mac_text.substr(at + 1)};
                mac_text = mac_text.substr(0, at);
                if (t.netns.empty() || t.netns.find('/') != std::string::npos) {
                    return std::nullopt;
                }
            }
            const auto mac = parse_mac(mac_text);
            if (end == id.c_str() || *end != '\0' || !mac) {
                return std::nullopt;
            }
            t.mac = *mac;
            o.taps.push_back(t);
        } else {
            return std::nullopt;
        }
    }
    if (argc % 2 == 0 || o.role == 0 || !o.vtep1 || !o.vtep2 || (o.role == 3 && !o.vtep3) ||
        o.edge1.has_value() != o.edge2.has_value() || (o.edge1 && (o.security || o.role == 3))) {
        return std::nullopt;
    }
    return o;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const auto opts = parse(argc, argv);
    if (!opts) {
        return usage();
    }
    const std::uint64_t server = server_base + static_cast<std::uint64_t>(opts->role);
    public_ipv6 = opts->edge1.has_value();
    std::vector<net::Ipv6Address> vteps{*opts->vtep1, *opts->vtep2};
    if (opts->vtep3) {
        vteps.push_back(*opts->vtep3);
    }
    const net::Ipv6Address self = vteps.at(static_cast<std::size_t>(opts->role - 1));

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
    IdleTransport idle;
    std::vector<net::NetTransport*> transports{&idle};
    ak::helm::SpawnRunner runner;
    std::vector<std::unique_ptr<net::GuestPort>> guest_ports;
    std::vector<net::GuestPort*> raw_ports;
    for (const auto& [spec, nic] : opts->guest_ports) {
        const auto* n = std::ranges::find(nics, nic, &Nic::id);
        if (n == nics.end() || n->role != opts->role) {
            std::println(stderr, "{}: {} is not one of role {}'s NICs", log_name, nic, opts->role);
            return exit_usage;
        }
        auto p = net::open_guest_port(spec, net::edge::EdgeIo::automatic,
                                      static_cast<std::uint16_t>(plan->guest_mtu), runner);
        if (!p) {
            std::println(stderr, "{}: guest port {}: {}", log_name, spec.representor, p.error());
            return EXIT_FAILURE;
        }
        std::println(stderr, "{}: guest port {}", log_name, p->description);
        guest_ports.push_back(std::move(p->port));
        raw_ports.push_back(guest_ports.back().get());
    }
    // Before any thread: the TUN is made from inside the target namespace.
    int storage_tun = -1;
    if (!opts->storage_target.empty()) {
        auto tun = net::open_storage_tun("/run/netns/" + opts->storage_target);
        if (!tun) {
            std::println(stderr, "{}: storage target: {}", log_name, tun.error());
            return EXIT_FAILURE;
        }
        storage_tun = tun->fd;
    }
    auto role = net::NetRole::create(
        {.vtep = self,
         .server_id = server,
         .mtu = *plan,
         .queue_size = net::NetParams{}.queue_size,
         .tx_budget = net::NetParams{}.tx_budget,
         .vtep_config = {},
         .tunnel = net::TunnelConfig{},
         .mtu_grace = {},
         .clock = {},
         .metadata = std::nullopt,
         .storage_tun_fd = storage_tun,
         .flows = {}},
        transports,
        [shared](std::span<const std::byte> msg, std::span<const std::byte, 64> sig,
                 std::uint16_t id) { return shared->verify(msg, sig, id).has_value(); },
        **udp, nullptr, raw_ports);
    if (!role) {
        std::println(stderr, "{}: {}", log_name, role.error());
        return EXIT_FAILURE;
    }

    // helm's part: this VTEP's key, then the controller's frames.
    const auto own_key = private_key(opts->role);
    std::vector<PeerKey> peer_keys;
    for (std::size_t i = 0; i < vteps.size(); ++i) {
        const int r = static_cast<int>(i) + 1;
        if (r == opts->role) {
            continue;
        }
        if (const auto pub = net::wg::public_key(private_key(r)); pub) {
            peer_keys.push_back({.vtep = vteps[i], .key = *pub});
        }
    }
    std::size_t expected_peers = vteps.size() - 1;
    if (opts->edge1) {
        for (const int e : {0, 1}) {
            if (const auto pub = net::wg::public_key(private_key(first_edge_role + e)); pub) {
                peer_keys.push_back(
                    {.vtep = e == 0 ? *opts->edge1 : *opts->edge2, .key = *pub, .edge = true});
            }
        }
        expected_peers += 2;
    }
    std::uint64_t peers_version = 1;
    const auto peers = peer_keys.size() == expected_peers
                           ? peers_frame(server, self, peer_keys, peers_version)
                           : std::nullopt;
    const auto map = map_frame(server, vteps, opts->security);
    const auto vpc = vpc_frame(server, opts->security, opts->edge1 ? opts->role : 0);
    const auto security = opts->security ? security_frame(server) : std::nullopt;
    const auto own_public = net::wg::public_key(own_key);
    const auto credential =
        own_public ? credential_frame(server, self, *own_public, server) : std::nullopt;
    if (!peers || !map || !vpc || !credential || (opts->security && !security)) {
        std::println(stderr, "{}: building the controller's frames failed", log_name);
        return EXIT_FAILURE;
    }
    if ((*role)->set_tunnel_key({.private_key = own_key}) != Status::ok ||
        (*role)->tunnel_peers(*peers) != Status::ok || (*role)->map_update(*map) != Status::ok ||
        (*role)->vpc_config(*vpc) != Status::ok ||
        (security && (*role)->security_policy(*security) != Status::ok)) {
        std::println(stderr, "{}: the role refused a frame", log_name);
        return EXIT_FAILURE;
    }

    std::vector<std::unique_ptr<TapPort>> taps;
    for (const auto& t : opts->taps) {
        const auto* n = std::ranges::find(nics, t.nic, &Nic::id);
        if (n == nics.end() || n->role != opts->role || t.mac != mac_of(t.nic)) {
            std::println(stderr, "{}: {} is not one of role {}'s NICs with that MAC", log_name,
                         t.name, opts->role);
            return exit_usage;
        }
        const auto fd = t.netns.empty() ? open_tap(t.name, t.mac, plan->guest_mtu)
                                        : open_tap_in(t.netns, t.name);
        if (!fd) {
            std::println(stderr, "{}: TAP {}: {}", log_name, t.name, std::strerror(errno));
            return EXIT_FAILURE;
        }
        taps.push_back(std::make_unique<TapPort>(t.nic, *fd));
        auto a = (*role)->vswitch().attach(net::geneve::NicId{t.nic}, *taps.back(),
                                           static_cast<std::uint16_t>(plan->guest_mtu));
        if (!a) {
            std::println(stderr, "{}: attach {} failed", log_name, t.name);
            return EXIT_FAILURE;
        }
    }

    // helm's prepare_function for each guest port: function 1 on.
    for (std::size_t i = 0; i < opts->guest_ports.size(); ++i) {
        const auto nic = opts->guest_ports[i].second;
        const auto fn = static_cast<ak::helm::oar::FunctionNumber>(transports.size() + i);
        const auto st = (*role)->prepare_function(
            {.fn = fn,
             .type = ak::helm::FunctionType::nic_vf,
             .vm_id = 1,
             .config = ak::helm::oar::NicConfig{.nic_id = nic, .vni = vni, .mac = mac_of(nic)}});
        if (st != Status::ok) {
            std::println(stderr, "{}: prepare_function {} for NIC {:#x} refused", log_name, fn,
                         nic);
            return EXIT_FAILURE;
        }
        for (const auto& [n, access] : opts->storage_access) {
            if (n == nic && !(*role)->set_storage_access(fn, access)) {
                std::println(stderr, "{}: storage access for NIC {:#x} refused", log_name, nic);
                return EXIT_FAILURE;
            }
        }
    }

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
    std::string pending;
    std::uint64_t frame_version = 1;
    std::uint64_t stream_sequence = 0;
    // The controller's side of the stream past its last snapshot: every
    // delta it made, by sequence, for resend.
    std::map<std::uint64_t, std::vector<std::byte>> deltas;
    std::uint32_t next_fake_nic = 1;
    std::unique_ptr<BulkStore> bulk;
    if (!opts->store_netns.empty()) {
        bulk = start_store(opts->store_netns, opts->store_addr);
        if (!bulk) {
            return EXIT_FAILURE;
        }
    }
    constexpr std::uint64_t stream_step = 10;
    const auto command = [&](std::string_view line) {
        const auto space = line.find(' ');
        const auto verb = line.substr(0, space);
        const auto id =
            space == std::string_view::npos ? std::string_view{} : line.substr(space + 1);
        if (verb == "credential" || verb == "certified" || verb == "lists") {
            if (verb != "lists" && (*role)->vtep_credential(*credential) != Status::ok) {
                std::println("refused {}", id);
                return;
            }
            if (verb == "credential") {
                std::println("done {}", id);
                return;
            }
            const auto frame =
                peers_frame(server, self, verb == "lists" ? peer_keys : std::vector<PeerKey>{},
                            ++peers_version);
            if (!frame || (*role)->tunnel_peers(*frame) != Status::ok) {
                std::println("refused {}", id);
                return;
            }
            std::println("done {}", id);
        } else if (verb == "status") {
            std::size_t certified = 0;
            std::size_t listed = 0;
            std::size_t sessions = 0;
            for (const auto& p : (*role)->tunnel()->peers()) {
                ++(p.certified ? certified : listed);
                sessions += p.session ? 1 : 0;
            }
            std::println("status {} certified={} list={} sessions={}", id, certified, listed,
                         sessions);
        } else if (verb == "stream") {
            const auto frame = opts->security || opts->edge1
                                   ? std::nullopt
                                   : stream_frame(vteps, stream_sequence += stream_step);
            if (!frame || (*role)->vpc_stream(*frame) != Status::ok ||
                (*role)->mappings().snapshot()->stream(vni) == nullptr) {
                std::println("refused {}", id);
                return;
            }
            deltas.clear();
            std::println("done {}", id);
        } else if (verb == "frames") {
            ++frame_version;
            const auto m = map_frame(server, vteps, opts->security, frame_version);
            const auto v =
                vpc_frame(server, opts->security, opts->edge1 ? opts->role : 0, frame_version);
            if (!m || !v || (*role)->map_update(*m) != Status::ok ||
                (*role)->vpc_config(*v) != Status::ok) {
                std::println("refused {}", id);
                return;
            }
            std::println("done {}", id);
        } else if (bulk && verb == "bulk-on") {
            net::BulkFetchConfig c;
            c.endpoints = {{.host = bulk->addr, .port = bulk->store->port()}};
            c.fallback_after = 2;
            c.attempt_timeout = std::chrono::seconds{2};
            c.backoff_initial = std::chrono::milliseconds{50};
            c.backoff_max = std::chrono::milliseconds{200};
            c.probe_interval = std::chrono::seconds{2};
            c.verify = [](proto::FrameKind kind, std::span<const std::byte> f) {
                return kind == proto::FrameKind::vpc_stream &&
                       proto::decode_vpc_stream(f).has_value();
            };
            (*role)->set_bulk_tls(bulk->role_tls);
            (*role)->set_bulk_channel(std::move(c));
            std::println("{} {}", (*role)->bulk_up() ? "done" : "refused", id);
        } else if (bulk && verb == "send") {
            // "send SIZE ID": the argument first, the ID last.
            const auto words = id.find(' ');
            const auto size = id.substr(0, words);
            const auto tag =
                words == std::string_view::npos ? std::string_view{} : id.substr(words + 1);
            const std::uint32_t count = size == "big" ? 500 : 10;
            const std::uint64_t seq =
                deltas.empty() ? stream_sequence + 1 : deltas.rbegin()->first + 1;
            auto frame = stream_delta(vteps, seq, next_fake_nic, count);
            if (stream_sequence == 0 || (size != "big" && size != "small") || !frame) {
                std::println("refused {}", tag);
                return;
            }
            next_fake_nic += count;
            deltas.emplace(seq, *frame);
            if (frame->size() > proto::max_inline_frame_size && (*role)->bulk_up()) {
                const auto n = notice_for(*frame, seq);
                static_cast<void>(bulk->store->put(*frame));
                const auto ok = (*role)->frame_notice(proto::encode_frame_notice(n).value());
                std::println("{} {} notice", ok == Status::ok ? "sent" : "refused", tag);
                return;
            }
            std::println("{} {} inline",
                         (*role)->vpc_stream(*frame) == Status::ok ? "sent" : "refused", tag);
        } else if (bulk && verb == "resend") {
            const auto state = (*role)->streams().state(vni);
            const std::uint64_t have = state != nullptr ? state->sequence() : 0;
            std::size_t sent = 0;
            for (auto it = deltas.upper_bound(have); it != deltas.end(); ++it) {
                if ((*role)->vpc_stream(it->second) == Status::ok) {
                    ++sent;
                }
            }
            std::println("resent {} {}", id, sent);
        } else if (bulk && verb == "fault") {
            // "fault N ID".
            const auto words = id.find(' ');
            const auto text = id.substr(0, words);
            const auto tag =
                words == std::string_view::npos ? std::string_view{} : id.substr(words + 1);
            std::size_t n = 0;
            if (std::from_chars(text.data(), text.data() + text.size(), n).ec != std::errc{}) {
                std::println("refused {}", tag);
                return;
            }
            bulk->store->set_fault(
                {.cut_after = 1000, .corrupt = false, .status = 0, .drop = false}, n);
            std::println("done {}", tag);
        } else if (bulk && verb == "bulk") {
            const auto state = (*role)->streams().state(vni);
            const auto& c = (*role)->counters();
            std::println(
                "bulk {} up={} seq={} pending={} fetched={} fallbacks={} superseded={} "
                "probes={}",
                id, (*role)->bulk_up() ? 1 : 0, state != nullptr ? state->sequence() : 0,
                (*role)->pending_notices().size(), c.bulk_fetched, c.bulk_fallbacks,
                c.notices_superseded, c.bulk_probes);
        } else if (verb == "group") {
            // group ID GROUP VERSION ADDR...: the server's EdgeGroup.
            std::vector<std::string> words;
            for (const auto w : std::views::split(id, ' ')) {
                words.emplace_back(w.begin(), w.end());
            }
            std::vector<proto::VtepAddress> roles;
            for (std::size_t i = 3; i < words.size(); ++i) {
                if (const auto a = parse_ipv6(words[i]); a) {
                    roles.push_back(*a);
                }
            }
            const auto frame =
                words.size() < 3
                    ? std::nullopt
                    : ak::test::edge_group::signed_frame(
                          signer(), key_id, static_cast<std::uint32_t>(std::stoul(words[1])),
                          std::stoull(words[2]), 0, std::move(roles));
            if (!frame || (*role)->edge_group(*frame) != Status::ok) {
                std::println("refused {}", words.empty() ? "" : words[0]);
                return;
            }
            std::println("done {}", words[0]);
        } else if (verb == "mode") {
            std::println(
                "mode {} {}", id,
                (*role)->mappings().snapshot()->stream(vni) != nullptr ? "stream" : "frames");
        } else {
            std::println("unknown {}", line);
        }
    };

    (void)std::signal(SIGTERM, on_signal);
    (void)std::signal(SIGINT, on_signal);
    std::println("ready {}", plan->guest_mtu);
    (void)std::fflush(stdout);

    std::vector<std::byte> datagram(udp_buffer_size);
    std::vector<std::byte> frame(udp_buffer_size);
    auto next_tick = net::VtepClock::now();
    bool more = false;
    while (stop == 0) {
        std::vector<pollfd> fds;
        fds.push_back({.fd = (*udp)->poll_fd(), .events = POLLIN, .revents = 0});
        for (const auto& t : taps) {
            fds.push_back({.fd = t->fd, .events = POLLIN, .revents = 0});
        }
        (*role)->guest_poll_fds(fds);
        (*role)->metadata_poll_fds(fds);  // the storage target's TUN
        (*role)->bulk_poll_fds(fds);      // after the TAPs, before the control FIFO
        if (control >= 0) {
            fds.push_back({.fd = control, .events = POLLIN, .revents = 0});
        }
        const auto wait =
            std::chrono::ceil<std::chrono::milliseconds>(next_tick - net::VtepClock::now());
        const int timeout = more ? 0 : static_cast<int>(std::max<std::int64_t>(0, wait.count()));
        if (::poll(fds.data(), fds.size(), timeout) < 0 && errno != EINTR) {
            std::println(stderr, "{}: poll: {}", log_name, std::strerror(errno));
            return EXIT_FAILURE;
        }
        const auto now = net::VtepClock::now();
        bool busy = false;
        if ((fds[0].revents & POLLIN) != 0) {
            busy = (*role)->pump(**udp, datagram, udp_budget, now) == udp_budget;
        }
        for (std::size_t i = 0; i < taps.size(); ++i) {
            if ((fds[i + 1].revents & POLLIN) == 0) {
                continue;
            }
            for (std::size_t n = 0; n < tap_budget; ++n) {
                const auto got = ::read(taps[i]->fd, frame.data(), frame.size());
                if (got <= 0) {
                    break;
                }
                (*role)->vswitch().transmit(
                    {.source = net::geneve::NicId{taps[i]->nic},
                     .frame = std::span{frame}.first(static_cast<std::size_t>(got))});
            }
        }
        if (control >= 0 && (fds.back().revents & POLLIN) != 0) {
            std::array<char, 256> buf{};
            const auto got = ::read(control, buf.data(), buf.size());
            if (got > 0) {
                pending.append(buf.data(), static_cast<std::size_t>(got));
            }
            for (auto nl = pending.find('\n'); nl != std::string::npos; nl = pending.find('\n')) {
                command(std::string_view{pending}.substr(0, nl));
                pending.erase(0, nl + 1);
            }
            (void)std::fflush(stdout);
            next_tick = now;  // run the timers after a change of peers
        }
        if (now >= next_tick) {
            next_tick = (*role)->tick(now);
        }
        more = (*role)->poll() || busy;
    }
    print_counters((*role)->vswitch().counters());
    const auto& tc = (*role)->tunnel()->counters();
    std::println(stderr, "{}: credentials_tx {} credentials_verified {} certified_peers_added {}",
                 log_name, tc.credentials_tx, tc.credentials_verified, tc.certified_peers_added);
    for (std::size_t i = 0; i < net::tunnel_drop_count; ++i) {
        if (tc.rx_drop.at(i) != 0) {
            std::println(stderr, "{}: tunnel drop {} {}", log_name,
                         net::to_string(static_cast<net::TunnelDrop>(i)), tc.rx_drop.at(i));
        }
    }
    if (control >= 0) {
        ::close(control);
    }
    for (const auto& t : taps) {
        if (const auto m = (*role)->vswitch().security_meter(net::geneve::NicId{t->nic})) {
            print_meter(t->nic, *m);
        }
    }
    if (auto* tap = (*role)->storage_tap(); tap != nullptr) {
        const auto& c = tap->counters();
        std::println(stderr,
                     "{}: storage tap to_kernel {} to_guest {} dropped_out {} dropped_in {}",
                     log_name, c.to_kernel, c.to_guest, c.dropped_out, c.dropped_in);
    }
    for (std::size_t i = 0; i < guest_ports.size(); ++i) {
        const auto& c = guest_ports[i]->counters();
        std::println(stderr, "{}: guest port {} rx {} rx_unattached {} tx {} tx_queue_full {}",
                     log_name, i, c.rx_frames, c.rx_unattached, c.tx_frames, c.tx_queue_full);
    }
    for (const auto& t : taps) {
        ::close(t->fd);
    }
    return EXIT_SUCCESS;
}
