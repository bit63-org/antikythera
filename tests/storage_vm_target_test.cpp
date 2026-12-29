// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ Requirement 14.3 (task 17): on a kvm host
// the storage VM serves the storage target, and oar-net carries guests'
// packets to its VLAN port and back, answering its neighbor lookups for
// the guests' aliases.

#define BOOST_TEST_MODULE storage_vm_target_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "common/wire.hpp"
#include "metadata_packets.hpp"
#include "oar/net/control_port.hpp"
#include "oar/net/neighbor.hpp"
#include "oar/net/storage_vm_target.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace nb = ak::oar::net::neighbor;
namespace pk = ak::test::metadata;
using ak::test::unit_timeout_seconds;

namespace {

constexpr net::geneve::NicId nic_a{0x6001};
constexpr std::size_t eth = 14;
constexpr std::uint16_t iscsi = 3260;
constexpr std::uint16_t nvme = 4420;
constexpr std::uint16_t guest_port = 40000;

const net::MacAddress base{std::byte{0x02}, std::byte{1}, std::byte{2},
                           std::byte{3},    std::byte{4}, std::byte{5}};
const net::MacAddress gateway = net::storage_gateway_mac(base);
const net::MacAddress vm_mac{std::byte{0x06}, std::byte{1}, std::byte{2},
                             std::byte{3},    std::byte{4}, std::byte{5}};
const pk::Ipv4 guest4{std::byte{10}, std::byte{0}, std::byte{0}, std::byte{5}};

auto guest6() -> pk::Ipv6 {
    pk::Ipv6 a{};
    a[0] = std::byte{0xfd};
    a[15] = std::byte{0x05};
    return a;
}

class Recorder final : public net::RxPort {
public:
    auto deliver(std::span<const std::byte> frame) -> net::RxResult override {
        if (!ready) {
            return net::RxResult::not_ready;
        }
        frames.emplace_back(frame.begin(), frame.end());
        return net::RxResult::delivered;
    }
    bool ready{true};
    std::vector<std::vector<std::byte>> frames;
};

struct Injected {
    net::geneve::NicId nic{};
    std::vector<std::byte> packet;
};

struct Fixture {
    net::AliasTable aliases;
    std::vector<Injected> injected;
    bool accept{true};
    Recorder vm;
    net::StorageVmTarget target{gateway, vm_mac, aliases,
                                [this](net::geneve::NicId nic, std::span<const std::byte> p) {
                                    injected.push_back({nic, {p.begin(), p.end()}});
                                    return accept;
                                }};
    Fixture() { target.attach(vm); }
};

auto mac_at(std::span<const std::byte> f, std::size_t at) -> net::MacAddress {
    net::MacAddress m{};
    std::copy_n(f.begin() + static_cast<std::ptrdiff_t>(at), m.size(), m.begin());
    return m;
}

template<std::size_t N>
auto bytes_at(std::span<const std::byte> f, std::size_t at) -> std::array<std::byte, N> {
    std::array<std::byte, N> a{};
    std::copy_n(f.begin() + static_cast<std::ptrdiff_t>(at), N, a.begin());
    return a;
}

auto frame_from_vm(const net::MacAddress& dst, std::span<const std::byte> ip, std::uint16_t type)
    -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.bytes(dst);
    w.bytes(vm_mac);
    w.be16(type);
    w.bytes(ip);
    return out;
}

auto arp_request(const nb::Ipv4Address& sender, const nb::Ipv4Address& target)
    -> std::vector<std::byte> {
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    net::MacAddress all{};
    all.fill(std::byte{0xff});
    w.bytes(all);
    w.bytes(vm_mac);
    w.be16(nb::ethertype_arp);
    w.be16(1);
    w.be16(nb::ethertype_ipv4);
    w.u8(6);
    w.u8(4);
    w.be16(nb::arp_op_request);
    w.bytes(vm_mac);
    w.bytes(sender);
    w.bytes(net::MacAddress{});
    w.bytes(target);
    return out;
}

auto solicitation(const net::Ipv6Address& source, const net::Ipv6Address& target)
    -> std::vector<std::byte> {
    std::vector<std::byte> message;
    ak::wire::Writer m{message};
    m.u8(nb::icmpv6_neighbor_solicitation);
    m.u8(0);
    m.be16(0);
    m.be32(0);
    m.bytes(target);
    m.u8(1);  // source link-layer address
    m.u8(1);
    m.bytes(vm_mac);
    net::Ipv6Address dst{};
    dst[0] = std::byte{0xff};
    dst[1] = std::byte{0x02};
    dst[11] = std::byte{0x01};
    dst[12] = std::byte{0xff};
    std::copy_n(target.begin() + 13, 3, dst.begin() + 13);
    const std::uint16_t sum = nb::icmpv6_checksum(source, dst, message);
    message[2] = static_cast<std::byte>(sum >> CHAR_BIT);
    message[3] = static_cast<std::byte>(sum & UINT8_MAX);
    std::vector<std::byte> out;
    ak::wire::Writer w{out};
    w.bytes(net::MacAddress{std::byte{0x33}, std::byte{0x33}, std::byte{0xff}, dst[13], dst[14],
                            dst[15]});
    w.bytes(vm_mac);
    w.be16(nb::ethertype_ipv6);
    w.be32(0x6000'0000);
    w.be16(static_cast<std::uint16_t>(message.size()));
    w.u8(nb::ipproto_icmpv6);
    w.u8(nb::nd_hop_limit);
    w.bytes(source);
    w.bytes(dst);
    w.bytes(message);
    return out;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(storage_vm_target, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_FIXTURE_TEST_CASE(ipv4_reaches_the_storage_vm_and_comes_back, Fixture) {
    target.deliver(nic_a, pk::tcp4(guest4, net::storage_target_ipv4, guest_port, iscsi));
    BOOST_REQUIRE_EQUAL(vm.frames.size(), 1U);
    const auto& f = vm.frames[0];
    BOOST_TEST((mac_at(f, 0) == vm_mac));
    BOOST_TEST((mac_at(f, 6) == gateway));
    BOOST_TEST(pk::get16(f, 12) == nb::ethertype_ipv4);
    const auto ip = std::span{f}.subspan(eth);
    BOOST_TEST(pk::checksums_ok(ip));
    const auto alias = bytes_at<4>(ip, 12);
    BOOST_TEST(std::to_integer<unsigned>(alias[0]) == 100U);
    BOOST_TEST((std::to_integer<unsigned>(alias[1]) & 0xC0U) == 64U);
    BOOST_TEST((bytes_at<4>(ip, 16) == net::storage_target_ipv4));

    // The storage VM resolves the alias, and the gateway answers for it.
    BOOST_TEST(target.from_storage_vm(arp_request(net::storage_target_ipv4, alias)));
    BOOST_REQUIRE_EQUAL(vm.frames.size(), 2U);
    const auto reply = nb::parse_arp(vm.frames[1]);
    BOOST_REQUIRE(reply.has_value());
    BOOST_TEST(reply->op == nb::arp_op_reply);
    BOOST_TEST((reply->sender_mac == gateway));
    BOOST_TEST((reply->sender_ip == alias));
    BOOST_TEST(target.counters().neighbor_answers == 1U);

    // Its answer goes back to the guest that asked, from the target.
    const auto back = pk::tcp4(net::storage_target_ipv4, alias, iscsi, guest_port, pk::tcp_syn);
    BOOST_TEST(target.from_storage_vm(frame_from_vm(gateway, back, nb::ethertype_ipv4)));
    BOOST_REQUIRE_EQUAL(injected.size(), 1U);
    BOOST_TEST(injected[0].nic.value == nic_a.value);
    BOOST_TEST((bytes_at<4>(injected[0].packet, 16) == guest4));
    BOOST_TEST(pk::checksums_ok(injected[0].packet));
    BOOST_TEST(target.counters().to_guest == 1U);
}

BOOST_FIXTURE_TEST_CASE(ipv6_and_neighbor_solicitations, Fixture) {
    target.deliver(nic_a, pk::tcp6(guest6(), net::storage_target_ipv6, guest_port, nvme));
    BOOST_REQUIRE_EQUAL(vm.frames.size(), 1U);
    const auto ip = std::span{vm.frames[0]}.subspan(eth);
    BOOST_TEST(pk::get16(vm.frames[0], 12) == nb::ethertype_ipv6);
    const auto alias = bytes_at<16>(ip, 8);
    BOOST_TEST(
        (std::equal(net::alias6_prefix.begin(), net::alias6_prefix.begin() + 12, alias.begin())));

    BOOST_TEST(target.from_storage_vm(solicitation(net::storage_target_ipv6, alias)));
    BOOST_REQUIRE_EQUAL(vm.frames.size(), 2U);
    const auto& na = vm.frames[1];
    BOOST_TEST((mac_at(na, 6) == gateway));
    BOOST_TEST(std::to_integer<unsigned>(na[eth + nb::ipv6_header_size]) ==
               nb::icmpv6_neighbor_advertisement);

    const auto back = pk::tcp6(net::storage_target_ipv6, alias, nvme, guest_port);
    BOOST_TEST(target.from_storage_vm(frame_from_vm(gateway, back, nb::ethertype_ipv6)));
    BOOST_REQUIRE_EQUAL(injected.size(), 1U);
    BOOST_TEST((bytes_at<16>(injected[0].packet, 24) == guest6()));
}

BOOST_FIXTURE_TEST_CASE(the_storage_vm_s_own_traffic_goes_on, Fixture) {
    // ARP for an address outside the alias prefix, and frames to another
    // MAC, are the uplink's.
    const nb::Ipv4Address other{std::byte{10}, std::byte{9}, std::byte{0}, std::byte{1}};
    BOOST_TEST(!target.from_storage_vm(arp_request(net::storage_target_ipv4, other)));
    net::Ipv6Address other6{};
    other6[0] = std::byte{0xfd};
    other6[15] = std::byte{0x09};
    BOOST_TEST(!target.from_storage_vm(solicitation(net::storage_target_ipv6, other6)));
    const auto ip = pk::tcp4(other, guest4, 1, 2);
    BOOST_TEST(!target.from_storage_vm(frame_from_vm(base, ip, nb::ethertype_ipv4)));
    BOOST_TEST(!target.from_storage_vm(std::vector<std::byte>(10)));
    BOOST_TEST(vm.frames.empty());
    BOOST_TEST(injected.empty());
}

BOOST_FIXTURE_TEST_CASE(what_it_cannot_carry_is_dropped_and_counted, Fixture) {
    // To the gateway but not IP, or to an alias nobody holds: dropped.
    BOOST_TEST(target.from_storage_vm(
        frame_from_vm(gateway, std::vector<std::byte>(40), nb::ethertype_arp + 1)));
    const pk::Ipv4 unknown{std::byte{100}, std::byte{64}, std::byte{9}, std::byte{9}};
    BOOST_TEST(target.from_storage_vm(
        frame_from_vm(gateway, pk::tcp4(net::storage_target_ipv4, unknown, iscsi, guest_port),
                      nb::ethertype_ipv4)));
    BOOST_TEST(target.counters().dropped_in == 2U);

    // Not to the target's ports: to_kernel refuses it.
    target.deliver(nic_a, pk::tcp4(guest4, net::storage_target_ipv4, guest_port, 22));
    BOOST_TEST(target.counters().dropped_out == 1U);

    // The storage VM's function cannot take it.
    vm.ready = false;
    target.deliver(nic_a, pk::tcp4(guest4, net::storage_target_ipv4, guest_port, iscsi));
    BOOST_TEST(target.counters().not_ready == 1U);
    vm.ready = true;
    target.deliver(nic_a, pk::tcp4(guest4, net::storage_target_ipv4, guest_port, iscsi));
    BOOST_REQUIRE_EQUAL(vm.frames.size(), 1U);

    // The VSwitch refuses the reply.
    accept = false;
    const auto alias = bytes_at<4>(std::span{vm.frames[0]}.subspan(eth), 12);
    BOOST_TEST(target.from_storage_vm(
        frame_from_vm(gateway, pk::tcp4(net::storage_target_ipv4, alias, iscsi, guest_port),
                      nb::ethertype_ipv4)));
    BOOST_TEST(target.counters().inject_refused == 1U);
}

BOOST_AUTO_TEST_CASE(gateway_mac_is_its_own) {
    BOOST_TEST(std::to_integer<unsigned>(gateway[0]) == 0x26U);
    BOOST_TEST((std::to_integer<unsigned>(gateway[0]) & 0x03U) == 0x02U);  // local unicast
    BOOST_TEST((std::equal(base.begin() + 1, base.end(), gateway.begin() + 1)));
}

BOOST_AUTO_TEST_SUITE_END()
