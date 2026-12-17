// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-security-groups/ Requirements 2 and 4.1-4.4 (task 4):
// the flow table on a fake clock: every state and timeout, limits and
// eviction order, bounded expiry, fragments and flushing.

#define BOOST_TEST_MODULE flow_table_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "oar/net/flow_table.hpp"
#include "oar/net/packet.hpp"
#include "oar/net/siphash.hpp"
#include "test_support.hpp"

namespace net = ak::oar::net;
namespace pk = ak::oar::net::packet;
namespace sec = ak::oar::net::security;
using ak::test::unit_timeout_seconds;
using sec::Direction;
using sec::FlowState;

namespace {

constexpr net::SipKey test_key{0x0706050403020100ULL, 0x0F0E0D0C0B0A0908ULL};
constexpr std::uint8_t syn = pk::tcp_syn;
constexpr std::uint8_t ack = pk::tcp_ack;
constexpr std::uint8_t fin = pk::tcp_fin;
constexpr std::uint8_t rst = pk::tcp_rst;
constexpr std::uint8_t syn_ack = pk::tcp_syn | pk::tcp_ack;

auto key(std::uint16_t nic, std::uint8_t protocol, std::uint16_t remote_port,
         std::uint8_t remote_last = 2) -> sec::FlowKey {
    sec::FlowKey k{.nic = nic, .protocol = protocol, .local_port = 40000};
    k.local[0] = std::byte{10};
    k.local[3] = std::byte{1};
    k.remote[0] = std::byte{10};
    k.remote[3] = std::byte{remote_last};
    k.remote_port = remote_port;
    return k;
}

auto tcp(std::uint16_t nic, std::uint16_t port, std::uint8_t last = 2) -> sec::FlowKey {
    return key(nic, pk::ipproto_tcp, port, last);
}

auto udp(std::uint16_t nic, std::uint16_t port, std::uint8_t last = 2) -> sec::FlowKey {
    return key(nic, pk::ipproto_udp, port, last);
}

auto state(const sec::FlowTable& t, const sec::FlowKey& k, sec::Seconds now) -> FlowState {
    const auto info = t.find_info(k, now);
    BOOST_REQUIRE(info.has_value());
    return info->state;
}

auto expires(const sec::FlowTable& t, const sec::FlowKey& k, sec::Seconds now) -> sec::Seconds {
    const auto info = t.find_info(k, now);
    BOOST_REQUIRE(info.has_value());
    return info->expires;
}

auto table(std::uint32_t budget = 1024, std::uint32_t nic_flows = 1024) -> sec::FlowTable {
    return sec::FlowTable{
        {.budget = budget, .default_nic_flows = nic_flows, .nic_fragments = 4, .role_fragments = 6},
        test_key};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(flow_table, *boost::unit_test::timeout(unit_timeout_seconds))

// The reference vectors from the SipHash paper (appendix A) and its
// reference implementation's vectors.h, key 00..0f.
BOOST_AUTO_TEST_CASE(siphash_reference_vectors) {
    std::array<std::byte, 15> msg{};
    for (std::size_t i = 0; i < msg.size(); ++i) {
        msg[i] = std::byte{static_cast<std::uint8_t>(i)};
    }
    BOOST_TEST(net::siphash24(test_key, msg) == 0xa129ca6149be45e5ULL);
    BOOST_TEST(net::siphash24(test_key, std::span<const std::byte>{}) == 0x726fdb47dd0e0e31ULL);
    BOOST_TEST(net::siphash24(test_key, std::span{msg}.first(8)) == 0x93f5f5799a932462ULL);
}

BOOST_AUTO_TEST_CASE(tcp_handshake_and_teardown) {
    auto t = table();
    const auto k = tcp(1, 443);
    BOOST_REQUIRE(t.open(k, Direction::outbound, syn, 100).has_value());
    BOOST_TEST((state(t, k, 100) == FlowState::tcp_syn));
    BOOST_TEST(expires(t, k, 100) == 100U + sec::tcp_syn_timeout);
    BOOST_TEST(!t.find_info(k, 100)->initiated_inbound);
    // A SYN-ACK from the initiator's side changes nothing.
    BOOST_TEST(t.track(k, Direction::outbound, syn_ack, 101));
    BOOST_TEST((state(t, k, 101) == FlowState::tcp_syn));
    BOOST_TEST(t.track(k, Direction::inbound, syn_ack, 101));
    BOOST_TEST((state(t, k, 101) == FlowState::tcp_syn_ack));
    BOOST_TEST(expires(t, k, 101) == 101U + sec::tcp_syn_ack_timeout);
    BOOST_TEST(t.track(k, Direction::outbound, ack, 102));
    BOOST_TEST((state(t, k, 102) == FlowState::tcp_established));
    BOOST_TEST(expires(t, k, 102) == 102U + ak::proto::default_tcp_established_timeout);
    // Teardown: the responder closes first, then the initiator.
    BOOST_TEST(t.track(k, Direction::inbound, fin | ack, 200));
    BOOST_TEST((state(t, k, 200) == FlowState::tcp_fin_one));
    BOOST_TEST(t.track(k, Direction::inbound, fin | ack, 201));  // a retransmit
    BOOST_TEST((state(t, k, 201) == FlowState::tcp_fin_one));
    BOOST_TEST(t.track(k, Direction::outbound, fin | ack, 202));
    BOOST_TEST((state(t, k, 202) == FlowState::tcp_fin_both));
    BOOST_TEST(expires(t, k, 202) == 202U + sec::tcp_fin_timeout);
    // A new SYN on the same ports, from the other side, starts again.
    BOOST_TEST(t.track(k, Direction::inbound, syn, 203));
    BOOST_TEST((state(t, k, 203) == FlowState::tcp_syn));
    BOOST_TEST(t.find_info(k, 203)->initiated_inbound);
    BOOST_TEST(t.track(k, Direction::outbound, syn_ack, 204));
    BOOST_TEST((state(t, k, 204) == FlowState::tcp_syn_ack));
    BOOST_TEST(t.track(k, Direction::inbound, rst, 205));
    BOOST_TEST((state(t, k, 205) == FlowState::tcp_closed));
    BOOST_TEST(expires(t, k, 205) == 205U + sec::tcp_closed_timeout);
    BOOST_TEST(t.track(k, Direction::outbound, syn, 206));
    BOOST_TEST((state(t, k, 206) == FlowState::tcp_syn));
}

BOOST_AUTO_TEST_CASE(loose_pickup) {
    auto t = table();
    BOOST_REQUIRE(t.open(tcp(1, 22), Direction::inbound, ack, 0).has_value());
    BOOST_TEST((state(t, tcp(1, 22), 0) == FlowState::tcp_established));
    BOOST_REQUIRE(t.open(tcp(1, 23), Direction::outbound, syn_ack, 0).has_value());
    BOOST_TEST((state(t, tcp(1, 23), 0) == FlowState::tcp_established));
    BOOST_REQUIRE(t.open(tcp(1, 24), Direction::outbound, rst | ack, 0).has_value());
    BOOST_TEST((state(t, tcp(1, 24), 0) == FlowState::tcp_closed));
    // The established side answers whatever direction the packet travels.
    BOOST_TEST(t.track(tcp(1, 22), Direction::outbound, ack, 1));
}

BOOST_AUTO_TEST_CASE(udp_and_icmp_states_use_the_nic_timeouts) {
    auto t = table();
    t.set_nic(1, {.max_flows = 100, .tcp_established = 3600, .udp_stream = 120, .udp = 45});
    const auto u = udp(1, 53);
    BOOST_REQUIRE(t.open(u, Direction::outbound, 0, 0).has_value());
    BOOST_TEST((state(t, u, 0) == FlowState::unreplied));
    BOOST_TEST(expires(t, u, 0) == 45U);
    BOOST_TEST(t.track(u, Direction::outbound, 0, 1));  // the initiator again: still unreplied
    BOOST_TEST((state(t, u, 1) == FlowState::unreplied));
    BOOST_TEST(t.track(u, Direction::inbound, 0, 2));
    BOOST_TEST((state(t, u, 2) == FlowState::replied));
    BOOST_TEST(expires(t, u, 2) == 47U);
    BOOST_TEST(t.track(u, Direction::outbound, 0, 3));
    BOOST_TEST((state(t, u, 3) == FlowState::stream));
    BOOST_TEST(expires(t, u, 3) == 123U);

    // ICMP echo: replied, never a stream.
    auto e = key(1, pk::ipproto_icmp, 0);
    e.local_port = 0x1234;
    BOOST_REQUIRE(t.open(e, Direction::inbound, 0, 10).has_value());
    BOOST_TEST(t.track(e, Direction::outbound, 0, 11));
    BOOST_TEST((state(t, e, 11) == FlowState::replied));
    BOOST_TEST(t.track(e, Direction::inbound, 0, 12));
    BOOST_TEST((state(t, e, 12) == FlowState::replied));
    BOOST_TEST(expires(t, e, 12) == 57U);

    // A TCP flow established under the NIC's own timeout; new settings
    // apply at its next packet.
    BOOST_REQUIRE(t.open(tcp(1, 80), Direction::outbound, ack, 0).has_value());
    BOOST_TEST(expires(t, tcp(1, 80), 0) == 3600U);
    t.set_nic(1, {.max_flows = 100, .tcp_established = 60, .udp_stream = 60, .udp = 30});
    BOOST_TEST(expires(t, tcp(1, 80), 0) == 3600U);
    BOOST_TEST(t.track(tcp(1, 80), Direction::inbound, ack, 5));
    BOOST_TEST(expires(t, tcp(1, 80), 5) == 65U);
}

BOOST_AUTO_TEST_CASE(expired_flows_are_absent) {
    auto t = table();
    const auto u = udp(1, 53);
    BOOST_REQUIRE(t.open(u, Direction::outbound, 0, 0).has_value());
    BOOST_TEST(t.contains(u, 29));
    BOOST_TEST(!t.contains(u, 30));
    BOOST_TEST(t.size() == 1U);  // not swept yet
    BOOST_TEST(!t.track(u, Direction::inbound, 0, 30));
    BOOST_TEST(t.size() == 0U);  // the lookup freed it
    BOOST_TEST(t.nic_flows(1) == 0U);
    // contains() changes nothing.
    BOOST_REQUIRE(t.open(u, Direction::outbound, 0, 100).has_value());
    BOOST_TEST(t.contains(u, 101));
    BOOST_TEST((state(t, u, 101) == FlowState::unreplied));
    BOOST_TEST(expires(t, u, 101) == 130U);
}

BOOST_AUTO_TEST_CASE(expiry_is_bounded_and_complete) {
    constexpr std::uint32_t n = 5000;
    auto t = table(8192, 8192);
    for (std::uint32_t i = 0; i < n; ++i) {
        auto k = udp(1, static_cast<std::uint16_t>(i));
        BOOST_REQUIRE(t.open(k, Direction::outbound, 0, 0).has_value());
    }
    // A long-lived TCP flow far past one turn of the wheel.
    BOOST_REQUIRE(t.open(tcp(2, 22), Direction::outbound, ack, 0).has_value());
    BOOST_TEST(t.expire(29) == 0U);
    BOOST_TEST(t.expire(30) == sec::max_expired_per_poll);
    BOOST_TEST(t.size() == n + 1 - sec::max_expired_per_poll);
    BOOST_TEST(t.expire(30) == n - sec::max_expired_per_poll);
    BOOST_TEST(t.size() == 1U);
    // Many turns of the wheel later it is still there, until its time.
    for (sec::Seconds now = 1000; now < 432'000; now += 997) {
        BOOST_TEST(t.expire(now) == 0U);
    }
    BOOST_TEST(t.size() == 1U);
    BOOST_TEST(t.expire(432'000) == 1U);
    BOOST_TEST(t.size() == 0U);
}

BOOST_AUTO_TEST_CASE(expiry_after_a_long_gap) {
    auto t = table();
    BOOST_REQUIRE(t.open(udp(1, 1), Direction::outbound, 0, 0).has_value());
    BOOST_REQUIRE(t.open(tcp(1, 2), Direction::outbound, ack, 0).has_value());
    // No poll for a day: one call frees the UDP flow, not the TCP one.
    BOOST_TEST(t.expire(86'400) == 1U);
    BOOST_TEST(t.contains(tcp(1, 2), 86'400));
}

BOOST_AUTO_TEST_CASE(nic_limit_evicts_embryonic_first) {
    auto t = table(1024, 3);
    BOOST_REQUIRE(t.open(tcp(1, 1), Direction::outbound, ack, 0).has_value());  // established
    BOOST_REQUIRE(t.open(tcp(1, 2), Direction::outbound, syn, 1).has_value());  // embryonic
    BOOST_REQUIRE(t.open(udp(1, 3), Direction::outbound, 0, 2).has_value());    // embryonic
    // The fourth evicts the oldest embryonic flow (tcp 2).
    BOOST_REQUIRE(t.open(udp(1, 4), Direction::outbound, 0, 3).has_value());
    BOOST_TEST(!t.contains(tcp(1, 2), 3));
    BOOST_TEST(t.contains(tcp(1, 1), 3));
    BOOST_TEST(t.nic_evicted(1) == 1U);
    BOOST_TEST(t.nic_flows(1) == 3U);
    // A replied UDP flow is not embryonic any more.
    BOOST_TEST(t.track(udp(1, 3), Direction::inbound, 0, 4));
    BOOST_TEST(t.track(udp(1, 4), Direction::inbound, 0, 4));
    BOOST_TEST(
        (t.open(udp(1, 5), Direction::outbound, 0, 5).error() == sec::OpenError::flow_limit));
    BOOST_TEST(t.nic_flows(1) == 3U);
    BOOST_TEST(t.contains(udp(1, 3), 5));
    // Another NIC is not affected by NIC 1's limit.
    BOOST_TEST(t.open(udp(2, 5), Direction::outbound, 0, 5).has_value());
    // A lowered limit evicts down to it, embryonic flows only.
    t.set_nic(2, {.max_flows = 1});
    BOOST_TEST(t.open(udp(2, 6), Direction::outbound, 0, 6).has_value());
    BOOST_TEST(!t.contains(udp(2, 5), 6));
}

BOOST_AUTO_TEST_CASE(budget_evicts_the_requester_then_the_largest) {
    auto t = table(5, 100);
    BOOST_REQUIRE(t.open(udp(1, 1), Direction::outbound, 0, 0).has_value());  // NIC 1 embryonic
    BOOST_REQUIRE(t.open(udp(1, 2), Direction::outbound, 0, 1).has_value());  // NIC 1 embryonic
    BOOST_REQUIRE(t.open(tcp(2, 3), Direction::outbound, ack, 2).has_value());
    BOOST_REQUIRE(t.open(tcp(2, 4), Direction::outbound, ack, 3).has_value());
    BOOST_REQUIRE(t.open(udp(2, 5), Direction::outbound, 0, 4).has_value());  // NIC 2 embryonic
    // Full. NIC 2 asks: its own oldest embryonic flow goes.
    BOOST_REQUIRE(t.open(udp(2, 6), Direction::outbound, 0, 5).has_value());
    BOOST_TEST(!t.contains(udp(2, 5), 5));
    BOOST_TEST(t.nic_evicted(2) == 1U);
    // NIC 2 (three flows) answers its last embryonic flow, so it has none
    // to give. NIC 3 asks: NIC 1 has fewer flows but the only embryonic
    // ones, so its oldest goes rather than the open failing.
    BOOST_TEST(t.track(udp(2, 6), Direction::inbound, 0, 6));
    BOOST_REQUIRE(t.open(udp(3, 7), Direction::outbound, 0, 6).has_value());
    BOOST_TEST(!t.contains(udp(1, 1), 6));
    BOOST_TEST(t.contains(udp(1, 2), 6));
    BOOST_TEST(t.nic_evicted(1) == 1U);
    // NICs 1 and 3 now hold one embryonic flow each: the tie goes to the
    // lower index.
    BOOST_REQUIRE(t.open(tcp(4, 8), Direction::outbound, ack, 7).has_value());
    BOOST_TEST(!t.contains(udp(1, 2), 7));
    BOOST_TEST(t.contains(udp(3, 7), 7));
    // Answer the last embryonic flow: refusals leave flows alone.
    BOOST_TEST(t.track(udp(3, 7), Direction::inbound, 0, 8));
    BOOST_TEST(t.size() == 5U);
    BOOST_TEST(
        (t.open(udp(4, 9), Direction::outbound, 0, 9).error() == sec::OpenError::flow_budget));
    BOOST_TEST(t.size() == 5U);
    BOOST_TEST(t.contains(udp(3, 7), 9));
}

BOOST_AUTO_TEST_CASE(budget_takes_from_the_largest_nic) {
    auto t = table(3, 100);
    BOOST_REQUIRE(t.open(udp(1, 1), Direction::outbound, 0, 0).has_value());
    BOOST_REQUIRE(t.open(udp(1, 2), Direction::outbound, 0, 1).has_value());
    BOOST_REQUIRE(t.open(tcp(2, 3), Direction::outbound, ack, 2).has_value());
    // NIC 3 has no flows; NIC 1 holds the most, its oldest embryonic goes.
    BOOST_REQUIRE(t.open(udp(3, 4), Direction::outbound, 0, 3).has_value());
    BOOST_TEST(!t.contains(udp(1, 1), 3));
    BOOST_TEST(t.contains(udp(1, 2), 3));
    BOOST_TEST(t.nic_evicted(1) == 1U);
    BOOST_TEST(t.nic_flows(3) == 1U);
}

BOOST_AUTO_TEST_CASE(flush_drops_one_nic) {
    auto t = table();
    for (std::uint16_t p = 0; p < 10; ++p) {
        BOOST_REQUIRE(t.open(udp(1, p), Direction::outbound, 0, 0).has_value());
        BOOST_REQUIRE(t.open(udp(2, p), Direction::outbound, 0, 0).has_value());
    }
    t.note_fragment({.nic = 1, .protocol = 17, .id = 1}, 0);
    t.note_fragment({.nic = 2, .protocol = 17, .id = 1}, 0);
    t.flush(1);
    BOOST_TEST(t.nic_flows(1) == 0U);
    BOOST_TEST(t.nic_flows(2) == 10U);
    BOOST_TEST(t.size() == 10U);
    BOOST_TEST(!t.fragment_known({.nic = 1, .protocol = 17, .id = 1}, 1));
    BOOST_TEST(t.fragment_known({.nic = 2, .protocol = 17, .id = 1}, 1));
    // Flushed keys open again cleanly.
    BOOST_TEST(t.open(udp(1, 3), Direction::outbound, 0, 1).has_value());
    t.set_nic(2, {.max_flows = 5});
    t.remove_nic(2);
    BOOST_TEST(t.nic_flows(2) == 0U);
    BOOST_TEST(t.nic_tracking(2).max_flows == 1024U);  // back to the default
}

BOOST_AUTO_TEST_CASE(fragments_expire_and_are_bounded) {
    auto t = table();
    const auto frag = [](std::uint16_t nic, std::uint32_t id) {
        return sec::FragmentKey{
            .nic = nic, .direction = Direction::inbound, .protocol = 17, .id = id};
    };
    t.note_fragment(frag(1, 1), 0);
    BOOST_TEST(t.fragment_known(frag(1, 1), 29));
    BOOST_TEST(!t.fragment_known(frag(1, 1), 30));
    BOOST_TEST(t.fragments() == 0U);
    // The direction and the rest of the key matter.
    t.note_fragment(frag(1, 2), 0);
    auto other = frag(1, 2);
    other.direction = Direction::outbound;
    BOOST_TEST(!t.fragment_known(other, 1));
    // Per NIC 4 (the test config): the fifth replaces the least recently
    // noted.
    for (std::uint32_t id = 3; id <= 6; ++id) {
        t.note_fragment(frag(1, id), id);
    }
    BOOST_TEST(t.nic_fragments(1) == 4U);
    BOOST_TEST(!t.fragment_known(frag(1, 2), 7));
    BOOST_TEST(t.fragment_known(frag(1, 3), 7));
    // Noting again makes it recent.
    t.note_fragment(frag(1, 3), 8);
    t.note_fragment(frag(1, 7), 8);
    BOOST_TEST(t.fragment_known(frag(1, 3), 9));
    BOOST_TEST(!t.fragment_known(frag(1, 4), 9));
    // Per role 6: NIC 2 fills the rest, then takes from its own oldest.
    t.note_fragment(frag(2, 1), 10);
    t.note_fragment(frag(2, 2), 10);
    BOOST_TEST(t.fragments() == 6U);
    t.note_fragment(frag(2, 3), 11);
    BOOST_TEST(t.fragments() == 6U);
    BOOST_TEST(!t.fragment_known(frag(2, 1), 11));
    BOOST_TEST(t.nic_fragments(1) == 4U);
    // NIC 3, with none of its own, takes from the NIC holding the most.
    t.note_fragment(frag(3, 1), 12);
    BOOST_TEST(t.fragments() == 6U);
    BOOST_TEST(t.nic_fragments(1) == 3U);
    BOOST_TEST(t.fragment_known(frag(3, 1), 12));
}

BOOST_AUTO_TEST_CASE(index_survives_heavy_churn) {
    auto t = table(64, 64);
    // Open and free in a pattern that shifts probe chains around.
    for (std::uint32_t round = 0; round < 50; ++round) {
        for (std::uint16_t p = 0; p < 64; ++p) {
            const auto k = udp(1, static_cast<std::uint16_t>((p * 7) + round));
            if (!t.contains(k, round)) {
                BOOST_REQUIRE(t.open(k, Direction::outbound, 0, round).has_value());
            }
        }
        BOOST_TEST(t.size() <= 64U);
        for (const auto& f : t.flows()) {
            BOOST_TEST(t.contains(f.key, round));
        }
        t.flush(1);
        BOOST_TEST(t.size() == 0U);
    }
    BOOST_TEST(std::string_view{sec::to_string(sec::OpenError::flow_limit)} != "unknown");
    BOOST_TEST(std::string_view{sec::to_string(FlowState::stream)} != "unknown");
}

// NAT flows (vpc-internet-gateways task 8): two keys, one flow, counted
// once; NAT timeouts; the free hook; flush_if.
namespace {

auto reverse_of(const sec::FlowKey& forward, std::uint16_t gateway, std::uint16_t port)
    -> sec::FlowKey {
    sec::FlowKey r = forward;
    r.nic = gateway;
    r.local[3] = std::byte{9};  // the NAT address
    r.local_port = port;
    r.kind = sec::FlowKind::nat_reverse;
    return r;
}

}  // namespace

BOOST_AUTO_TEST_CASE(alias_finds_the_same_flow) {
    auto t = table(8, 8);
    std::vector<std::pair<sec::FlowKey, sec::FlowKey>> freed;
    t.set_alias_freed(
        [&](const sec::FlowKey& k, const sec::FlowKey& a) { freed.emplace_back(k, a); });
    auto fwd = tcp(1, 443);
    fwd.kind = sec::FlowKind::nat;
    const auto rev = reverse_of(fwd, 5, 5000);
    BOOST_REQUIRE(t.open(fwd, Direction::outbound, syn, 100, &rev));
    BOOST_TEST(t.size() == 1U);
    BOOST_TEST(t.nic_flows(1) == 1U);
    BOOST_TEST(t.nic_flows(5) == 0U);  // the alias's nic field is no NIC
    const auto by_rev = t.find_info(rev, 100);
    BOOST_REQUIRE(by_rev.has_value());
    BOOST_TEST((by_rev->key == fwd));
    BOOST_TEST((by_rev->alias == rev));
    // A reply through the alias moves the one flow on.
    BOOST_TEST(t.track(rev, Direction::inbound, syn_ack, 101));
    BOOST_TEST((state(t, fwd, 101) == FlowState::tcp_syn_ack));
    BOOST_TEST(t.track(fwd, Direction::outbound, ack, 101));
    BOOST_TEST((state(t, rev, 101) == FlowState::tcp_established));
    // NAT TCP: 350 s established, whatever the NIC's timeout.
    t.set_nic(1, {.max_flows = 8, .tcp_established = 7200, .udp_stream = 180, .udp = 30});
    BOOST_TEST(t.track(fwd, Direction::outbound, ack, 102));
    BOOST_TEST(expires(t, fwd, 102) == 102U + sec::nat_tcp_established_timeout);
    // flush_if takes both keys out and tells the hook.
    BOOST_TEST(t.flush_if([&](const sec::FlowInfo& f) { return f.alias == rev; }) == 1U);
    BOOST_TEST(!t.contains(fwd, 102));
    BOOST_TEST(!t.contains(rev, 102));
    BOOST_REQUIRE(freed.size() == 1U);
    BOOST_TEST((freed.front().first == fwd));
    BOOST_TEST((freed.front().second == rev));
}

BOOST_AUTO_TEST_CASE(nat_udp_times_out_at_sixty_seconds) {
    auto t = table(8, 8);
    std::size_t freed = 0;
    t.set_alias_freed([&](const sec::FlowKey&, const sec::FlowKey&) { ++freed; });
    auto fwd = udp(1, 53);
    fwd.kind = sec::FlowKind::nat;
    const auto rev = reverse_of(fwd, 0, 1024);
    BOOST_REQUIRE(t.open(fwd, Direction::outbound, 0, 0, &rev));
    BOOST_TEST(expires(t, fwd, 0) == sec::nat_udp_timeout);
    BOOST_TEST(t.track(rev, Direction::inbound, 0, 10));   // replied
    BOOST_TEST(t.track(fwd, Direction::outbound, 0, 20));  // stream
    BOOST_TEST(expires(t, fwd, 20) == 20U + sec::nat_udp_timeout);
    BOOST_TEST(t.expire(20 + sec::nat_udp_timeout) == 1U);
    BOOST_TEST(freed == 1U);
    BOOST_TEST(!t.contains(rev, 20 + sec::nat_udp_timeout));
}

BOOST_AUTO_TEST_CASE(alias_eviction_and_reuse) {
    auto t = table(2, 2);
    std::size_t freed = 0;
    t.set_alias_freed([&](const sec::FlowKey&, const sec::FlowKey&) { ++freed; });
    auto a = udp(1, 1);
    a.kind = sec::FlowKind::nat;
    auto b = udp(1, 2);
    b.kind = sec::FlowKind::nat;
    auto c = udp(1, 3);
    c.kind = sec::FlowKind::nat;
    const auto ra = reverse_of(a, 0, 1024);
    const auto rb = reverse_of(b, 0, 1025);
    const auto rc = reverse_of(c, 0, 1026);
    BOOST_REQUIRE(t.open(a, Direction::outbound, 0, 0, &ra));
    BOOST_REQUIRE(t.open(b, Direction::outbound, 0, 1, &rb));
    // Over the limit: the oldest embryonic flow goes, both keys and hook.
    BOOST_REQUIRE(t.open(c, Direction::outbound, 0, 2, &rc));
    BOOST_TEST(freed == 1U);
    BOOST_TEST(!t.contains(ra, 2));
    BOOST_TEST(t.contains(rb, 2));
    BOOST_TEST(t.contains(rc, 2));
    // An expired flow holding an alias is freed when the alias is reused.
    auto d = udp(1, 4);
    d.kind = sec::FlowKind::nat;
    const auto later = 2 + sec::nat_udp_timeout;
    BOOST_REQUIRE(t.open(d, Direction::outbound, 0, later, &rb));
    BOOST_TEST(t.contains(rb, later));
    BOOST_TEST((t.find_info(rb, later)->key == d));
    BOOST_TEST(t.size() <= 2U);
    // Flushing the NIC takes NAT flows too.
    t.flush(1);
    BOOST_TEST(t.size() == 0U);
    BOOST_TEST(!t.contains(rb, later));
}

BOOST_AUTO_TEST_SUITE_END()
