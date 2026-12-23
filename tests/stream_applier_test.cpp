// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// PersistentMap, VniState and StreamApplier
// (.kiro/specs/fleet-scale-networking/ task 6).

#define BOOST_TEST_MODULE stream_applier_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdint>
#include <map>
#include <random>
#include <vector>

#include "oar/net/persistent_map.hpp"
#include "oar/net/stream_applier.hpp"
#include "oar/net/vni_state.hpp"
#include "test_support.hpp"
#include "vpc_stream_support.hpp"

namespace net = ak::oar::net;
namespace proto = ak::proto;
namespace st = ak::test::stream;
using ak::test::unit_timeout_seconds;
using net::StreamSubmit;
using proto::StreamRouteKind;

namespace {

constexpr std::uint64_t nic_a = 0x11;
constexpr std::uint64_t nic_b = 0x12;
constexpr std::uint64_t subnet_a = 0x5B01;
constexpr std::uint64_t server = 7;

// Every hash collides: the map must still be right, only slower.
struct Collide {
    auto operator()(std::uint64_t /*k*/) const noexcept -> std::uint64_t { return 42; }
};

// The minimal VPC: settings, one subnet in the main table, NICs a and b
// with an address each.
auto base_records() -> std::vector<proto::StreamRecord> {
    return {st::nic_binding(nic_a, subnet_a, 1, 0x11),
            st::nic_binding(nic_b, subnet_a, 2, 0x12),
            st::ipv4_address({10, 0, 1, 5}, nic_a),
            st::ipv4_address({10, 0, 1, 6}, nic_b),
            st::vpc_settings(),
            st::subnet(subnet_a, 1, 1),
            st::route_table(1, true)};
}

auto snapshot_of(std::vector<proto::StreamRecord> records, std::uint64_t to = 10)
    -> proto::VpcStream {
    auto s = st::snapshot(to);
    s.records = std::move(records);
    return s;
}

auto delta_of(std::uint64_t from, std::uint64_t to, std::vector<proto::StreamRecord> records)
    -> proto::VpcStream {
    auto d = st::delta(from, to);
    d.records = std::move(records);
    return d;
}

// An applier that records what it published.
struct Rig {
    std::vector<net::StreamChange> published;
    std::function<std::expected<void, net::StreamRefusal>(const net::StreamChange&)> veto;
    net::StreamApplier applier{
        net::StreamApplier::Hooks{
            .check = [this](const net::StreamChange& c) -> std::expected<void, net::StreamRefusal> {
                return veto ? veto(c) : std::expected<void, net::StreamRefusal>{};
            },
            .publish = [this](const net::StreamChange& c) { published.push_back(c); }},
        {}};
    net::StreamApplier::Clock::time_point now{};

    auto submit(const proto::VpcStream& f) -> StreamSubmit { return applier.submit(f, now); }
    [[nodiscard]] auto state() const { return applier.state(0xABCD); }
};

auto check(std::vector<proto::StreamRecord> records) -> std::expected<void, net::StreamRefusal> {
    net::VniState s{0xABCD, 1, false};
    for (const auto& r : records) {
        s.apply(r);
    }
    return s.check(true);
}

}  // namespace

BOOST_AUTO_TEST_SUITE(persistent_map)

BOOST_AUTO_TEST_CASE(copies_keep_what_they_read, *boost::unit_test::timeout(unit_timeout_seconds)) {
    net::PersistentMap<std::uint64_t, int> a;
    BOOST_TEST(a.set(1, 10));
    BOOST_TEST(a.set(2, 20));
    BOOST_TEST(!a.set(2, 21));  // a replace
    const auto b = a;
    BOOST_TEST(b.same_as(a));
    BOOST_TEST(a.erase(1));
    BOOST_TEST(!a.erase(1));
    BOOST_TEST(a.set(3, 30));
    BOOST_TEST(a.size() == 2U);
    BOOST_TEST(a.find(1) == nullptr);
    BOOST_TEST(*a.find(2) == 21);
    // The copy still holds the map as it was.
    BOOST_TEST(b.size() == 2U);
    BOOST_TEST(*b.find(1) == 10);
    BOOST_TEST(b.find(3) == nullptr);
    BOOST_TEST(!b.same_as(a));
}

BOOST_AUTO_TEST_CASE(agrees_with_std_map, *boost::unit_test::timeout(unit_timeout_seconds)) {
    std::mt19937_64 rng{1};
    net::PersistentMap<std::uint64_t, std::uint64_t> p;
    net::PersistentMap<std::uint64_t, std::uint64_t, Collide> c;
    std::map<std::uint64_t, std::uint64_t> m;
    std::vector<std::pair<net::PersistentMap<std::uint64_t, std::uint64_t>,
                          std::map<std::uint64_t, std::uint64_t>>>
        history;
    for (int i = 0; i < 20000; ++i) {
        const std::uint64_t k = rng() % 3000;
        if (rng() % 3 == 0) {
            BOOST_REQUIRE(p.erase(k) == (m.erase(k) == 1));
            if (k < 200) {
                static_cast<void>(c.erase(k));
            }
        } else {
            const std::uint64_t v = rng();
            BOOST_REQUIRE(p.set(k, v) == !m.contains(k));
            m[k] = v;
            if (k < 200) {
                static_cast<void>(c.set(k, v));
            }
        }
        if (i % 2000 == 0) {
            history.emplace_back(p, m);
        }
    }
    BOOST_TEST(p.size() == m.size());
    for (const auto& [k, v] : m) {
        BOOST_REQUIRE(p.find(k) != nullptr);
        BOOST_TEST(*p.find(k) == v);
        if (k < 200) {
            BOOST_REQUIRE(c.find(k) != nullptr);
            BOOST_TEST(*c.find(k) == v);
        }
    }
    std::size_t walked = 0;
    p.for_each([&](std::uint64_t k, std::uint64_t v) {
        BOOST_TEST(m.at(k) == v);
        ++walked;
    });
    BOOST_TEST(walked == m.size());
    // Every earlier copy still reads exactly what it held.
    for (const auto& [old_p, old_m] : history) {
        BOOST_REQUIRE(old_p.size() == old_m.size());
        for (const auto& [k, v] : old_m) {
            BOOST_REQUIRE(old_p.find(k) != nullptr);
            BOOST_TEST(*old_p.find(k) == v);
        }
    }
    // Erasing everything empties it.
    for (const auto& [k, v] : m) {
        BOOST_REQUIRE(p.erase(k));
    }
    BOOST_TEST(p.empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(vni_state)

BOOST_AUTO_TEST_CASE(every_record_type_makes_a_whole_vpc,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    net::VniState s{0xABCD, 1, false};
    for (const auto& r : st::every_type()) {
        s.apply(r);
    }
    BOOST_REQUIRE(s.check(true).has_value());
    BOOST_TEST(s.nic_count() == 2U);
    BOOST_TEST((s.find_by_mac({std::byte{2}, {}, {}, {}, {}, std::byte{0x12}}) == nic_b));
    BOOST_TEST((s.owner4({std::byte{10}, std::byte{0}, std::byte{1}, std::byte{5}}) == nic_a));
    BOOST_REQUIRE(s.addresses(nic_a) != nullptr);
    BOOST_TEST(s.addresses(nic_a)->ipv4.size() == 1U);
    BOOST_TEST(s.addresses(nic_a)->ipv6.size() == 1U);
    BOOST_TEST(s.groups(nic_a).size() == 1U);
    BOOST_TEST(s.vtep_nics(st::ula(1)) == 1U);

    const auto config = s.vpc_config(server);
    BOOST_REQUIRE(config.has_value());
    BOOST_TEST(config->subnets.size() == 1U);
    BOOST_TEST(config->tables.size() == 1U);
    BOOST_TEST(config->tables[0].routes.size() == 2U);
    BOOST_TEST(config->gateways.size() == 2U);
    // Server 7 owns the NAT gateway's one block; another server none.
    const auto nat = std::ranges::find(config->gateways, std::uint64_t{0x6A}, &net::VpcGateway::id);
    BOOST_REQUIRE(nat != config->gateways.end());
    BOOST_TEST(nat->blocks.size() == 1U);
    const auto other = s.vpc_config(server + 1);
    BOOST_TEST(std::ranges::find(other->gateways, std::uint64_t{0x6A}, &net::VpcGateway::id)
                   ->blocks.empty());
    BOOST_TEST(config->domain == "ec2.internal");

    const auto policy = s.security_policy();
    BOOST_REQUIRE(policy->groups.size() == 1U);
    BOOST_TEST(policy->groups[0].inbound.size() == 1U);
    BOOST_TEST(policy->tracking.size() == 1U);
    BOOST_TEST(s.group_policies().size() == 1U);
    BOOST_TEST(s.group_members().size() == 1U);

    // records() gives back what went in, in snapshot order.
    BOOST_TEST((s.records() == st::every_type()));
}

BOOST_AUTO_TEST_CASE(references_must_resolve, *boost::unit_test::timeout(unit_timeout_seconds)) {
    using R = net::StreamRefusal;
    BOOST_TEST(check(base_records()).has_value());

    auto r = base_records();
    r.push_back(st::ipv4_address({10, 0, 1, 7}, 0x99));  // no such NIC
    BOOST_TEST((check(r).error() == R::missing_reference));

    r = base_records();
    r.push_back(st::subnet(0x5B02, 2, 9));  // no table 9
    BOOST_TEST((check(r).error() == R::missing_reference));

    r = base_records();
    r.push_back(st::route4(1, 3, StreamRouteKind::igw, 0x6A));  // no gateway
    BOOST_TEST((check(r).error() == R::missing_reference));

    r = base_records();
    r.push_back(st::nat_gateway(0x6A, subnet_a, {{10, 0, 1, 9}}));
    r.push_back(st::route4(1, 3, StreamRouteKind::igw, 0x6A));  // a NAT gateway, not an igw
    BOOST_TEST((check(r).error() == R::missing_reference));

    r = base_records();
    r.push_back(st::nat_gateway(0x6A, subnet_a, {{10, 0, 1, 9}}));
    r.push_back(st::nat_block(0x6A, 1, 0, server));  // the gateway has one address
    BOOST_TEST((check(r).error() == R::missing_reference));

    r = base_records();
    r.push_back(st::membership(nic_a, {0x5600}));  // no such group
    BOOST_TEST((check(r).error() == R::missing_reference));

    r = base_records();
    r.push_back(st::nic_binding(0x13, subnet_a, 3, 0x11));  // a's MAC
    BOOST_TEST((check(r).error() == R::duplicate_mac));

    r = base_records();
    r.erase(r.begin() + 4);  // the settings
    BOOST_TEST((check(r).error() == R::no_settings));

    r = base_records();
    r.push_back(st::subnet(0x5B02, 1, 1));  // overlaps subnet a
    BOOST_TEST((check(r).error() == R::bad_config));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(stream_applier)

BOOST_AUTO_TEST_CASE(a_snapshot_in_parts_then_deltas,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    auto records = base_records();
    auto p0 = snapshot_of({records.begin(), records.begin() + 4});
    auto p1 = snapshot_of({records.begin() + 4, records.end()});
    p0.part_count = p1.part_count = 2;
    p1.part = 1;
    // Parts in either order; a repeat is ignored.
    BOOST_TEST((rig.submit(p1) == StreamSubmit::part_stored));
    BOOST_TEST((rig.submit(p1) == StreamSubmit::part_stored));
    BOOST_TEST(rig.published.empty());
    BOOST_TEST((rig.submit(p0) == StreamSubmit::snapshot_applied));
    BOOST_REQUIRE(rig.published.size() == 1U);
    BOOST_TEST(rig.published[0].whole);
    BOOST_TEST(rig.published[0].previous == nullptr);
    BOOST_TEST(rig.state()->sequence() == 10U);
    BOOST_TEST(rig.state()->nic_count() == 2U);

    // A delta moving a's address to b and removing a.
    const auto before = rig.state();
    BOOST_TEST((rig.submit(delta_of(11, 12,
                                    {st::ipv4_address({10, 0, 1, 5}, nic_b),
                                     st::remove_of(st::nic_binding(nic_a, subnet_a, 1, 0x11))})) ==
                StreamSubmit::delta_applied));
    BOOST_REQUIRE(rig.published.size() == 2U);
    const auto& change = rig.published[1];
    BOOST_TEST(!change.whole);
    BOOST_TEST((change.nics == std::vector<std::uint64_t>{nic_a}));
    BOOST_TEST((change.types & net::touched_bit(proto::StreamRecordType::ipv4_address)) != 0U);
    BOOST_TEST((change.types & net::touched_config_types) == 0U);
    BOOST_TEST(change.previous == before);
    BOOST_TEST(rig.state()->sequence() == 12U);
    BOOST_TEST(rig.state()->nic(nic_a) == nullptr);
    BOOST_TEST(rig.state()->addresses(nic_b)->ipv4.size() == 2U);
    // The state before the delta is untouched.
    BOOST_TEST(before->nic(nic_a) != nullptr);
    BOOST_TEST(
        (before->owner4({std::byte{10}, std::byte{0}, std::byte{1}, std::byte{5}}) == nic_a));

    // A replay and an overlap change nothing.
    BOOST_TEST((rig.submit(delta_of(11, 12, {})) == StreamSubmit::delta_replay));
    BOOST_TEST((rig.submit(delta_of(12, 13, {})) == StreamSubmit::delta_dropped));
    BOOST_TEST(rig.published.size() == 2U);
    BOOST_TEST(rig.applier.counters().deltas_applied == 1U);
}

BOOST_AUTO_TEST_CASE(a_bad_delta_is_refused_whole,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    BOOST_REQUIRE((rig.submit(snapshot_of(base_records())) == StreamSubmit::snapshot_applied));
    // A NIC with an address cannot go, even if the same delta adds another.
    BOOST_TEST((rig.submit(delta_of(11, 11,
                                    {st::nic_binding(0x13, subnet_a, 3, 0x13),
                                     st::remove_of(st::nic_binding(nic_a, subnet_a, 1, 0x11))})) ==
                StreamSubmit::refused));
    BOOST_TEST(rig.applier.counters().refused_still_referenced == 1U);
    BOOST_TEST(rig.state()->sequence() == 10U);
    BOOST_TEST(rig.state()->nic(0x13) == nullptr);
    BOOST_TEST(rig.published.size() == 1U);

    // Swapping two NICs' MACs in one delta is fine in either order.
    BOOST_TEST((rig.submit(delta_of(11, 11,
                                    {st::nic_binding(nic_a, subnet_a, 1, 0x12),
                                     st::nic_binding(nic_b, subnet_a, 2, 0x11)})) ==
                StreamSubmit::delta_applied));
    // Two NICs left with one MAC are not.
    BOOST_TEST((rig.submit(delta_of(12, 12, {st::nic_binding(nic_a, subnet_a, 1, 0x11)})) ==
                StreamSubmit::refused));
    BOOST_TEST(rig.applier.counters().refused_duplicate_mac == 1U);

    // The caller's check refuses too.
    rig.veto = [](const net::StreamChange&) -> std::expected<void, net::StreamRefusal> {
        return std::unexpected(net::StreamRefusal::nic_in_other_vni);
    };
    BOOST_TEST((rig.submit(delta_of(12, 12, {st::nic_binding(0x14, subnet_a, 3, 0x14)})) ==
                StreamSubmit::refused));
    BOOST_TEST(rig.applier.counters().refused_nic_in_other_vni == 1U);
    BOOST_TEST(rig.state()->sequence() == 11U);
}

BOOST_AUTO_TEST_CASE(gaps_hold_deltas_and_raise_need_snapshot,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    // Deltas before any snapshot are held.
    BOOST_TEST((rig.submit(delta_of(11, 11, {st::nic_binding(0x13, subnet_a, 3, 0x13)})) ==
                StreamSubmit::delta_held));
    BOOST_TEST((rig.submit(delta_of(13, 13, {st::nic_binding(0x15, subnet_a, 3, 0x15)})) ==
                StreamSubmit::delta_held));
    BOOST_TEST(rig.applier.status(0xABCD)->gap);
    BOOST_TEST((rig.submit(snapshot_of(base_records())) == StreamSubmit::snapshot_applied));
    // 11 followed the snapshot; 13 still waits for 12.
    BOOST_TEST(rig.state()->sequence() == 11U);
    BOOST_TEST(rig.applier.status(0xABCD)->held == 1U);
    BOOST_TEST(rig.applier.status(0xABCD)->gap);

    rig.now += std::chrono::milliseconds{4999};
    BOOST_TEST(!rig.applier.tick(rig.now));
    rig.now += std::chrono::milliseconds{1};
    BOOST_TEST(rig.applier.tick(rig.now));
    BOOST_TEST(rig.applier.status(0xABCD)->need_snapshot);
    BOOST_TEST(!rig.applier.tick(rig.now));  // raised once

    // 12 arrives: 12 and 13 apply, and the gap closes.
    BOOST_TEST((rig.submit(delta_of(12, 12, {st::nic_binding(0x14, subnet_a, 3, 0x14)})) ==
                StreamSubmit::delta_applied));
    BOOST_TEST(rig.state()->sequence() == 13U);
    BOOST_TEST(rig.state()->nic(0x15) != nullptr);
    BOOST_TEST(!rig.applier.status(0xABCD)->gap);
    BOOST_TEST(rig.applier.status(0xABCD)->held == 0U);

    // The hold is bounded.
    for (std::uint64_t i = 0; i < net::default_max_held_deltas; ++i) {
        BOOST_TEST((rig.submit(delta_of(100 + i, 100 + i, {})) == StreamSubmit::delta_held));
    }
    BOOST_TEST((rig.submit(delta_of(500, 500, {})) == StreamSubmit::delta_dropped));
    // A snapshot past all of them clears the gap and the need.
    BOOST_TEST((rig.submit(snapshot_of(base_records(), 600)) == StreamSubmit::snapshot_applied));
    BOOST_TEST(!rig.applier.status(0xABCD)->gap);
    BOOST_TEST(!rig.applier.status(0xABCD)->need_snapshot);
    BOOST_TEST(rig.applier.status(0xABCD)->held == 0U);
    // An older snapshot is stale.
    auto old = snapshot_of(base_records(), 599);
    old.snapshot_id = 0x77;
    BOOST_TEST((rig.submit(old) == StreamSubmit::snapshot_stale));
}

BOOST_AUTO_TEST_CASE(snapshot_parts_must_agree, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    auto p0 = snapshot_of(base_records());
    p0.part_count = 2;
    BOOST_TEST((rig.submit(p0) == StreamSubmit::part_stored));
    auto p1 = snapshot_of({});
    p1.part = 1;
    p1.part_count = 2;
    p1.to_sequence = 11;  // another sequence
    BOOST_TEST((rig.submit(p1) == StreamSubmit::part_mismatch));
    // A new snapshot ID starts over.
    auto fresh = snapshot_of(base_records());
    fresh.snapshot_id = 0x5B;
    BOOST_TEST((rig.submit(fresh) == StreamSubmit::snapshot_applied));
    BOOST_TEST(rig.applier.counters().parts_mismatched == 1U);
}

BOOST_AUTO_TEST_SUITE_END()
