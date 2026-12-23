// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// LookupCache: the role's view of a lookup VNI, freshness, invalidation,
// lifetimes, the budget and held packets
// (.kiro/specs/fleet-scale-networking/ Requirement 7, task 13).

#define BOOST_TEST_MODULE lookup_cache_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <vector>

#include "oar/net/lookup_cache.hpp"
#include "oar/net/stream_applier.hpp"
#include "test_support.hpp"
#include "vpc_stream_support.hpp"

namespace net = ak::oar::net;
namespace proto = ak::proto;
namespace st = ak::test::stream;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

constexpr std::uint32_t vpc = 0xABCD;
constexpr std::uint64_t own = 0x21;     // in the stream
constexpr std::uint64_t remote = 0x11;  // st::lookup_entry's NIC
constexpr std::uint64_t subnet = 0x5B01;
constexpr std::uint64_t group = 0x51;
// Two minutes before st::lookup_entry's not_after.
constexpr std::uint64_t wall = 1'798'761'600'000 - 120'000;

auto ip4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) -> proto::Ipv4Address {
    return {std::byte{a}, std::byte{b}, std::byte{c}, std::byte{d}};
}

// A lookup VNI's snapshot at sequence 9: the settings, one subnet, a
// security group and this role's own NIC with 10.0.1.4.
auto snapshot() -> proto::VpcStream {
    auto s = st::snapshot(9);
    s.lookup = true;
    s.records = {st::nic_binding(own, subnet, 9, 0x21),
                 st::ipv4_address({10, 0, 1, 4}, own),
                 st::vpc_settings(),
                 st::subnet(subnet, 1, 1),
                 st::route_table(1, true),
                 st::security_group(group)};
    return s;
}

// The delta taking the stream from sequence `from` to `to`.
auto delta(std::uint64_t from, std::uint64_t to, std::vector<proto::StreamRecord> records)
    -> proto::VpcStream {
    auto d = st::delta(from + 1, to);
    d.lookup = true;
    d.records = std::move(records);
    return d;
}

// An answer for NIC `nic` (MAC 02:00:00:00:00:<nic>, 10.0.1.<last>) at
// `sequence`.
auto entry_for(std::uint64_t nic, std::uint8_t last, std::uint64_t sequence = 9)
    -> proto::LookupEntry {
    auto e = st::lookup_entry(proto::lookup_ipv4(ip4(10, 0, 1, last)));
    e.sequence = sequence;
    e.records = {st::nic_binding(nic, subnet, 1, static_cast<std::uint8_t>(nic)),
                 st::ipv4_address({10, 0, 1, last}, nic)};
    return e;
}

// A stream applier whose publish goes through the cache, as the role's does.
struct Rig {
    explicit Rig(net::LookupCacheConfig c = {}) : cache{c} {
        BOOST_REQUIRE(submit(snapshot()) == net::StreamSubmit::snapshot_applied);
    }
    net::LookupCache cache;
    std::shared_ptr<const net::VniState> published;
    net::LookupPublish last;
    net::StreamApplier applier{net::StreamApplier::Hooks{.check = {},
                                                         .publish =
                                                             [this](const net::StreamChange& c) {
                                                                 last = cache.on_stream(c);
                                                                 published = last.state;
                                                             },
                                                         .wipe = {}},
                               {}};
    net::LookupCache::Clock::time_point now{};

    auto submit(const proto::VpcStream& f) -> net::StreamSubmit { return applier.submit(f, now); }
    [[nodiscard]] auto stream() const { return applier.state(vpc); }
    auto accept(const proto::LookupEntry& e, std::uint64_t at = wall)
        -> std::expected<std::vector<net::LookupPublish>, net::LookupRefusal> {
        auto r = cache.accept(e, stream(), now, at);
        if (r) {
            for (const auto& p : *r) {
                if (p.vni == vpc) {
                    published = p.state;
                }
            }
        }
        return r;
    }
};

auto tx(std::uint8_t tag) -> net::HeldPacket {
    return {.receive = false,
            .source = ak::oar::net::geneve::NicId{own},
            .vni = vpc,
            .protocol = ak::oar::net::geneve::protocol_ethernet,
            .nics = std::nullopt,
            .outer_src = {},
            .frame = {std::byte{tag}}};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(view)

BOOST_AUTO_TEST_CASE(an_answer_joins_the_view, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    const auto r = rig.accept(st::lookup_entry(proto::lookup_ipv4(ip4(10, 0, 1, 5))));
    BOOST_REQUIRE(r.has_value());
    BOOST_REQUIRE_EQUAL(r->size(), 1U);
    BOOST_TEST(r->front().nics == std::vector<std::uint64_t>{remote});
    BOOST_TEST(!r->front().whole);
    const auto& view = *rig.published;
    BOOST_TEST((view.owner4({std::byte{10}, std::byte{0}, std::byte{1}, std::byte{5}}) == remote));
    BOOST_TEST((view.owner6(st::ula(5)) == remote));
    BOOST_TEST(view.groups(remote).size() == 1U);
    BOOST_TEST(view.nic(own) != nullptr);
    BOOST_TEST(view.sequence() == 9U);
    // The stream's own state is untouched.
    BOOST_TEST(rig.stream()->nic(remote) == nullptr);
    BOOST_TEST(rig.cache.size() == 1U);
    BOOST_TEST(rig.cache.contains(vpc, remote));
    BOOST_TEST(rig.cache.counters().cached == 1U);
}

BOOST_AUTO_TEST_CASE(answers_that_cannot_be_cached,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    using R = net::LookupRefusal;
    Rig rig;
    auto e = entry_for(remote, 5);
    e.incarnation = 2;
    BOOST_TEST((rig.accept(e).error() == R::wrong_question));
    BOOST_TEST((rig.accept(entry_for(remote, 5), 1'798'761'600'000).error() == R::expired));
    BOOST_TEST((rig.accept(entry_for(own, 4)).error() == R::held));
    // 10.0.1.4 is the stream NIC's.
    BOOST_TEST((rig.accept(entry_for(remote, 4)).error() == R::conflict));
    // So is MAC 02:00:00:00:00:21.
    auto mac = entry_for(remote, 5);
    mac.records.front() = st::nic_binding(remote, subnet, 1, 0x21);
    BOOST_TEST((rig.accept(mac).error() == R::conflict));
    // A subnet the VPC does not have.
    auto off = entry_for(remote, 5);
    off.records.front() = st::nic_binding(remote, 0x5B09, 1, 0x11);
    BOOST_TEST((rig.accept(off).error() == R::conflict));
    BOOST_TEST(rig.cache.size() == 0U);

    Rig none{net::LookupCacheConfig{.entries = 0}};
    BOOST_TEST((none.accept(entry_for(remote, 5)).error() == R::over_budget));

    // A VNI that is not a lookup VNI asks nothing.
    net::LookupCache cache;
    auto plain = std::make_shared<net::VniState>(vpc, 1, false);
    BOOST_TEST((cache.accept(entry_for(remote, 5), plain, {}, wall).error() == R::wrong_question));
}

BOOST_AUTO_TEST_CASE(an_older_answer_is_fresh_unless_a_delta_touched_it,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    // 9 -> 10 gives the stream NIC 10.0.1.7; 10 -> 11 moves 10.0.1.5 to it.
    BOOST_REQUIRE(rig.submit(delta(9, 10, {st::ipv4_address({10, 0, 1, 7}, own)})) ==
                  net::StreamSubmit::delta_applied);
    BOOST_TEST(rig.accept(entry_for(remote, 5, 9)).has_value());
    BOOST_TEST(rig.cache.size() == 1U);

    Rig moved;
    BOOST_REQUIRE(moved.submit(delta(9, 10, {st::ipv4_address({10, 0, 1, 5}, own)})) ==
                  net::StreamSubmit::delta_applied);
    // The stream now owns 10.0.1.5: an answer from before is stale.
    BOOST_TEST((moved.accept(entry_for(remote, 5, 9)).error() == net::LookupRefusal::stale));
    // One at the stream's sequence is judged on what it says.
    BOOST_TEST((moved.accept(entry_for(remote, 5, 10)).error() == net::LookupRefusal::conflict));

    // Past the log's reach an older answer is stale whatever it says.
    Rig short_log{net::LookupCacheConfig{.change_log = 1}};
    BOOST_REQUIRE(short_log.submit(delta(9, 10, {st::ipv4_address({10, 0, 1, 7}, own)})) ==
                  net::StreamSubmit::delta_applied);
    BOOST_REQUIRE(short_log.submit(delta(10, 11, {st::ipv4_address({10, 0, 1, 8}, own)})) ==
                  net::StreamSubmit::delta_applied);
    BOOST_TEST((short_log.accept(entry_for(remote, 5, 9)).error() == net::LookupRefusal::stale));
    BOOST_TEST(short_log.accept(entry_for(remote, 5, 10)).has_value());
}

BOOST_AUTO_TEST_CASE(a_delta_drops_what_it_touches,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    BOOST_REQUIRE(rig.accept(entry_for(remote, 5)).has_value());
    BOOST_REQUIRE(rig.accept(entry_for(0x12, 6)).has_value());
    // A delta elsewhere is applied to the view; both answers stay.
    BOOST_REQUIRE(rig.submit(delta(9, 10, {st::ipv4_address({10, 0, 1, 7}, own)})) ==
                  net::StreamSubmit::delta_applied);
    BOOST_TEST(rig.cache.size() == 2U);
    BOOST_TEST(
        (rig.published->owner4({std::byte{10}, std::byte{0}, std::byte{1}, std::byte{7}}) == own));
    BOOST_TEST(rig.published->nic(remote) != nullptr);
    BOOST_TEST(rig.published->sequence() == 10U);
    BOOST_TEST(rig.cache.counters().rebuilt == 0U);

    // The stream takes 10.0.1.5: NIC 0x11's answer goes, 0x12's stays.
    BOOST_REQUIRE(rig.submit(delta(10, 11, {st::ipv4_address({10, 0, 1, 5}, own)})) ==
                  net::StreamSubmit::delta_applied);
    BOOST_TEST(rig.cache.size() == 1U);
    BOOST_TEST(!rig.cache.contains(vpc, remote));
    BOOST_TEST(rig.cache.contains(vpc, 0x12));
    BOOST_TEST(rig.published->nic(remote) == nullptr);
    BOOST_TEST(
        (rig.published->owner4({std::byte{10}, std::byte{0}, std::byte{1}, std::byte{5}}) == own));
    BOOST_TEST(rig.last.nics == std::vector<std::uint64_t>{remote});
    BOOST_TEST(rig.cache.counters().invalidated == 1U);

    // The stream gives 0x12's MAC to its own NIC: the view no longer
    // checks, and is rebuilt without the answer.
    BOOST_REQUIRE(rig.submit(delta(11, 12, {st::nic_binding(own, subnet, 9, 0x12)})) ==
                  net::StreamSubmit::delta_applied);
    BOOST_TEST(rig.cache.size() == 0U);
    BOOST_TEST(rig.cache.view(vpc) == nullptr);
    BOOST_TEST(rig.published == rig.stream());
    BOOST_TEST(rig.cache.counters().rebuilt == 1U);

    // A snapshot drops every answer, and is published whole.
    BOOST_REQUIRE(rig.accept(entry_for(remote, 6, 12)).has_value());
    auto s = snapshot();
    s.to_sequence = 20;
    s.snapshot_id = 0x5B;
    BOOST_REQUIRE(rig.submit(s) == net::StreamSubmit::snapshot_applied);
    BOOST_TEST(rig.cache.size() == 0U);
    BOOST_TEST(rig.last.whole);
}

BOOST_AUTO_TEST_CASE(answers_expire, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    BOOST_REQUIRE(rig.accept(entry_for(remote, 5)).has_value());  // 60 s
    // not_after 10 s away.
    BOOST_REQUIRE(rig.accept(entry_for(0x12, 6), 1'798'761'600'000 - 10'000).has_value());
    BOOST_TEST(rig.cache.expire(rig.now + 9s).empty());
    auto out = rig.cache.expire(rig.now + 10s);
    BOOST_REQUIRE_EQUAL(out.size(), 1U);
    BOOST_TEST(out.front().nics == std::vector<std::uint64_t>{0x12});
    BOOST_TEST(out.front().state->nic(0x12) == nullptr);
    BOOST_TEST(out.front().state->nic(remote) != nullptr);
    out = rig.cache.expire(rig.now + 60s);
    BOOST_REQUIRE_EQUAL(out.size(), 1U);
    BOOST_TEST(out.front().state == rig.stream());
    BOOST_TEST(rig.cache.size() == 0U);
    BOOST_TEST(rig.cache.counters().expired == 2U);
}

BOOST_AUTO_TEST_CASE(the_budget_evicts_the_soonest_to_expire,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig{net::LookupCacheConfig{.entries = 2}};
    BOOST_REQUIRE(rig.accept(entry_for(remote, 5)).has_value());
    BOOST_REQUIRE(rig.accept(entry_for(0x12, 6), 1'798'761'600'000 - 10'000).has_value());
    const auto r = rig.accept(entry_for(0x13, 7));
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(r->back().nics == (std::vector<std::uint64_t>{0x12, 0x13}));
    BOOST_TEST(rig.cache.size() == 2U);
    BOOST_TEST(!rig.cache.contains(vpc, 0x12));
    BOOST_TEST(rig.published->nic(0x12) == nullptr);
    BOOST_TEST(rig.published->nic(0x13) != nullptr);
    BOOST_TEST(rig.cache.counters().evicted == 1U);
    // A newer answer for a cached NIC replaces it in place.
    auto again = entry_for(remote, 8);
    BOOST_REQUIRE(rig.accept(again).has_value());
    BOOST_TEST(rig.cache.size() == 2U);
    BOOST_TEST(!rig.published->owner4({std::byte{10}, std::byte{0}, std::byte{1}, std::byte{5}}));
    BOOST_TEST((rig.published->owner4({std::byte{10}, std::byte{0}, std::byte{1}, std::byte{8}}) ==
                remote));
}

BOOST_AUTO_TEST_CASE(negative_answers, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Rig rig;
    const net::LookupDestination d{.vni = vpc, .query = proto::lookup_ipv4(ip4(10, 0, 1, 9))};
    auto e = st::lookup_entry(d.query);
    e.records.clear();
    const auto r = rig.accept(e);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(r->empty());
    BOOST_TEST(rig.cache.negative(d, rig.now));
    BOOST_TEST(rig.cache.size() == 0U);
    // Kept for negative_ttl (5 s) at most.
    BOOST_TEST(!rig.cache.negative(d, rig.now + 5s));
    // A delta touching any address drops it, and makes older ones stale.
    BOOST_REQUIRE(rig.accept(e).has_value());
    BOOST_REQUIRE(rig.submit(delta(9, 10, {st::ipv4_address({10, 0, 1, 7}, own)})) ==
                  net::StreamSubmit::delta_applied);
    BOOST_TEST(!rig.cache.negative(d, rig.now));
    BOOST_TEST((rig.accept(e).error() == net::LookupRefusal::stale));
    // Settings alone leave it be.
    e.sequence = 10;
    BOOST_REQUIRE(rig.accept(e).has_value());
    BOOST_REQUIRE(rig.submit(delta(10, 11, {st::security_group(0x52)})) ==
                  net::StreamSubmit::delta_applied);
    BOOST_TEST(rig.cache.negative(d, rig.now));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(held)

BOOST_AUTO_TEST_CASE(packets_wait_within_their_bounds,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    using H = net::LookupCache::Hold;
    Rig rig{net::LookupCacheConfig{.held = 6}};
    const net::LookupDestination a{.vni = vpc, .query = proto::lookup_ipv4(ip4(10, 0, 1, 5))};
    const net::LookupDestination b{.vni = vpc, .query = proto::lookup_ipv4(ip4(10, 0, 1, 6))};
    const net::LookupDestination c{.vni = vpc, .query = proto::lookup_nic(0x13)};
    BOOST_TEST((rig.cache.hold(a, tx(1), rig.now) == H::first));
    for (std::uint8_t i = 2; i <= 4; ++i) {
        BOOST_TEST((rig.cache.hold(a, tx(i), rig.now) == H::joined));
    }
    BOOST_TEST((rig.cache.hold(a, tx(5), rig.now) == H::dropped));  // 4 per destination
    BOOST_TEST((rig.cache.hold(b, tx(6), rig.now + 50ms) == H::first));
    BOOST_TEST((rig.cache.hold(c, tx(7), rig.now + 50ms) == H::first));
    BOOST_TEST((rig.cache.hold(c, tx(8), rig.now) == H::dropped));  // 6 across the role
    BOOST_TEST(rig.cache.held_count() == 6U);
    BOOST_TEST(rig.cache.waiting(a));
    BOOST_TEST((rig.cache.next_deadline() == rig.now + 100ms));

    // The answer for a releases its packets, in order, and what the view
    // now places besides (c: NIC 0x13 answered for another question).
    BOOST_REQUIRE(rig.accept(entry_for(remote, 5)).has_value());
    BOOST_REQUIRE(rig.accept(entry_for(0x13, 7)).has_value());
    auto out = rig.cache.release(vpc, *rig.published, a.query);
    BOOST_REQUIRE_EQUAL(out.size(), 5U);
    BOOST_TEST((out.front().frame.front() == std::byte{1}));
    BOOST_TEST((out.back().frame.front() == std::byte{7}));
    BOOST_TEST(rig.cache.held_count() == 1U);
    BOOST_TEST(!rig.cache.waiting(c));

    // b times out 100 ms after it was first held.
    BOOST_TEST(rig.cache.expire_held(rig.now + 149ms) == 0U);
    BOOST_TEST(rig.cache.expire_held(rig.now + 150ms) == 1U);
    BOOST_TEST(rig.cache.held_count() == 0U);
    BOOST_TEST(rig.cache.counters().queue_drop == 3U);
    BOOST_TEST(!rig.cache.next_deadline().has_value());

    // A failed lookup drops its destination's packets; forget drops a VNI's.
    BOOST_TEST((rig.cache.hold(b, tx(9), rig.now) == H::first));
    BOOST_TEST(rig.cache.drop(b) == 1U);
    BOOST_TEST((rig.cache.hold(b, tx(10), rig.now) == H::first));
    rig.cache.forget(vpc);
    BOOST_TEST(rig.cache.held_count() == 0U);
    BOOST_TEST(rig.cache.size() == 0U);
    BOOST_TEST(rig.cache.counters().queue_drop == 5U);
}

BOOST_AUTO_TEST_SUITE_END()
