// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/server-provisioning/ task 2 and Requirement 7.2: helm's
// enrollment states, every transition tried from every state, and the
// state kept in the sealed store.

#define BOOST_TEST_MODULE enrollment_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "helm/enrollment.hpp"
#include "helm/flash.hpp"
#include "helm/sealed_store.hpp"
#include "helm/store_anchor.hpp"

namespace {

namespace helm = ak::helm;
using helm::EnrollmentError;
using helm::EnrollmentEvent;
using helm::EnrollmentState;

constexpr std::uint64_t flash_size = std::uint64_t{1} << 20;
constexpr std::uint64_t server = 7;

constexpr std::array states{EnrollmentState::unenrolled, EnrollmentState::enrolling,
                            EnrollmentState::enrolled, EnrollmentState::decommissioning};
constexpr std::array events{EnrollmentEvent::begin,        EnrollmentEvent::complete,
                            EnrollmentEvent::abort,        EnrollmentEvent::renew,
                            EnrollmentEvent::decommission, EnrollmentEvent::decommissioned};

// The design's table, written out independently of next_state().
auto expected(EnrollmentState from, EnrollmentEvent e) -> std::optional<EnrollmentState> {
    const std::array<std::pair<std::pair<EnrollmentState, EnrollmentEvent>, EnrollmentState>, 6>
        table{{{{EnrollmentState::unenrolled, EnrollmentEvent::begin}, EnrollmentState::enrolling},
               {{EnrollmentState::enrolling, EnrollmentEvent::complete}, EnrollmentState::enrolled},
               {{EnrollmentState::enrolling, EnrollmentEvent::abort}, EnrollmentState::unenrolled},
               {{EnrollmentState::enrolled, EnrollmentEvent::renew}, EnrollmentState::enrolled},
               {{EnrollmentState::enrolled, EnrollmentEvent::decommission},
                EnrollmentState::decommissioning},
               {{EnrollmentState::decommissioning, EnrollmentEvent::decommissioned},
                EnrollmentState::unenrolled}}};
    for (const auto& [key, to] : table) {
        if (key.first == from && key.second == e) {
            return to;
        }
    }
    return std::nullopt;
}

auto ephemeral_anchor() -> std::unique_ptr<helm::SoftwareStoreAnchor> {
    auto a = helm::SoftwareStoreAnchor::ephemeral();
    BOOST_REQUIRE(a.has_value());
    return std::move(*a);
}

auto open_store(helm::Flash& f, helm::StoreAnchor& a) -> helm::SealedStore {
    auto s = helm::SealedStore::open(f, a);
    BOOST_REQUIRE(s.has_value());
    return std::move(*s);
}

// Drives an Enrollment into `target` through legal events.
auto reach(helm::Enrollment& e, EnrollmentState target) -> void {
    switch (target) {
        case EnrollmentState::unenrolled:
            return;
        case EnrollmentState::enrolling:
            BOOST_REQUIRE(e.apply(EnrollmentEvent::begin).has_value());
            return;
        case EnrollmentState::enrolled:
            reach(e, EnrollmentState::enrolling);
            BOOST_REQUIRE(e.apply(EnrollmentEvent::complete, server).has_value());
            return;
        case EnrollmentState::decommissioning:
            reach(e, EnrollmentState::enrolled);
            BOOST_REQUIRE(e.apply(EnrollmentEvent::decommission).has_value());
            return;
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_table_is_exactly_the_design) {
    for (const auto s : states) {
        for (const auto e : events) {
            BOOST_TEST((helm::next_state(s, e) == expected(s, e)),
                       helm::to_string(s) << " + " << helm::to_string(e));
        }
    }
}

// Requirement 7.2: every event from every state, on a stored enrollment,
// either moves as the table says (and is kept) or is refused with
// nothing changed, in memory or in the store.
BOOST_AUTO_TEST_CASE(every_transition_from_every_state) {
    for (const auto s : states) {
        for (const auto e : events) {
            helm::MemoryFlash flash{flash_size};
            auto anchor = ephemeral_anchor();
            auto store = open_store(flash, *anchor);
            helm::Enrollment en{&store};
            reach(en, s);
            const auto before_id = en.server_id();
            const auto got = en.apply(e, e == EnrollmentEvent::complete ? server + 1 : 0);
            const auto want = expected(s, e);
            const auto label = std::string{helm::to_string(s)} + " + " + helm::to_string(e);
            if (!want) {
                BOOST_TEST((got.error() == EnrollmentError::illegal_transition), label);
                BOOST_TEST((en.state() == s), label);
                BOOST_TEST(en.server_id() == before_id, label);
            } else {
                BOOST_TEST((got.value() == *want), label);
            }
            helm::Enrollment reloaded{&store};
            BOOST_REQUIRE(reloaded.load().has_value());
            BOOST_TEST((reloaded.state() == en.state()), label);
            BOOST_TEST(reloaded.server_id() == en.server_id(), label);
            // A server ID exactly while enrolled or decommissioning.
            const bool holds = en.state() == EnrollmentState::enrolled ||
                               en.state() == EnrollmentState::decommissioning;
            BOOST_TEST((en.server_id() != 0) == holds, label);
        }
    }
}

BOOST_AUTO_TEST_CASE(complete_needs_a_server_id_and_the_whole_cycle_returns_to_unenrolled) {
    helm::Enrollment en{nullptr};
    BOOST_TEST(!en.enrolled());
    BOOST_REQUIRE(en.apply(EnrollmentEvent::begin).has_value());
    BOOST_TEST((en.apply(EnrollmentEvent::complete, 0).error() == EnrollmentError::zero_server_id));
    BOOST_TEST((en.state() == EnrollmentState::enrolling));
    BOOST_TEST((en.apply(EnrollmentEvent::abort).value() == EnrollmentState::unenrolled));
    reach(en, EnrollmentState::enrolled);
    BOOST_TEST(en.enrolled());
    BOOST_TEST(en.server_id() == server);
    BOOST_TEST((en.apply(EnrollmentEvent::renew).value() == EnrollmentState::enrolled));
    BOOST_TEST(en.server_id() == server);
    BOOST_REQUIRE(en.apply(EnrollmentEvent::decommission).has_value());
    BOOST_TEST(en.server_id() == server);
    BOOST_TEST((en.apply(EnrollmentEvent::decommissioned).value() == EnrollmentState::unenrolled));
    BOOST_TEST(en.server_id() == 0U);
}

BOOST_AUTO_TEST_CASE(a_bad_record_is_refused) {
    const helm::EnrollmentRecord good{.state = EnrollmentState::enrolled, .server_id = server};
    const auto bytes = helm::encode_enrollment(good);
    BOOST_REQUIRE(bytes.has_value());
    BOOST_TEST(bytes->size() == helm::enrollment_record_size);
    BOOST_TEST((helm::decode_enrollment(*bytes).value() == good));
    // The server ID goes with the state.
    BOOST_TEST(
        (helm::encode_enrollment({.state = EnrollmentState::enrolled, .server_id = 0}).error() ==
         EnrollmentError::corrupt));
    BOOST_TEST(
        (helm::encode_enrollment({.state = EnrollmentState::unenrolled, .server_id = 3}).error() ==
         EnrollmentError::corrupt));
    for (const std::size_t at : {std::size_t{0}, std::size_t{4}, std::size_t{6}, std::size_t{7}}) {
        auto b = *bytes;
        b[at] = std::byte{0x7F};
        BOOST_TEST((helm::decode_enrollment(b).error() == EnrollmentError::corrupt), at);
    }
    auto b = *bytes;
    b.pop_back();
    BOOST_TEST((helm::decode_enrollment(b).error() == EnrollmentError::corrupt));

    // A corrupt stored record leaves helm unenrolled, and says so.
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    auto store = open_store(flash, *anchor);
    BOOST_REQUIRE(store.put(helm::enrollment_object, b).has_value());
    helm::Enrollment en{&store};
    BOOST_TEST((en.load().error() == EnrollmentError::corrupt));
    BOOST_TEST((en.state() == EnrollmentState::unenrolled));
    BOOST_TEST(std::string_view{helm::to_string(EnrollmentError::store_failed)} == "store failed");
}
