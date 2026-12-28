// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/cold-start/ Requirement 6 (task 3): the boot epoch and the
// command sequence floor that keep an envelope captured before a power
// cycle from being accepted after it. The provisioning frame helm hands
// hull, the epoch counter, and the sequence number recorded in the sealed
// store across power loss.

#define BOOST_TEST_MODULE boot_state_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "helm/boot_state.hpp"
#include "helm/flash.hpp"
#include "helm/sealed_store.hpp"
#include "helm/store_anchor.hpp"
#include "proto/provisioning.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using helm::Counter;
using proto::DecodeError;

namespace {

constexpr std::uint64_t flash_size = 64 * 1024;
constexpr std::uint64_t server = 42;

auto ephemeral_anchor() -> std::unique_ptr<helm::SoftwareStoreAnchor> {
    auto a = helm::SoftwareStoreAnchor::ephemeral();
    BOOST_REQUIRE(a.has_value());
    return std::move(*a);
}

// The same secure element after power returns.
auto clone(helm::StoreAnchor& a) -> std::unique_ptr<helm::SoftwareStoreAnchor> {
    helm::SoftwareStoreAnchor::State s;
    auto key = a.store_key();
    BOOST_REQUIRE(key.has_value());
    std::ranges::copy(key->span(), s.key.span().begin());
    for (std::size_t i = 0; i < helm::counter_count; ++i) {
        s.counters.at(i) = a.counter(static_cast<Counter>(i)).value();
    }
    return std::make_unique<helm::SoftwareStoreAnchor>(std::nullopt, std::move(s));
}

auto open_store(helm::Flash& f, helm::StoreAnchor& a) -> helm::SealedStore {
    auto s = helm::SealedStore::open(f, a);
    BOOST_REQUIRE(s.has_value());
    return std::move(*s);
}

auto frame_bytes(std::initializer_list<int> v) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (int b : v) {
        out.push_back(static_cast<std::byte>(b));
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(provisioning_frame, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(encodes_to_the_documented_layout) {
    const proto::Provisioning p{
        .server_id = 0x0102'0304'0506'0708, .boot_epoch = 3, .sequence_floor = 0x1234};
    const auto bytes = proto::encode_provisioning(p);
    BOOST_TEST_REQUIRE(bytes.has_value());
    const auto want =
        frame_bytes({'A', 'K', 'P', 'V', 1, 0, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
                     3,   0,   0,   0,   0, 0, 0, 0, 0x34, 0x12, 0,    0,    0,    0,    0,    0});
    BOOST_TEST((*bytes == want));
    BOOST_TEST(bytes->size() == proto::provisioning_size);
    BOOST_TEST(proto::is_provisioning_frame(*bytes));
    const auto back = proto::decode_provisioning(*bytes);
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST((*back == p));
}

// dpu-profiles task 1: byte 0x06 names the mailbox transport, and 0
// (BAR0) is what every frame written before the field meant.
BOOST_AUTO_TEST_CASE(carries_the_mailbox_transport) {
    const proto::Provisioning p{.server_id = 7,
                                .boot_epoch = 2,
                                .sequence_floor = 9,
                                .mailbox = proto::MailboxTransport::ethernet};
    auto bytes = proto::encode_provisioning(p);
    BOOST_TEST_REQUIRE(bytes.has_value());
    BOOST_TEST((bytes->at(6) == std::byte{1}));
    BOOST_TEST((bytes->at(7) == std::byte{0}));
    BOOST_TEST((*proto::decode_provisioning(*bytes) == p));

    const auto bar0 = *proto::encode_provisioning({.server_id = 7, .boot_epoch = 2});
    BOOST_TEST((bar0.at(6) == std::byte{0}));
    BOOST_TEST((proto::decode_provisioning(bar0)->mailbox == proto::MailboxTransport::bar0));

    bytes->at(6) = std::byte{2};
    BOOST_TEST((proto::decode_provisioning(*bytes).error() == DecodeError::unknown_value));
    BOOST_TEST(
        (proto::encode_provisioning(
             {.server_id = 7, .boot_epoch = 2, .mailbox = static_cast<proto::MailboxTransport>(2)})
             .error() == DecodeError::unknown_value));
}

// kythira fleet-cells task 3c: version 2 adds the cell, and only a frame
// with a cell uses it.
BOOST_AUTO_TEST_CASE(a_cell_makes_version_2) {
    const proto::Provisioning p{
        .server_id = 7, .boot_epoch = 3, .sequence_floor = 9, .cell_id = 0x0A0B0C0D};
    const auto bytes = proto::encode_provisioning(p);
    BOOST_TEST_REQUIRE(bytes.has_value());
    BOOST_TEST(bytes->size() == proto::provisioning_cell_size);
    BOOST_TEST((bytes->at(4) == std::byte{2}));
    BOOST_TEST(proto::provisioning_frame_size(*bytes) == proto::provisioning_cell_size);
    const auto tail = std::span{*bytes}.subspan(proto::provisioning_size);
    BOOST_TEST((std::vector<std::byte>(tail.begin(), tail.end()) ==
                frame_bytes({0x0D, 0x0C, 0x0B, 0x0A, 0, 0, 0, 0})));
    const auto back = proto::decode_provisioning(*bytes);
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST((*back == p));

    // Cell 0 (a deployment with no cells) is still a cell.
    const auto zero = proto::encode_provisioning({.server_id = 7, .boot_epoch = 3, .cell_id = 0});
    BOOST_TEST_REQUIRE(zero.has_value());
    BOOST_TEST(zero->size() == proto::provisioning_cell_size);
    BOOST_TEST(proto::decode_provisioning(*zero)->cell_id.value_or(1) == 0U);
    // Without one the frame is version 1, exactly as before cells.
    const auto none = proto::encode_provisioning({.server_id = 7, .boot_epoch = 3});
    BOOST_TEST_REQUIRE(none.has_value());
    BOOST_TEST(none->size() == proto::provisioning_size);
    BOOST_TEST(!proto::decode_provisioning(*none)->cell_id.has_value());

    const auto error = [](std::vector<std::byte> b) {
        const auto r = proto::decode_provisioning(b);
        BOOST_REQUIRE(!r.has_value());
        return r.error();
    };
    auto b = *bytes;
    b.back() = std::byte{1};
    BOOST_TEST((error(b) == DecodeError::reserved_not_zero));
    BOOST_TEST((error({bytes->begin(), bytes->end() - 1}) == DecodeError::truncated));
    b = *bytes;
    b.push_back(std::byte{0});
    BOOST_TEST((error(b) == DecodeError::trailing_bytes));
}

// hull-host-agent task 12: version 3 carries a storage host's service VM
// lines after the version 2 head, with or without a cell.
BOOST_AUTO_TEST_CASE(a_service_layout_makes_version_3) {
    const std::string layout =
        "service-vm khold cpus 8-10 mem 8192M drives S1,S2 net vf 0000:41:00.0/3\n"
        "service-vm-mixed\n";
    const proto::Provisioning p{
        .server_id = 7, .boot_epoch = 3, .sequence_floor = 9, .layout = layout};
    const auto bytes = proto::encode_provisioning(p);
    BOOST_TEST_REQUIRE(bytes.has_value());
    BOOST_TEST(bytes->size() == proto::provisioning_cell_size + layout.size());
    BOOST_TEST((bytes->at(4) == std::byte{3}));
    BOOST_TEST(proto::provisioning_frame_size(*bytes) == bytes->size());
    // Only the head is needed to size it; with less than the version 2
    // head the length is unknown, and the size is that head's.
    BOOST_TEST(proto::provisioning_frame_size(std::span{*bytes}.first(0x28)) == bytes->size());
    BOOST_TEST(proto::provisioning_frame_size(std::span{*bytes}.first(0x20)) ==
               proto::provisioning_cell_size);
    const auto mid = std::span{*bytes}.subspan(0x20, 8);
    BOOST_TEST((std::vector<std::byte>(mid.begin(), mid.end()) ==
                frame_bytes({0, 0, 0, 0, static_cast<int>(layout.size()), 0, 0, 0})));
    BOOST_TEST((*proto::decode_provisioning(*bytes) == p));

    proto::Provisioning cell = p;
    cell.cell_id = 0;  // cell 0 is still a cell: the flag says so
    const auto with_cell = proto::encode_provisioning(cell);
    BOOST_TEST_REQUIRE(with_cell.has_value());
    BOOST_TEST((with_cell->at(0x26) == std::byte{1}));
    BOOST_TEST((*proto::decode_provisioning(*with_cell) == cell));
    cell.cell_id = 0x0A0B0C0D;
    BOOST_TEST((*proto::decode_provisioning(*proto::encode_provisioning(cell)) == cell));

    // A cell word without the flag, an unknown flag, the reserved byte.
    for (const auto& [at, v] : {std::pair{0x20, 1}, {0x26, 2}, {0x27, 1}}) {
        auto bad = *bytes;
        bad.at(static_cast<std::size_t>(at)) = static_cast<std::byte>(v);
        BOOST_TEST((proto::decode_provisioning(bad).error() == DecodeError::reserved_not_zero));
    }
    // A length of 0 or past the limit leaves just the head.
    for (const std::size_t len : {std::size_t{0}, proto::max_layout_size + 1}) {
        auto bad = *bytes;
        bad.resize(proto::provisioning_cell_size);
        bad.at(0x24) = static_cast<std::byte>(len & 0xFFU);
        bad.at(0x25) = static_cast<std::byte>(len >> 8U);
        BOOST_TEST(proto::provisioning_frame_size(bad) == proto::provisioning_cell_size);
        BOOST_TEST((proto::decode_provisioning(bad).error() == DecodeError::bad_service_vm));
    }
    // Cut short, or with a byte too many.
    auto shorter = *bytes;
    shorter.pop_back();
    BOOST_TEST((proto::decode_provisioning(shorter).error() == DecodeError::truncated));
    auto longer = *bytes;
    longer.push_back(std::byte{'\n'});
    BOOST_TEST((proto::decode_provisioning(longer).error() == DecodeError::trailing_bytes));
    // Text only, and the last line ends.
    for (const std::string& text : {std::string{"service-vm\tkhold\n"}, std::string{"a\0b\n", 4},
                                    std::string{"no newline"}, std::string{"\x7f\n"}}) {
        proto::Provisioning q = p;
        q.layout = text;
        BOOST_TEST((proto::encode_provisioning(q).error() == DecodeError::bad_text));
        auto raw = *bytes;
        raw.resize(proto::provisioning_cell_size);
        raw.at(0x24) = static_cast<std::byte>(text.size());
        for (const char c : text) {
            raw.push_back(static_cast<std::byte>(c));
        }
        BOOST_TEST((proto::decode_provisioning(raw).error() == DecodeError::bad_text));
    }
    proto::Provisioning big = p;
    big.layout = std::string(proto::max_layout_size, 'x');
    big.layout.back() = '\n';
    BOOST_TEST(proto::encode_provisioning(big).has_value());
    big.layout.insert(0, "x");
    BOOST_TEST((proto::encode_provisioning(big).error() == DecodeError::bad_service_vm));
}

// .kiro/specs/host-model-profiles/ Requirement 3.1: a frame that names a
// model profile is version 4, with or without a service layout.
BOOST_AUTO_TEST_CASE(a_model_profile_makes_version_4) {
    proto::ImageDigest digest{};
    for (std::size_t i = 0; i < digest.size(); ++i) {
        digest.at(i) = static_cast<std::byte>(0xA0 + i);
    }
    const proto::Provisioning p{
        .server_id = 7, .boot_epoch = 3, .sequence_floor = 9, .profile_sha256 = digest};
    const auto bytes = proto::encode_provisioning(p);
    BOOST_TEST_REQUIRE(bytes.has_value());
    BOOST_TEST(bytes->size() == proto::provisioning_profile_size);
    BOOST_TEST(bytes->size() == 0x48U);
    BOOST_TEST((bytes->at(4) == std::byte{4}));
    BOOST_TEST((bytes->at(0x28) == std::byte{0xA0}));
    BOOST_TEST((bytes->at(0x47) == std::byte{0xBF}));
    // The length word is zero: a version 4 frame need not carry a layout.
    BOOST_TEST((bytes->at(0x24) == std::byte{0}));
    BOOST_TEST(proto::provisioning_frame_size(*bytes) == bytes->size());
    BOOST_TEST(proto::provisioning_frame_size(std::span{*bytes}.first(0x28)) == bytes->size());
    BOOST_TEST(proto::provisioning_frame_size(std::span{*bytes}.first(0x20)) ==
               proto::provisioning_profile_size);
    BOOST_TEST((*proto::decode_provisioning(*bytes) == p));

    // With a layout and a cell: the layout follows the digest.
    proto::Provisioning q = p;
    q.layout = "service-vm khold cpus 8-10 mem 8192M drives S1 net vf 0000:41:00.0/3\n";
    q.cell_id = 5;
    const auto with = proto::encode_provisioning(q);
    BOOST_TEST_REQUIRE(with.has_value());
    BOOST_TEST(with->size() == proto::provisioning_profile_size + q.layout.size());
    BOOST_TEST((with->at(0x26) == std::byte{1}));
    BOOST_TEST((with->at(0x48) == std::byte{'s'}));
    BOOST_TEST(proto::provisioning_frame_size(std::span{*with}.first(0x28)) == with->size());
    BOOST_TEST((*proto::decode_provisioning(*with) == q));

    // An all-zero digest is no profile, and is refused both ways.
    proto::Provisioning zero = p;
    zero.profile_sha256 = proto::ImageDigest{};
    BOOST_TEST((proto::encode_provisioning(zero).error() == DecodeError::bad_model_profile));
    auto raw = *bytes;
    std::fill(raw.begin() + 0x28, raw.begin() + 0x48, std::byte{0});
    BOOST_TEST((proto::decode_provisioning(raw).error() == DecodeError::bad_model_profile));
    // A layout length past the limit leaves just the fixed part.
    raw = *bytes;
    raw.at(0x24) = static_cast<std::byte>((proto::max_layout_size + 1) & 0xFFU);
    raw.at(0x25) = static_cast<std::byte>((proto::max_layout_size + 1) >> 8U);
    BOOST_TEST(proto::provisioning_frame_size(raw) == proto::provisioning_profile_size);
    BOOST_TEST((proto::decode_provisioning(raw).error() == DecodeError::bad_service_vm));
    // Cut short, or with a byte too many (the profile is not part of the frame).
    auto shorter = *bytes;
    shorter.pop_back();
    BOOST_TEST((proto::decode_provisioning(shorter).error() == DecodeError::truncated));
    auto longer = *bytes;
    longer.push_back(std::byte{'A'});
    BOOST_TEST((proto::decode_provisioning(longer).error() == DecodeError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(a_zero_floor_is_valid) {
    const auto bytes = proto::encode_provisioning({.server_id = 1, .boot_epoch = 1});
    BOOST_TEST_REQUIRE(bytes.has_value());
    BOOST_TEST(proto::decode_provisioning(*bytes)->sequence_floor == 0U);
}

BOOST_AUTO_TEST_CASE(refuses_bad_frames) {
    const auto good =
        *proto::encode_provisioning({.server_id = 7, .boot_epoch = 2, .sequence_floor = 9});
    const auto error = [](std::vector<std::byte> b) {
        const auto r = proto::decode_provisioning(b);
        BOOST_REQUIRE(!r.has_value());
        return r.error();
    };
    BOOST_TEST((error({good.begin(), good.end() - 1}) == DecodeError::truncated));
    auto longer = good;
    longer.push_back(std::byte{0});
    BOOST_TEST((error(longer) == DecodeError::trailing_bytes));
    auto b = good;
    b.at(3) = std::byte{'W'};
    BOOST_TEST((error(b) == DecodeError::bad_magic));
    BOOST_TEST(!proto::is_provisioning_frame(b));
    b = good;
    b.at(4) = std::byte{5};
    BOOST_TEST((error(b) == DecodeError::bad_version));
    b = good;
    b.at(4) = std::byte{4};  // version 4 is longer too
    BOOST_TEST((error(b) == DecodeError::truncated));
    b = good;
    b.at(4) = std::byte{3};  // version 3 is longer too
    BOOST_TEST((error(b) == DecodeError::truncated));
    b = good;
    b.at(4) = std::byte{2};  // version 2 is longer
    BOOST_TEST((error(b) == DecodeError::truncated));
    b = good;
    b.at(7) = std::byte{1};
    BOOST_TEST((error(b) == DecodeError::reserved_not_zero));
    b = good;
    std::fill(b.begin() + 0x08, b.begin() + 0x10, std::byte{0});
    BOOST_TEST((error(b) == DecodeError::bad_server_id));
    b = good;
    std::fill(b.begin() + 0x10, b.begin() + 0x18, std::byte{0});
    BOOST_TEST((error(b) == DecodeError::bad_id));

    BOOST_TEST((proto::encode_provisioning({.server_id = 0, .boot_epoch = 1}).error() ==
                DecodeError::bad_server_id));
    BOOST_TEST((proto::encode_provisioning({.server_id = 1, .boot_epoch = 0}).error() ==
                DecodeError::bad_id));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(boot_state, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(every_boot_gets_a_new_epoch_that_survives_power_loss) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    {
        auto store = open_store(flash, *anchor);
        const auto first = helm::begin_host_boot(store, *anchor, server);
        BOOST_TEST_REQUIRE(first.has_value());
        BOOST_TEST(first->server_id == server);
        BOOST_TEST(first->boot_epoch == 1U);
        BOOST_TEST(first->sequence_floor == 0U);
        BOOST_TEST(helm::begin_host_boot(store, *anchor, server)->boot_epoch == 2U);
    }
    // Power lost: the epoch lives in the secure element, not the flash.
    auto after = clone(*anchor);
    auto store = open_store(flash, *after);
    BOOST_TEST(helm::begin_host_boot(store, *after, server)->boot_epoch == 3U);
    BOOST_TEST(after->counter(Counter::boot_epoch).value() == 3U);
}

BOOST_AUTO_TEST_CASE(the_recorded_sequence_becomes_the_next_boots_floor) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    {
        auto store = open_store(flash, *anchor);
        const auto floor = helm::load_sequence_floor(store);
        BOOST_TEST_REQUIRE(floor.has_value());
        BOOST_TEST(*floor == 0U);
        helm::StoreSequenceRecorder rec{store, *floor};
        BOOST_TEST(rec.record(5));
        BOOST_TEST(rec.record(9));
        // Not above the last recorded: already covered, nothing written.
        const auto version = store.version();
        BOOST_TEST(rec.record(7));
        BOOST_TEST(rec.record(9));
        BOOST_TEST(store.version() == version);
        BOOST_TEST(rec.recorded() == 9U);
    }
    auto after = clone(*anchor);
    auto store = open_store(flash, *after);
    BOOST_TEST(helm::load_sequence_floor(store).value() == 9U);
    const auto p = helm::begin_host_boot(store, *after, server);
    BOOST_TEST_REQUIRE(p.has_value());
    BOOST_TEST(p->sequence_floor == 9U);
    // The frame hull gets carries it.
    const auto bytes = proto::encode_provisioning(*p);
    BOOST_TEST(proto::decode_provisioning(*bytes)->sequence_floor == 9U);
}

BOOST_AUTO_TEST_CASE(a_record_cut_by_power_loss_keeps_the_previous_floor) {
    // Each store commit makes several writes; cut every one of the second
    // record's in turn. Either the new number is kept or the old one is;
    // never anything else, and recording reports the failure.
    for (std::uint64_t cut = 0;; ++cut) {
        helm::MemoryFlash flash{flash_size};
        auto anchor = ephemeral_anchor();
        std::uint64_t writes_before = 0;
        {
            auto store = open_store(flash, *anchor);
            helm::StoreSequenceRecorder rec{store, 0};
            BOOST_REQUIRE(rec.record(10));
        }
        helm::FaultInjectingFlash faulty{flash, cut};
        auto mid = clone(*anchor);
        bool recorded = false;
        {
            auto store = open_store(faulty, *mid);
            writes_before = faulty.writes();
            helm::StoreSequenceRecorder rec{store, 10};
            recorded = rec.record(20);
            if (!recorded) {
                BOOST_TEST(rec.failures() == 1U);
                BOOST_TEST(rec.recorded() == 10U);
            }
        }
        auto after = clone(*mid);
        auto store = open_store(flash, *after);
        const auto floor = helm::load_sequence_floor(store).value();
        BOOST_TEST((floor == 10U || floor == 20U), "cut " << cut << ": floor " << floor);
        if (recorded) {
            BOOST_TEST(floor == 20U);
        }
        if (!faulty.cut()) {
            BOOST_TEST(cut >= writes_before);
            break;
        }
    }
}

BOOST_AUTO_TEST_CASE(refuses_server_zero_and_a_corrupt_record) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    auto store = open_store(flash, *anchor);
    BOOST_TEST((helm::begin_host_boot(store, *anchor, 0).error().error ==
                helm::BootStateError::bad_server));
    BOOST_TEST(anchor->counter(Counter::boot_epoch).value() == 0U);

    const std::array<std::byte, 4> short_record{};
    BOOST_REQUIRE(store.put(helm::last_command_seq_object, short_record).has_value());
    BOOST_TEST((helm::load_sequence_floor(store).error().error == helm::BootStateError::corrupt));
    // A boot with an unreadable floor does not happen, and burns no epoch.
    BOOST_TEST((helm::begin_host_boot(store, *anchor, server).error().error ==
                helm::BootStateError::corrupt));
    BOOST_TEST(anchor->counter(Counter::boot_epoch).value() == 0U);
}

BOOST_AUTO_TEST_CASE(a_closed_store_fails_the_boot_and_the_record) {
    helm::MemoryFlash flash{flash_size};
    auto anchor = ephemeral_anchor();
    auto store = open_store(flash, *anchor);
    BOOST_REQUIRE(store.erase().has_value());
    const auto r = helm::begin_host_boot(store, *anchor, server);
    BOOST_TEST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error().error == helm::BootStateError::store));
    BOOST_TEST((r.error().store_error == helm::StoreError::closed));
    helm::StoreSequenceRecorder rec{store, 0};
    BOOST_TEST(!rec.record(1));
    BOOST_TEST((rec.last_error() == helm::StoreError::closed));
}

BOOST_AUTO_TEST_SUITE_END()
