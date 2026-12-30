// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 1: the card_placement link
// record, the card_status report, the BlueField card entries of the
// hardware_identity report, the card image kind and helm's
// use_redfish_driver refusal. Layouts, rules both ways, strict decoding,
// signing, the vectors, and the record plumbing that carries them.

#define BOOST_TEST_MODULE proto_card_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "ed25519_test_support.hpp"
#include "helm/mailbox.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/card_placement.hpp"
#include "proto/host_image.hpp"
#include "proto/link.hpp"
#include "proto/report.hpp"
#include "proto/test_vectors.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
namespace vec = ak::proto::vectors;
using ak::test::from_hex;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;
using proto::identity_text;

namespace {

constexpr std::uint64_t server = 7;
constexpr std::size_t off_placement = 0x18;
constexpr std::size_t off_reserved = 0x19;
constexpr std::size_t off_data_serial = 0x40;

auto split() -> proto::CardPlacement {
    return {.key_id = 1,
            .server_id = server,
            .placement_version = 2,
            .placement = proto::CardPlacementKind::split,
            .control_serial = identity_text("MT2133X00001"),
            .data_serial = identity_text("MT2133X00002"),
            .signature = {}};
}

auto combined() -> proto::CardPlacement {
    auto p = split();
    p.placement = proto::CardPlacementKind::combined;
    p.data_serial = {};
    return p;
}

auto encoded(const proto::CardPlacement& p) -> std::vector<std::byte> {
    auto b = proto::encode_card_placement(p);
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto placement_error(std::span<const std::byte> b) -> DecodeError {
    auto p = proto::decode_card_placement(b);
    BOOST_REQUIRE(!p.has_value());
    return p.error();
}

auto digest(std::uint8_t v) -> proto::ImageDigest {
    proto::ImageDigest d{};
    d.fill(std::byte{v});
    return d;
}

auto card(proto::CardUse use, std::string_view serial) -> proto::IdentityCard {
    return {.use = use,
            .slot = proto::CardSlot::a,
            .mode = proto::CardMode::dpu,
            .restriction = proto::HostRestriction::restricted,
            .flags = proto::card_crypto | proto::card_secure_boot | proto::card_virtio_net,
            .image_digest = digest(0xCA),
            .model = identity_text("MBF2H332A-AEEOT"),
            .psid = identity_text("MT_0000000765"),
            .serial = identity_text(serial),
            .nic_firmware = identity_text("24.35.2000"),
            .atf = identity_text("4.2.0"),
            .uefi = identity_text("4.2.0"),
            .emulation = identity_text("virtio-net-controller 1.6")};
}

// Vector 26's identity: a BlueField-2 server with one combined card.
auto identity() -> proto::HardwareIdentity {
    return {.ek_hash = digest(0xE7),
            .board_serial = identity_text("R640-7XK2"),
            .firmware = identity_text("helm 1.5.0"),
            .memory_bytes = 256ULL << 30,
            .cpu_count = 40,
            .flags = 0,
            .profile = proto::Profile::bluefield2,
            .slots = {},
            .drives = {},
            .cards = {card(proto::CardUse::combined, "MT2133X00001")},
            .key_custody = std::nullopt,
            .guest_flags = 0};
}

// Vector 25's status.
auto status() -> proto::CardStatus {
    return {
        .running_slot = proto::CardSlot::b,
        .fallback_slot = proto::CardSlot::a,
        .emmc_life_a = 2,
        .emmc_life_b = 1,
        .emmc_pre_eol = 1,
        .uptime_s = 86'400,
        .capacity = {.guest_nics = 16, .volumes = 32, .packets_per_s = 2'000'000, .iops = 400'000},
        .roles = {{.role = proto::CardRole::helm,
                   .restarts = 0,
                   .memory_bytes = 300ULL << 20,
                   .memory_limit = 0},
                  {.role = proto::CardRole::oar_net,
                   .restarts = 1,
                   .memory_bytes = 3ULL << 30,
                   .memory_limit = 4ULL << 30},
                  {.role = proto::CardRole::oar_blk,
                   .restarts = 0,
                   .memory_bytes = 5ULL << 30,
                   .memory_limit = 6ULL << 30}},
        .temperatures = {{.sensor = proto::CardSensor::soc, .decidegrees = 715},
                         {.sensor = proto::CardSensor::nic, .decidegrees = 802}},
        .core_loads = {120, 80, 990, 1000, 950, 970, 400, 410}};
}

auto report_error(const proto::ReportBody& body) -> DecodeError {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(!b.has_value());
    return b.error();
}

auto round_trip(const proto::ReportBody& body) -> proto::ReportBody {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(b.has_value());
    auto r = proto::decode_report(*b);
    BOOST_REQUIRE(r.has_value());
    return r->body;
}

auto report_bytes(const proto::ReportBody& body) -> std::vector<std::byte> {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto decoded_error(std::span<const std::byte> report) -> DecodeError {
    auto r = proto::decode_report(report);
    BOOST_REQUIRE(!r.has_value());
    return r.error();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(numbers, *boost::unit_test::timeout(unit_timeout_seconds))

// The design's reservations, as re-checked against main (task 1).
BOOST_AUTO_TEST_CASE(are_pinned) {
    BOOST_TEST(static_cast<int>(proto::RecordType::card_placement) == 26);
    BOOST_TEST(static_cast<int>(proto::ReportKind::card_status) == 40);
    BOOST_TEST(static_cast<int>(proto::HostImageKind::card) == 5);
    BOOST_TEST(static_cast<int>(proto::CommandStatus::use_redfish_driver) == 15);
    BOOST_TEST(static_cast<int>(ak::helm::mailbox::Status::use_redfish_driver) == 15);
    // fleet-cells owns 40-49; the record must not collide with them.
    BOOST_TEST(static_cast<int>(proto::RecordType::cell_key_certificate) == 40);
    BOOST_TEST(proto::card_placement_size <= proto::max_record_payload);
    BOOST_TEST(proto::max_card_status_size + proto::report_header_size <= proto::max_report_size);
}

BOOST_AUTO_TEST_CASE(card_image_kind_round_trips) {
    proto::HostImage h{.key_id = 1,
                       .image_version = 3,
                       .size = 200ULL << 20,
                       .kind = proto::HostImageKind::card,
                       .digest = digest(0xCA),
                       .signature = {}};
    auto b = proto::encode_host_image(h);
    BOOST_REQUIRE(b.has_value());
    auto got = proto::decode_host_image(*b);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST((got->kind == proto::HostImageKind::card));
}

// Since task 6 a boot_image record carries card images too; helm's
// keepers take only their own kind (card_slots_test).
BOOST_AUTO_TEST_CASE(boot_image_carries_card_images) {
    proto::BootImage b{.key_id = 1,
                       .server_id = server,
                       .assignment_version = 1,
                       .image = {.key_id = 1,
                                 .image_version = 3,
                                 .size = 200ULL << 20,
                                 .kind = proto::HostImageKind::card,
                                 .digest = digest(0xCA),
                                 .signature = {}},
                       .signature = {}};
    const auto f = proto::encode_boot_image(b);
    BOOST_TEST_REQUIRE(f.has_value());
    BOOST_TEST((proto::decode_boot_image(*f).value().image.kind == proto::HostImageKind::card));
    b.image.kind = proto::HostImageKind::wipe;
    BOOST_TEST((proto::encode_boot_image(b).error() == DecodeError::unknown_value));
}

BOOST_AUTO_TEST_CASE(command_status_is_known) {
    const proto::CommandOutcome o{
        .in_reply_to = 9,
        .command = proto::link_record_command(proto::RecordType::host_power),
        .status = proto::CommandStatus::use_redfish_driver,
        .payload = {}};
    BOOST_TEST((std::get<proto::CommandOutcome>(round_trip(o)) == o));
    auto bad = o;
    bad.status = static_cast<proto::CommandStatus>(16);
    BOOST_TEST((report_error(bad) == DecodeError::unknown_value));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(card_placement, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips_both_placements) {
    auto host_storage = combined();
    host_storage.placement = proto::CardPlacementKind::host_storage;
    for (auto p : {split(), combined(), host_storage}) {
        p.signature.fill(std::byte{0x5A});
        const auto b = encoded(p);
        BOOST_TEST(b.size() == proto::card_placement_size);
        auto got = proto::decode_card_placement(b);
        BOOST_REQUIRE(got.has_value());
        BOOST_TEST((*got == p));
    }
}

BOOST_AUTO_TEST_CASE(layout_is_pinned) {
    auto p = split();
    p.signature.fill(std::byte{0x5A});
    const auto b = encoded(p);
    const auto head = from_hex(
        "414b435001000100"    // magic, version, key_id
        "0700000000000000"    // server_id
        "0200000000000000"    // placement_version
        "0200000000000000");  // placement split, reserved
    BOOST_TEST(std::ranges::equal(std::span{b}.first(0x20), head));
    BOOST_TEST(std::ranges::equal(std::span{b}.subspan(0x20, 12),
                                  std::as_bytes(std::span{"MT2133X00001"}).first(12)));
    BOOST_TEST(std::ranges::equal(std::span{b}.subspan(off_data_serial, 12),
                                  std::as_bytes(std::span{"MT2133X00002"}).first(12)));
    BOOST_TEST(std::ranges::all_of(std::span{b}.subspan(0x60),
                                   [](std::byte x) { return x == std::byte{0x5A}; }));
}

BOOST_AUTO_TEST_CASE(encode_refuses_what_decode_refuses) {
    auto p = split();
    p.key_id = proto::no_key_id;
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_key_id));
    p = split();
    p.server_id = 0;
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_server_id));
    p = split();
    p.placement_version = 0;
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_generation));
    p = split();
    p.placement = static_cast<proto::CardPlacementKind>(4);
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::unknown_value));
    p = split();
    p.control_serial = {};
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_text));
    p = split();
    p.data_serial = identity_text("bad\x01");
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_text));
    // Split needs a data card, which is not the control card; combined
    // names none.
    p = split();
    p.data_serial = {};
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_card));
    p = split();
    p.data_serial = p.control_serial;
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_card));
    p = combined();
    p.data_serial = identity_text("MT2133X00002");
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_card));
    p.placement = proto::CardPlacementKind::host_storage;
    BOOST_TEST((proto::encode_card_placement(p).error() == DecodeError::bad_card));
}

BOOST_AUTO_TEST_CASE(decode_is_strict) {
    const auto good = encoded(split());
    auto b = good;
    b[0] ^= std::byte{1};
    BOOST_TEST((placement_error(b) == DecodeError::bad_magic));
    b = good;
    b[4] = std::byte{2};
    BOOST_TEST((placement_error(b) == DecodeError::bad_version));
    b = good;
    b[off_reserved + 6] = std::byte{1};
    BOOST_TEST((placement_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[off_placement] = std::byte{0};
    BOOST_TEST((placement_error(b) == DecodeError::unknown_value));
    b = good;
    b[off_placement] = std::byte{1};  // combined, with a data card named
    BOOST_TEST((placement_error(b) == DecodeError::bad_card));
    b = good;
    b[off_data_serial + 20] = std::byte{'x'};  // text after padding
    BOOST_TEST((placement_error(b) == DecodeError::bad_text));
    BOOST_TEST((placement_error(std::span{good}.first(good.size() - 1)) == DecodeError::truncated));
    b = good;
    b.push_back(std::byte{0});
    BOOST_TEST((placement_error(b) == DecodeError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(signature_covers_every_field) {
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    const std::array keys{ak::test::controller_key(1, ak::test::rfc_test1_public)};
    auto verifier = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(verifier.has_value());
    auto frame = encoded(split());
    proto::set_card_placement_signature(frame,
                                        signer.sign(proto::card_placement_signed_bytes(frame)));
    const auto decoded = proto::decode_card_placement(frame);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(
        verifier
            ->verify(proto::card_placement_signed_bytes(frame), decoded->signature, decoded->key_id)
            .has_value());
    // Naming another data card after signing breaks it.
    auto tampered = frame;
    tampered[off_data_serial + 11] = std::byte{'3'};
    const auto t = proto::decode_card_placement(tampered);
    BOOST_REQUIRE(t.has_value());
    BOOST_TEST(
        !verifier->verify(proto::card_placement_signed_bytes(tampered), t->signature, t->key_id)
             .has_value());
}

BOOST_AUTO_TEST_CASE(travels_as_a_link_record) {
    const auto frame = from_hex(vec::placement24);
    auto rec = proto::encode_record(proto::RecordType::card_placement, frame);
    BOOST_REQUIRE(rec.has_value());
    proto::RecordDecoder decoder;
    decoder.feed(*rec);
    auto got = decoder.next();
    BOOST_REQUIRE(got.has_value());
    BOOST_REQUIRE(got->has_value());
    BOOST_TEST(((*got)->type == proto::RecordType::card_placement));
    BOOST_TEST(((*got)->payload == frame));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(card_status, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips) {
    const auto s = status();
    const auto body = round_trip(s);
    BOOST_TEST((proto::report_kind(body) == proto::ReportKind::card_status));
    BOOST_TEST((std::get<proto::CardStatus>(body) == s));
    // The least a card can say: one core, no fallback, nothing else read.
    const proto::CardStatus bare{.running_slot = proto::CardSlot::a,
                                 .fallback_slot = {},
                                 .capacity = {},
                                 .roles = {},
                                 .temperatures = {},
                                 .core_loads = {0}};
    BOOST_TEST((std::get<proto::CardStatus>(round_trip(bare)) == bare));
    // Below freezing is a reading too.
    auto cold = status();
    cold.temperatures[0].decidegrees = -150;
    BOOST_TEST((std::get<proto::CardStatus>(round_trip(cold)) == cold));
}

BOOST_AUTO_TEST_CASE(refuses_broken_bodies) {
    auto s = status();
    s.running_slot = static_cast<proto::CardSlot>(3);
    BOOST_TEST((report_error(s) == DecodeError::unknown_value));
    s = status();
    s.fallback_slot = s.running_slot;
    BOOST_TEST((report_error(s) == DecodeError::bad_card));
    s = status();
    s.core_loads.clear();
    BOOST_TEST((report_error(s) == DecodeError::too_many_entries));
    s = status();
    s.core_loads.resize(proto::max_card_cores + 1);
    BOOST_TEST((report_error(s) == DecodeError::too_many_entries));
    s = status();
    s.core_loads[3] = proto::max_core_load + 1;
    BOOST_TEST((report_error(s) == DecodeError::bad_card));
    s = status();
    s.emmc_life_a = proto::max_emmc_life + 1;
    BOOST_TEST((report_error(s) == DecodeError::bad_card));
    s = status();
    s.emmc_pre_eol = proto::max_emmc_pre_eol + 1;
    BOOST_TEST((report_error(s) == DecodeError::bad_card));
    s = status();
    s.roles[1].role = proto::CardRole::helm;
    BOOST_TEST((report_error(s) == DecodeError::not_ascending));
    s = status();
    s.roles[2].role = static_cast<proto::CardRole>(6);
    BOOST_TEST((report_error(s) == DecodeError::unknown_value));
    s = status();
    s.temperatures[1].sensor = proto::CardSensor::soc;
    BOOST_TEST((report_error(s) == DecodeError::not_ascending));
    s = status();
    s.temperatures[1].sensor = static_cast<proto::CardSensor>(0);
    BOOST_TEST((report_error(s) == DecodeError::unknown_value));
    s = status();
    s.roles.resize(proto::max_card_roles + 1);
    BOOST_TEST((report_error(s) == DecodeError::too_many_entries));
}

BOOST_AUTO_TEST_CASE(decode_is_strict) {
    const auto good = report_bytes(status());
    constexpr std::size_t body = proto::report_header_size;
    constexpr std::size_t roles = body + proto::card_status_fixed_size;
    auto b = good;
    b[body + 20] = std::byte{1};  // capacity reserved
    BOOST_TEST((decoded_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[roles + 1] = std::byte{1};  // role reserved
    BOOST_TEST((decoded_error(b) == DecodeError::reserved_not_zero));
    b = good;
    const std::size_t sensors = roles + (3 * proto::card_status_role_size);
    b[sensors + 1] = std::byte{1};  // sensor reserved
    BOOST_TEST((decoded_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[body + 2] = std::byte{9};  // nine cores: truncated
    BOOST_TEST((decoded_error(b) == DecodeError::truncated));
    b = good;
    b[body + 2] = std::byte{7};  // seven cores: a load left over
    BOOST_TEST((decoded_error(b) == DecodeError::trailing_bytes));
    b = good;
    b[body + 4] = std::byte{9};  // more roles than a card has
    BOOST_TEST((decoded_error(b) == DecodeError::too_many_entries));
    b = good;
    b[body + 1] = std::byte{0};  // no fallback
    const auto r = proto::decode_report(b);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(!std::get<proto::CardStatus>(r->body).fallback_slot.has_value());
}

BOOST_AUTO_TEST_CASE(vector25_reproduces) {
    auto b = proto::encode_report({.server_id = server, .report_seq = 5, .body = status()});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == from_hex(vec::report_card_status25)));
    auto r = proto::decode_report(from_hex(vec::report_card_status25));
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((std::get<proto::CardStatus>(r->body) == status()));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(card_identity, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips) {
    const auto h = identity();
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    // Split: a control card and a data card, in serial order.
    auto s = identity();
    s.cards = {card(proto::CardUse::data, "MT2133X00001"),
               card(proto::CardUse::control, "MT2133X00002")};
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(s)) == s));
    // The bench's stock BlueField OS: no slot of ours, no emulation, not
    // restricted.
    auto stock = identity();
    stock.cards[0].slot.reset();
    stock.cards[0].image_digest = {};
    stock.cards[0].flags = proto::card_crypto;
    stock.cards[0].emulation = {};
    stock.cards[0].restriction = proto::HostRestriction::unrestricted;
    stock.cards[0].atf = {};
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(stock)) == stock));
    // host_storage: the only card, its storage in host VMs.
    auto hs = identity();
    hs.cards[0].use = proto::CardUse::host_storage;
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(hs)) == hs));
    auto bf3 = identity();
    bf3.profile = proto::Profile::bluefield3;
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(bf3)) == bf3));
}

BOOST_AUTO_TEST_CASE(refuses_broken_cards) {
    auto h = identity();
    h.profile = proto::Profile::backplane;  // a card on a server with none
    BOOST_TEST((report_error(h) == DecodeError::unknown_value));
    h = identity();
    h.cards[0].use = static_cast<proto::CardUse>(5);
    BOOST_TEST((report_error(h) == DecodeError::unknown_value));
    h = identity();
    h.cards[0].mode = static_cast<proto::CardMode>(0);
    BOOST_TEST((report_error(h) == DecodeError::unknown_value));
    h = identity();
    h.cards[0].restriction = static_cast<proto::HostRestriction>(4);
    BOOST_TEST((report_error(h) == DecodeError::unknown_value));
    h = identity();
    h.cards[0].flags = 0x10;
    BOOST_TEST((report_error(h) == DecodeError::unknown_value));
    h = identity();
    h.cards[0].slot = static_cast<proto::CardSlot>(3);
    BOOST_TEST((report_error(h) == DecodeError::unknown_value));
    // A slot with no digest, a digest with no slot.
    h = identity();
    h.cards[0].image_digest = {};
    BOOST_TEST((report_error(h) == DecodeError::bad_id));
    h = identity();
    h.cards[0].slot.reset();
    BOOST_TEST((report_error(h) == DecodeError::bad_id));
    for (auto field :
         {&proto::IdentityCard::model, &proto::IdentityCard::psid, &proto::IdentityCard::serial}) {
        h = identity();
        h.cards[0].*field = {};
        BOOST_TEST((report_error(h) == DecodeError::bad_text));
    }
    h = identity();
    h.cards[0].uefi = identity_text("bad\x7f");
    BOOST_TEST((report_error(h) == DecodeError::bad_text));
    // Emulation named exactly when the flag says it is present.
    h = identity();
    h.cards[0].emulation = {};
    BOOST_TEST((report_error(h) == DecodeError::bad_text));
    h = identity();
    h.cards[0].flags &= static_cast<std::uint8_t>(~proto::card_virtio_net);
    BOOST_TEST((report_error(h) == DecodeError::bad_text));
}

BOOST_AUTO_TEST_CASE(refuses_broken_placements) {
    auto h = identity();
    h.cards = {card(proto::CardUse::control, "A"), card(proto::CardUse::data, "A")};
    BOOST_TEST((report_error(h) == DecodeError::not_ascending));
    // No control card, two control cards, a combined card with company.
    h.cards = {card(proto::CardUse::data, "A"), card(proto::CardUse::data, "B")};
    BOOST_TEST((report_error(h) == DecodeError::bad_card));
    h.cards = {card(proto::CardUse::control, "A"), card(proto::CardUse::control, "B")};
    BOOST_TEST((report_error(h) == DecodeError::bad_card));
    h.cards = {card(proto::CardUse::combined, "A"), card(proto::CardUse::data, "B")};
    BOOST_TEST((report_error(h) == DecodeError::bad_card));
    h.cards = {card(proto::CardUse::host_storage, "A"), card(proto::CardUse::data, "B")};
    BOOST_TEST((report_error(h) == DecodeError::bad_card));
    h.cards = {card(proto::CardUse::data, "A")};
    BOOST_TEST((report_error(h) == DecodeError::bad_card));
    h.cards = {card(proto::CardUse::control, "A"), card(proto::CardUse::data, "B"),
               card(proto::CardUse::data, "C"), card(proto::CardUse::data, "D"),
               card(proto::CardUse::data, "E")};
    BOOST_TEST((report_error(h) == DecodeError::too_many_entries));
}

BOOST_AUTO_TEST_CASE(decode_is_strict) {
    const auto good = report_bytes(identity());
    constexpr std::size_t body = proto::report_header_size;
    constexpr std::size_t count = body + 96 + 17;  // card_count, after profile
    constexpr std::size_t first = body + proto::hardware_identity_fixed_size;
    auto b = good;
    BOOST_TEST((b[count] == std::byte{1}));
    b[first + 5] = std::byte{1};  // card reserved
    BOOST_TEST((decoded_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[count] = std::byte{2};
    BOOST_TEST((decoded_error(b) == DecodeError::truncated));
    b = good;
    b[count] = std::byte{proto::max_identity_cards + 1};
    BOOST_TEST((decoded_error(b) == DecodeError::too_many_entries));
    b = good;
    b[count] = std::byte{0};  // the card's bytes left over
    BOOST_TEST((decoded_error(b) == DecodeError::trailing_bytes));
    BOOST_TEST(good.size() ==
               body + proto::hardware_identity_fixed_size + proto::identity_card_size);
}

BOOST_AUTO_TEST_CASE(vector26_reproduces) {
    auto b = proto::encode_report({.server_id = server, .report_seq = 6, .body = identity()});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == from_hex(vec::report_hardware_identity26)));
    auto r = proto::decode_report(from_hex(vec::report_hardware_identity26));
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((std::get<proto::HardwareIdentity>(r->body) == identity()));
}

BOOST_AUTO_TEST_SUITE_END()
