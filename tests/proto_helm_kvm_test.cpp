// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 1: the kvm profile's numbers and
// formats. The helm_group link record, the helm_group_status report, the
// trust facts in hardware_identity, the helm_guest image kind, the
// HOST_POWER and HELM_GROUP mailbox relays and the heartbeat frame.
// Layouts, rules both ways, strict decoding, signing and the vectors.

#define BOOST_TEST_MODULE proto_helm_kvm_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <variant>
#include <vector>

#include "ed25519_test_support.hpp"
#include "helm/mailbox.hpp"
#include "helm/mailbox_frame.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/boot_image.hpp"
#include "proto/helm_group.hpp"
#include "proto/host_image.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/link.hpp"
#include "proto/report.hpp"
#include "proto/test_vectors.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
namespace vec = ak::proto::vectors;
namespace mb = ak::helm::mailbox;
namespace mf = ak::helm::mailbox_frame;
using ak::test::from_hex;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;
using proto::identity_text;

namespace {

constexpr std::uint64_t server = 7;
constexpr std::size_t off_guests = 0x18;
constexpr std::size_t off_flags = 0x19;
constexpr std::size_t off_reserved = 0x1A;
constexpr std::size_t off_standby_image = 0x20;

auto digest(std::uint8_t v) -> proto::ImageDigest {
    proto::ImageDigest d{};
    d.fill(std::byte{v});
    return d;
}

// Vector 27's group: a handover to a standby on 0xD6.
auto handover() -> proto::HelmGroup {
    return {.key_id = 1,
            .server_id = server,
            .group_version = 3,
            .guests = 2,
            .flags = proto::helm_group_handover,
            .standby_image = digest(0xD6),
            .signature = {}};
}

auto encoded(const proto::HelmGroup& g) -> std::vector<std::byte> {
    auto b = proto::encode_helm_group(g);
    BOOST_REQUIRE(b.has_value());
    return *b;
}

auto group_error(std::span<const std::byte> b) -> DecodeError {
    auto g = proto::decode_helm_group(b);
    BOOST_REQUIRE(!g.has_value());
    return g.error();
}

// Vector 28's status: guest 2 took over from guest 1 by a handover.
auto status() -> proto::HelmGroupStatus {
    return {.group_version = 3,
            .epoch = 0x2A,
            .failovers = 1,
            .active = 2,
            .change = proto::HelmGroupChange::handover,
            .measured_image = digest(0xA1),
            .guests = {{.id = 1,
                        .state = proto::HelmGuestState::fenced,
                        .restarts = 0,
                        .image = digest(0xA1)},
                       {.id = 2,
                        .state = proto::HelmGuestState::active,
                        .restarts = 1,
                        .image = digest(0xD6)},
                       {.id = 3,
                        .state = proto::HelmGuestState::standby,
                        .restarts = 0,
                        .image = digest(0xD6)}},
            .boards = {{.board = proto::SoftwareBoard::oar_net, .restarts = 2},
                       {.board = proto::SoftwareBoard::oar_blk, .restarts = 0}}};
}

// Vector 29's identity: a cardless server with its keys in the host TPM.
auto identity() -> proto::HardwareIdentity {
    return {.ek_hash = digest(0xE9),
            .board_serial = identity_text("R640-9QK1"),
            .firmware = identity_text("helm 1.6.0"),
            .memory_bytes = 384ULL << 30,
            .cpu_count = 96,
            .flags =
                proto::identity_host_reported | proto::identity_secure_boot | proto::identity_iommu,
            .profile = proto::Profile::kvm,
            .slots = {},
            .drives = {},
            .cards = {},
            .key_custody = proto::KeyCustody::tpm,
            .guest_flags = 0};
}

auto round_trip(const proto::ReportBody& body) -> proto::ReportBody {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(b.has_value());
    auto r = proto::decode_report(*b);
    BOOST_REQUIRE(r.has_value());
    return r->body;
}

auto encode_error(const proto::ReportBody& body) -> DecodeError {
    auto b = proto::encode_report({.server_id = server, .report_seq = 1, .body = body});
    BOOST_REQUIRE(!b.has_value());
    return b.error();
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

// An unsigned helm relay slot, as helm writes it into the mailbox.
auto relay_slot(mb::Type type, std::span<const std::byte> body, std::uint64_t seq = 1) -> mb::Slot {
    const std::array<std::byte, mb::signature_size> unsigned_sig{};
    auto slot = mb::encode({.type = type,
                            .seq = seq,
                            .body_len = static_cast<std::uint16_t>(body.size()),
                            .key_id = mb::no_key_id,
                            .server_id = server},
                           body, unsigned_sig);
    BOOST_REQUIRE(slot.has_value());
    return *slot;
}

auto power_frame() -> std::vector<std::byte> {
    auto b = proto::encode_host_power({.key_id = 1,
                                       .server_id = server,
                                       .seq = 0x40,
                                       .action = proto::HostPowerAction::cycle,
                                       .force = false,
                                       .signature = {}});
    BOOST_REQUIRE(b.has_value());
    return *b;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(numbers, *boost::unit_test::timeout(unit_timeout_seconds))

// The design's reservations, as re-checked against main (task 1). fleet-
// cells holds link records 40-49, so helm_group is 27, not 41.
BOOST_AUTO_TEST_CASE(are_pinned) {
    BOOST_TEST(static_cast<int>(proto::Profile::kvm) == 5);
    BOOST_TEST(static_cast<int>(proto::HostImageKind::helm_guest) == 6);
    BOOST_TEST(static_cast<int>(proto::RecordType::helm_group) == 27);
    BOOST_TEST(static_cast<int>(proto::ReportKind::helm_group_status) == 41);
    BOOST_TEST(static_cast<int>(mb::Type::host_power) == 0x0060);
    BOOST_TEST(static_cast<int>(mb::Type::helm_group) == 0x0061);
    BOOST_TEST(static_cast<int>(mf::FrameKind::heartbeat) == 6);
    BOOST_TEST(static_cast<int>(proto::RecordType::cell_key_revocations) == 41);
    BOOST_TEST(proto::detail::known(proto::RecordType::helm_group));
    BOOST_TEST(proto::detail::known(proto::Profile::kvm));
    BOOST_TEST(proto::detail::known(proto::HostImageKind::helm_guest));
    BOOST_TEST(proto::helm_group_size == 0x80U);
    BOOST_TEST(proto::helm_group_magic == 0x4748'4B41U);
    BOOST_TEST(proto::helm_group_size <= proto::max_record_payload);
    BOOST_TEST(proto::max_helm_group_status_size + proto::report_header_size <=
               proto::max_report_size);
    BOOST_TEST(proto::max_helm_group_guests == proto::max_helm_guests);
}

BOOST_AUTO_TEST_CASE(helm_guest_images_are_assigned_by_boot_image) {
    proto::HostImage h{.key_id = 1,
                       .image_version = 3,
                       .size = 40ULL << 20,
                       .kind = proto::HostImageKind::helm_guest,
                       .digest = digest(0xD6),
                       .signature = {}};
    auto b = proto::encode_host_image(h);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((proto::decode_host_image(*b).value().kind == proto::HostImageKind::helm_guest));
    // Task 10: the helm disk's slots give helm guest images a place to
    // go, so boot_image may assign one.
    const proto::BootImage assignment{
        .key_id = 1, .server_id = server, .assignment_version = 1, .image = h, .signature = {}};
    const auto bytes = proto::encode_boot_image(assignment);
    BOOST_REQUIRE(bytes.has_value());
    BOOST_TEST(
        (proto::decode_boot_image(*bytes).value().image.kind == proto::HostImageKind::helm_guest));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(helm_group, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips) {
    const auto g = handover();
    const auto b = encoded(g);
    BOOST_TEST(b.size() == proto::helm_group_size);
    BOOST_TEST((proto::decode_helm_group(b).value() == g));
    // One guest on its own image: the least a group can be.
    const proto::HelmGroup alone{.key_id = 1,
                                 .server_id = server,
                                 .group_version = 1,
                                 .guests = 1,
                                 .flags = 0,
                                 .standby_image = {},
                                 .signature = {}};
    BOOST_TEST((proto::decode_helm_group(encoded(alone)).value() == alone));
    // Three guests, standbys on another image, no handover yet.
    auto three = alone;
    three.guests = proto::max_helm_guests;
    three.standby_image = digest(0xD6);
    BOOST_TEST((proto::decode_helm_group(encoded(three)).value() == three));
}

BOOST_AUTO_TEST_CASE(vector27_reproduces) {
    auto g = handover();
    const auto sig = from_hex(vec::helm_group27_signature);
    std::ranges::copy(sig, g.signature.begin());
    BOOST_TEST((encoded(g) == from_hex(vec::helm_group27)));
    BOOST_TEST((proto::decode_helm_group(from_hex(vec::helm_group27)).value() == g));
    const ak::test::TestSigner signer{vec::key1_secret};
    auto frame = encoded(handover());
    proto::set_helm_group_signature(frame, signer.sign(proto::helm_group_signed_bytes(frame)));
    BOOST_TEST((frame == from_hex(vec::helm_group27)));
}

BOOST_AUTO_TEST_CASE(encode_refuses_what_decode_refuses) {
    auto g = handover();
    g.key_id = proto::no_key_id;
    BOOST_TEST((proto::encode_helm_group(g).error() == DecodeError::bad_key_id));
    g = handover();
    g.server_id = 0;
    BOOST_TEST((proto::encode_helm_group(g).error() == DecodeError::bad_server_id));
    g = handover();
    g.group_version = 0;
    BOOST_TEST((proto::encode_helm_group(g).error() == DecodeError::bad_generation));
    g = handover();
    g.flags = 0x02;
    BOOST_TEST((proto::encode_helm_group(g).error() == DecodeError::unknown_value));
    for (const auto n : {std::uint8_t{0}, std::uint8_t{4}}) {
        g = handover();
        g.guests = n;
        BOOST_TEST((proto::encode_helm_group(g).error() == DecodeError::bad_helm_group));
    }
    g = handover();
    g.guests = 1;  // nothing to hand over to
    BOOST_TEST((proto::encode_helm_group(g).error() == DecodeError::bad_helm_group));
    g = handover();
    g.standby_image = {};  // a handover to the image already running
    BOOST_TEST((proto::encode_helm_group(g).error() == DecodeError::bad_helm_group));
}

BOOST_AUTO_TEST_CASE(decoding_is_strict) {
    const auto good = from_hex(vec::helm_group27);
    BOOST_REQUIRE(proto::decode_helm_group(good).has_value());
    auto b = good;
    b[0] = std::byte{'X'};
    BOOST_TEST((group_error(b) == DecodeError::bad_magic));
    b = good;
    b[4] = std::byte{2};
    BOOST_TEST((group_error(b) == DecodeError::bad_version));
    for (std::size_t i = 0; i < 6; ++i) {
        b = good;
        b[off_reserved + i] = std::byte{1};
        BOOST_TEST((group_error(b) == DecodeError::reserved_not_zero));
    }
    b = good;
    b[off_guests] = std::byte{4};
    BOOST_TEST((group_error(b) == DecodeError::bad_helm_group));
    b = good;
    b[off_flags] = std::byte{0x80};
    BOOST_TEST((group_error(b) == DecodeError::unknown_value));
    b = good;
    std::ranges::fill(std::span{b}.subspan(off_standby_image, proto::image_digest_size),
                      std::byte{0});
    BOOST_TEST((group_error(b) == DecodeError::bad_helm_group));
    BOOST_TEST((group_error(std::span{good}.first(good.size() - 1)) == DecodeError::truncated));
    b = good;
    b.push_back(std::byte{0});
    BOOST_TEST((group_error(b) == DecodeError::trailing_bytes));
}

BOOST_AUTO_TEST_CASE(signature_covers_every_field) {
    const std::array keys{ak::test::controller_key(1, ak::test::rfc_test1_public)};
    auto verifier = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(verifier.has_value());
    const auto frame = from_hex(vec::helm_group27);
    const auto decoded = proto::decode_helm_group(frame);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(
        verifier->verify(proto::helm_group_signed_bytes(frame), decoded->signature, decoded->key_id)
            .has_value());
    // A third guest added after signing breaks it, as does another image.
    for (const std::size_t at : {off_guests, off_standby_image + 31}) {
        auto tampered = frame;
        tampered[at] = at == off_guests ? std::byte{3} : std::byte{0xD7};
        const auto t = proto::decode_helm_group(tampered);
        BOOST_REQUIRE(t.has_value());
        BOOST_TEST(
            !verifier->verify(proto::helm_group_signed_bytes(tampered), t->signature, t->key_id)
                 .has_value());
    }
}

BOOST_AUTO_TEST_CASE(travels_as_a_link_record) {
    const auto frame = from_hex(vec::helm_group27);
    auto rec = proto::encode_record(proto::RecordType::helm_group, frame);
    BOOST_REQUIRE(rec.has_value());
    proto::RecordDecoder decoder;
    decoder.feed(*rec);
    auto got = decoder.next();
    BOOST_REQUIRE(got.has_value());
    BOOST_REQUIRE(got->has_value());
    BOOST_TEST(((*got)->type == proto::RecordType::helm_group));
    BOOST_TEST(((*got)->payload == frame));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(helm_group_status, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips) {
    const auto s = status();
    const auto body = round_trip(s);
    BOOST_TEST((proto::report_kind(body) == proto::ReportKind::helm_group_status));
    BOOST_TEST((std::get<proto::HelmGroupStatus>(body) == s));
    // Between a fence and a promotion no guest is active, and a group
    // with no record this boot runs hull.conf's.
    const proto::HelmGroupStatus fenced{.group_version = 0,
                                        .epoch = 0,
                                        .failovers = 0,
                                        .active = 0,
                                        .change = proto::HelmGroupChange::failover,
                                        .measured_image = digest(0xA1),
                                        .guests = {{.id = 1,
                                                    .state = proto::HelmGuestState::fenced,
                                                    .restarts = 0,
                                                    .image = digest(0xA1)}},
                                        .boards = {}};
    BOOST_TEST((std::get<proto::HelmGroupStatus>(round_trip(fenced)) == fenced));
}

BOOST_AUTO_TEST_CASE(vector28_reproduces) {
    auto b = proto::encode_report({.server_id = server, .report_seq = 8, .body = status()});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == from_hex(vec::report_helm_group_status28)));
    auto r = proto::decode_report(from_hex(vec::report_helm_group_status28));
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((std::get<proto::HelmGroupStatus>(r->body) == status()));
}

BOOST_AUTO_TEST_CASE(refuses_broken_bodies) {
    auto s = status();
    s.guests.clear();
    BOOST_TEST((encode_error(s) == DecodeError::too_many_entries));
    s = status();
    s.guests.push_back(
        {.id = 4, .state = proto::HelmGuestState::standby, .restarts = 0, .image = digest(0xD6)});
    BOOST_TEST((encode_error(s) == DecodeError::too_many_entries));
    s = status();
    s.boards.push_back({.board = proto::SoftwareBoard::oar_net, .restarts = 0});
    BOOST_TEST((encode_error(s) == DecodeError::too_many_entries));
    s = status();
    s.measured_image = {};
    BOOST_TEST((encode_error(s) == DecodeError::bad_helm_group));
    s = status();
    s.guests[0].id = 0;
    BOOST_TEST((encode_error(s) == DecodeError::bad_helm_group));
    s = status();
    s.guests[2].image = {};
    BOOST_TEST((encode_error(s) == DecodeError::bad_helm_group));
    s = status();
    s.guests[1].id = 1;
    BOOST_TEST((encode_error(s) == DecodeError::not_ascending));
    s = status();
    s.active = 3;  // names a standby
    BOOST_TEST((encode_error(s) == DecodeError::bad_helm_group));
    s = status();
    s.guests[2].state = proto::HelmGuestState::active;  // two active guests
    BOOST_TEST((encode_error(s) == DecodeError::bad_helm_group));
    s = status();
    s.active = 0;  // none named, one active
    BOOST_TEST((encode_error(s) == DecodeError::bad_helm_group));
    s = status();
    s.guests[1].state = proto::HelmGuestState::standby;  // named, none active
    BOOST_TEST((encode_error(s) == DecodeError::bad_helm_group));
    s = status();
    s.guests[0].state = static_cast<proto::HelmGuestState>(5);
    BOOST_TEST((encode_error(s) == DecodeError::unknown_value));
    s = status();
    s.change = static_cast<proto::HelmGroupChange>(8);
    BOOST_TEST((encode_error(s) == DecodeError::unknown_value));
    s = status();
    s.boards[1].board = static_cast<proto::SoftwareBoard>(3);
    BOOST_TEST((encode_error(s) == DecodeError::unknown_value));
    s = status();
    std::swap(s.boards[0], s.boards[1]);
    BOOST_TEST((encode_error(s) == DecodeError::not_ascending));
}

BOOST_AUTO_TEST_CASE(decoding_is_strict) {
    const auto good = report_bytes(status());
    const std::size_t body = proto::report_header_size;
    auto b = good;
    b[body + 0x14] = std::byte{1};  // reserved
    BOOST_TEST((decoded_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[body + proto::helm_group_status_fixed_size + 2] = std::byte{1};  // guest reserved
    BOOST_TEST((decoded_error(b) == DecodeError::reserved_not_zero));
    b = good;
    b[body + 0x12] = std::byte{2};  // two guests: one left over
    BOOST_TEST((decoded_error(b) == DecodeError::trailing_bytes));
    b = good;
    b[body + 0x13] = std::byte{3};  // more boards than hull runs
    BOOST_TEST((decoded_error(b) == DecodeError::too_many_entries));
    b = good;
    b[body + 0x12] = std::byte{4};
    BOOST_TEST((decoded_error(b) == DecodeError::too_many_entries));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(trust_facts, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(vector29_reproduces) {
    auto b = proto::encode_report({.server_id = server, .report_seq = 9, .body = identity()});
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST((*b == from_hex(vec::report_hardware_identity29)));
    auto r = proto::decode_report(from_hex(vec::report_hardware_identity29));
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((std::get<proto::HardwareIdentity>(r->body) == identity()));
}

BOOST_AUTO_TEST_CASE(belong_to_kvm_alone) {
    auto h = identity();
    h.key_custody = proto::KeyCustody::software;
    h.guest_flags = proto::guest_confidential;
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    h = identity();
    h.key_custody.reset();  // kvm must say where its keys are
    BOOST_TEST((encode_error(h) == DecodeError::unknown_value));
    h = identity();
    h.key_custody = static_cast<proto::KeyCustody>(3);
    BOOST_TEST((encode_error(h) == DecodeError::unknown_value));
    h = identity();
    h.guest_flags = std::uint8_t{0x02};
    BOOST_TEST((encode_error(h) == DecodeError::unknown_value));
    h = identity();
    h.profile = proto::Profile::backplane;  // a card's keys are the card's
    BOOST_TEST((encode_error(h) == DecodeError::unknown_value));
    h.key_custody.reset();
    BOOST_TEST((std::get<proto::HardwareIdentity>(round_trip(h)) == h));
    h.guest_flags = proto::guest_confidential;
    BOOST_TEST((encode_error(h) == DecodeError::unknown_value));
    // Decoding refuses the same, and the last reserved bytes stay zero.
    const auto good = report_bytes(identity());
    const std::size_t fixed_tail = proto::report_header_size + (3 * proto::identity_text_size) + 18;
    auto b = good;
    b[fixed_tail] = std::byte{0};  // no custody
    BOOST_TEST((decoded_error(b) == DecodeError::unknown_value));
    b = good;
    // storage-vm-nvme took the next two bytes (block_interfaces,
    // storage_vms), hull-host-agent the last two (service_vms, split): a
    // split with no service VM breaks their rule.
    b[fixed_tail + 5] = std::byte{1};
    BOOST_TEST((decoded_error(b) == DecodeError::bad_service_vm));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(mailbox_relays, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(carry_the_record_unmodified) {
    BOOST_TEST(mb::is_command(mb::Type::host_power));
    BOOST_TEST(mb::is_helm_command(mb::Type::host_power));
    BOOST_TEST(mb::is_helm_command(mb::Type::helm_group));
    const auto power = power_frame();
    const auto group = from_hex(vec::helm_group27);
    for (const auto& [type, frame] :
         {std::pair{mb::Type::host_power, power}, std::pair{mb::Type::helm_group, group}}) {
        const auto msg = mb::decode(relay_slot(type, frame));
        BOOST_REQUIRE(msg.has_value());
        const auto body = mb::decode_body(*msg);
        BOOST_REQUIRE(body.has_value());
        BOOST_TEST((mb::type_of(*body) == type));
        BOOST_TEST((mb::encode_body(*body) == frame));
    }
    const auto body = mb::decode_body(*mb::decode(relay_slot(mb::Type::helm_group, group)));
    BOOST_TEST(std::holds_alternative<mb::HelmGroupRelay>(*body));
}

BOOST_AUTO_TEST_CASE(refuse_anything_but_a_whole_record) {
    auto power = power_frame();
    power.pop_back();
    auto msg = mb::decode(relay_slot(mb::Type::host_power, power));
    BOOST_REQUIRE(msg.has_value());
    BOOST_TEST((mb::decode_body(*msg).error() == mb::BodyError::wrong_length));
    // The helm_group record's bytes are not a host_power record.
    auto group = from_hex(vec::helm_group27);
    msg = mb::decode(relay_slot(mb::Type::host_power, std::span{group}.first(0x60)));
    BOOST_REQUIRE(msg.has_value());
    BOOST_TEST((mb::decode_body(*msg).error() == mb::BodyError::invalid_field));
    group[off_guests] = std::byte{4};
    msg = mb::decode(relay_slot(mb::Type::helm_group, group));
    BOOST_REQUIRE(msg.has_value());
    BOOST_TEST((mb::decode_body(*msg).error() == mb::BodyError::invalid_field));
}

BOOST_AUTO_TEST_CASE(are_never_signed_slots) {
    // The record carries the controller's signature; the slot carries none,
    // so a slot naming a key is refused before its body is read.
    const auto power = power_frame();
    const std::array<std::byte, mb::signature_size> sig{};
    const auto slot = mb::encode({.type = mb::Type::host_power,
                                  .seq = 1,
                                  .body_len = static_cast<std::uint16_t>(power.size()),
                                  .key_id = 1,
                                  .server_id = server},
                                 power, sig);
    BOOST_TEST((!slot.has_value() || !mb::decode(*slot).has_value()));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(heartbeat, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(carries_its_count_and_no_slot) {
    const mf::Frame beat{.kind = mf::FrameKind::heartbeat, .epoch = 9, .doorbell = 12};
    const auto bytes = mf::encode(beat);
    BOOST_TEST(bytes.size() == mf::header_size);
    BOOST_TEST((mf::decode(bytes).value() == beat));
    BOOST_TEST(!mf::carries_slot(mf::FrameKind::heartbeat));
    // Never acknowledged: an ack naming one is refused.
    auto ack = mf::encode({.kind = mf::FrameKind::ack, .epoch = 9, .doorbell = 12});
    ack[mf::header_size] = std::byte{6};
    BOOST_TEST((mf::decode(ack).error() == mf::FrameError::unknown_kind));
    // Padded up to Ethernet's minimum payload like a hello.
    auto padded = bytes;
    padded.resize(mf::min_payload);
    BOOST_TEST((mf::decode(padded).value() == beat));
}

BOOST_AUTO_TEST_SUITE_END()
