// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira .kiro/specs/fleet-cells/ Requirement 5.1-5.5, design "Keys and
// certificates": SignatureVerifier's delegated keys. Root keys stay
// compiled in; a cell key is accepted only with a root-signed certificate
// for this verifier's cell, inside its window and not revoked; the regional
// network key verifies regional frames only; a one-cell deployment keeps
// working on root keys alone, and moves to delegated keys and back. Also
// the roles' wiring (hull/cell_keys.hpp, task 3c): --cell-id, and the
// sink that installs the frames helm forwards.

#define BOOST_TEST_MODULE cell_key_trust_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <memory>
#include <numeric>
#include <optional>
#include <cstddef>
#include <cstdint>
#include <span>
#include <thread>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/cell_keys.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/cell_key.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
using ak::hull::CellTrust;
using ak::hull::CertificateError;
using ak::hull::InstallResult;
using ak::hull::SignatureVerifier;
using ak::hull::VerifyError;
using ak::test::fixed_from_hex;
using ak::test::TestSigner;

namespace {

constexpr ak::hull::KeyId root_id = 1;
constexpr ak::hull::KeyId cell_key_id = 0x10;
constexpr ak::hull::KeyId regional_key_id = 0x20;
constexpr std::uint32_t my_cell = 3;
constexpr std::int64_t t0 = 1'800'000'000;
constexpr std::uint64_t day = 86'400;

// A clock the tests move.
struct Clock {
    std::shared_ptr<std::atomic<std::int64_t>> now =
        std::make_shared<std::atomic<std::int64_t>>(t0);
    [[nodiscard]] auto fn() const {
        return [n = now] {
            return std::chrono::system_clock::time_point{std::chrono::seconds{n->load()}};
        };
    }
};

struct Fixture {
    Clock clock;
    TestSigner root{ak::test::rfc_test1_secret};
    TestSigner cell{ak::test::rfc_test2_secret};
    TestSigner regional{ak::test::rfc_test3_secret};
    SignatureVerifier verifier = make(my_cell);

    auto make(std::uint32_t cell_id) -> SignatureVerifier {
        const std::array keys{ak::test::controller_key(root_id, ak::test::rfc_test1_public)};
        auto v = SignatureVerifier::create(keys, CellTrust{.cell_id = cell_id,
                                                           .skew = std::chrono::seconds{60},
                                                           .wall_clock = clock.fn()});
        BOOST_REQUIRE(v.has_value());
        return std::move(*v);
    }

    [[nodiscard]] auto certificate(proto::CellKeyCertificate c, const TestSigner& signer) const
        -> std::vector<std::byte> {
        auto b = proto::encode_cell_key_certificate(c);
        BOOST_REQUIRE(b.has_value());
        proto::set_cell_key_signature(*b, signer.sign(proto::cell_key_signed_bytes(*b)));
        return *b;
    }

    [[nodiscard]] auto cell_cert(std::uint64_t serial = 5, std::uint32_t cell_id = my_cell) const
        -> std::vector<std::byte> {
        return certificate(fields(proto::CellKeyPurpose::cell, cell_id, cell_key_id,
                                  ak::test::rfc_test2_public, serial),
                           root);
    }

    [[nodiscard]] auto regional_cert(std::uint64_t serial = 6) const -> std::vector<std::byte> {
        return certificate(fields(proto::CellKeyPurpose::regional_network, 0, regional_key_id,
                                  ak::test::rfc_test3_public, serial),
                           root);
    }

    [[nodiscard]] static auto fields(proto::CellKeyPurpose purpose, std::uint32_t cell_id,
                                     proto::KeyId id, std::string_view public_hex,
                                     std::uint64_t serial) -> proto::CellKeyCertificate {
        return proto::CellKeyCertificate{
            .key_id = root_id,
            .cell_id = cell_id,
            .cell_key_id = id,
            .purpose = purpose,
            .public_key = fixed_from_hex<proto::ed25519_public_key_size>(public_hex),
            .not_before = static_cast<std::uint64_t>(t0),
            .not_after = static_cast<std::uint64_t>(t0) + (30 * day),
            .serial = serial,
            .signature = {}};
    }

    [[nodiscard]] auto revocations(std::uint64_t version, std::vector<std::uint64_t> serials) const
        -> std::vector<std::byte> {
        proto::CellKeyRevocations l{
            .key_id = root_id, .list_version = version, .entries = {}, .signature = {}};
        for (auto s : serials) {
            l.entries.push_back(
                {.serial = s, .not_after = static_cast<std::uint64_t>(t0) + (30 * day)});
        }
        auto b = proto::encode_cell_key_revocations(l);
        BOOST_REQUIRE(b.has_value());
        proto::set_cell_key_signature(*b, root.sign(proto::cell_key_signed_bytes(*b)));
        return *b;
    }
};

const std::vector<std::byte> message{std::byte{1}, std::byte{2}, std::byte{3}};

auto check(const SignatureVerifier& v, const TestSigner& s, ak::hull::KeyId id)
    -> std::expected<void, VerifyError> {
    const auto sig = s.sign(message);
    return v.verify(message, sig, id);
}

auto check_regional(const SignatureVerifier& v, const TestSigner& s, ak::hull::KeyId id)
    -> std::expected<void, VerifyError> {
    const auto sig = s.sign(message);
    return v.verify_regional(message, sig, id);
}

}  // namespace

BOOST_FIXTURE_TEST_SUITE(cell_key_trust, Fixture,
                         *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(root_keys_verify_everything_without_certificates) {
    BOOST_TEST(check(verifier, root, root_id).has_value());
    BOOST_TEST(check_regional(verifier, root, root_id).has_value());
    BOOST_TEST((check(verifier, cell, cell_key_id).error() == VerifyError::unknown_key));
    BOOST_TEST(verifier.certificates().empty());
}

BOOST_AUTO_TEST_CASE(a_certified_cell_key_verifies_commands_not_regional_frames) {
    BOOST_TEST((verifier.install_certificate(cell_cert()) == InstallResult::installed));
    BOOST_TEST(check(verifier, cell, cell_key_id).has_value());
    BOOST_TEST((check_regional(verifier, cell, cell_key_id).error() == VerifyError::wrong_purpose));
    // The certified key's signature, not anyone's under its ID.
    BOOST_TEST((check(verifier, regional, cell_key_id).error() == VerifyError::bad_signature));
    BOOST_TEST(verifier.certificates().size() == 1U);
}

BOOST_AUTO_TEST_CASE(the_regional_key_verifies_regional_frames_only) {
    BOOST_TEST((verifier.install_certificate(regional_cert()) == InstallResult::installed));
    BOOST_TEST(check_regional(verifier, regional, regional_key_id).has_value());
    BOOST_TEST((check(verifier, regional, regional_key_id).error() == VerifyError::wrong_purpose));
    // Every cell accepts the regional key.
    auto other = make(my_cell + 1);
    BOOST_TEST((other.install_certificate(regional_cert()) == InstallResult::installed));
}

BOOST_AUTO_TEST_CASE(another_cells_key_is_refused) {
    BOOST_TEST((verifier.install_certificate(cell_cert(5, my_cell + 1)).error() ==
                CertificateError::wrong_cell));
    BOOST_TEST((check(verifier, cell, cell_key_id).error() == VerifyError::unknown_key));
}

BOOST_AUTO_TEST_CASE(only_a_root_key_certifies) {
    // Signed by the cell key itself, claiming root_id: bad signature.
    BOOST_TEST(
        (verifier
             .install_certificate(certificate(fields(proto::CellKeyPurpose::cell, my_cell,
                                                     cell_key_id, ak::test::rfc_test2_public, 5),
                                              cell))
             .error() == CertificateError::bad_signature));
    // Naming a signer that is not a compiled-in root, even a certified one.
    BOOST_REQUIRE(verifier.install_certificate(cell_cert()).has_value());
    auto c = fields(proto::CellKeyPurpose::cell, my_cell, 0x11, ak::test::rfc_test3_public, 7);
    c.key_id = cell_key_id;
    BOOST_TEST((verifier.install_certificate(certificate(c, cell)).error() ==
                CertificateError::not_a_root_key));
}

BOOST_AUTO_TEST_CASE(a_certified_id_may_not_shadow_a_root_key) {
    // proto already refuses cell_key_id == key_id for the signer; a second
    // root key is what could collide.
    const std::array keys{ak::test::controller_key(root_id, ak::test::rfc_test1_public),
                          ak::test::controller_key(cell_key_id, ak::test::rfc_test3_public)};
    auto v = SignatureVerifier::create(
        keys, CellTrust{.cell_id = my_cell, .skew = {}, .wall_clock = clock.fn()});
    BOOST_REQUIRE(v.has_value());
    BOOST_TEST((v->install_certificate(cell_cert()).error() == CertificateError::key_id_collision));
}

BOOST_AUTO_TEST_CASE(windows_are_checked_on_every_use) {
    BOOST_REQUIRE(verifier.install_certificate(cell_cert()).has_value());
    clock.now->store(t0 + static_cast<std::int64_t>(30 * day) + 60);  // inside the skew
    BOOST_TEST(check(verifier, cell, cell_key_id).has_value());
    clock.now->store(t0 + static_cast<std::int64_t>(30 * day) + 61);
    BOOST_TEST((check(verifier, cell, cell_key_id).error() == VerifyError::not_valid_now));
    clock.now->store(t0 - 61);  // before not_before, beyond the skew
    BOOST_TEST((check(verifier, cell, cell_key_id).error() == VerifyError::not_valid_now));
    // An expired certificate is not installed at all.
    clock.now->store(t0 + static_cast<std::int64_t>(31 * day));
    auto fresh = make(my_cell);
    BOOST_TEST((fresh.install_certificate(cell_cert()).error() == CertificateError::expired));
}

BOOST_AUTO_TEST_CASE(revocation_drops_the_key_at_once) {
    BOOST_REQUIRE(verifier.install_certificate(cell_cert(5)).has_value());
    BOOST_REQUIRE(verifier.install_certificate(regional_cert(6)).has_value());
    BOOST_TEST((verifier.install_revocations(revocations(1, {5})) == InstallResult::installed));
    BOOST_TEST((check(verifier, cell, cell_key_id).error() == VerifyError::unknown_key));
    BOOST_TEST(check_regional(verifier, regional, regional_key_id).has_value());
    BOOST_TEST(verifier.revocations_version() == 1U);
    // A revoked certificate cannot come back; a re-certification under a
    // new serial can.
    BOOST_TEST((verifier.install_certificate(cell_cert(5)).error() == CertificateError::revoked));
    BOOST_TEST((verifier.install_certificate(cell_cert(8)) == InstallResult::installed));
    BOOST_TEST(check(verifier, cell, cell_key_id).has_value());
}

BOOST_AUTO_TEST_CASE(revocation_lists_only_move_forward) {
    BOOST_REQUIRE(verifier.install_revocations(revocations(2, {9})).has_value());
    BOOST_TEST((verifier.install_revocations(revocations(2, {9})) == InstallResult::redelivered));
    BOOST_TEST(
        (verifier.install_revocations(revocations(1, {})).error() == CertificateError::stale));
    BOOST_TEST(
        (verifier.install_revocations(revocations(2, {})).error() == CertificateError::stale));
    // A list signed by anything but a root key is refused.
    auto forged = revocations(3, {});
    proto::set_cell_key_signature(forged, cell.sign(proto::cell_key_signed_bytes(forged)));
    BOOST_TEST((verifier.install_revocations(forged).error() == CertificateError::bad_signature));
    BOOST_TEST(verifier.revocations_version() == 2U);
}

BOOST_AUTO_TEST_CASE(rotation_replaces_by_serial) {
    BOOST_REQUIRE(verifier.install_certificate(cell_cert(5)).has_value());
    BOOST_TEST((verifier.install_certificate(cell_cert(5)) == InstallResult::redelivered));
    BOOST_TEST((verifier.install_certificate(cell_cert(7)) == InstallResult::installed));
    BOOST_TEST((verifier.install_certificate(cell_cert(6)).error() == CertificateError::stale));
    BOOST_TEST(verifier.certificates().front().serial == 7U);
}

BOOST_AUTO_TEST_CASE(the_table_is_bounded_and_expired_entries_make_room) {
    for (proto::KeyId id = 0x40; id < 0x40 + ak::hull::max_certified_keys; ++id) {
        auto c = fields(proto::CellKeyPurpose::cell, my_cell, id, ak::test::rfc_test2_public, id);
        if (id == 0x40) {
            c.not_after = static_cast<std::uint64_t>(t0) + day;
        }
        BOOST_REQUIRE(verifier.install_certificate(certificate(c, root)).has_value());
    }
    BOOST_TEST((verifier.install_certificate(cell_cert()).error() == CertificateError::table_full));
    clock.now->store(t0 + static_cast<std::int64_t>(2 * day));
    BOOST_TEST((verifier.install_certificate(cell_cert()) == InstallResult::installed));
}

BOOST_AUTO_TEST_CASE(without_cell_trust_nothing_is_delegated) {
    const std::array keys{ak::test::controller_key(root_id, ak::test::rfc_test1_public)};
    auto v = SignatureVerifier::create(keys);
    BOOST_REQUIRE(v.has_value());
    BOOST_TEST((v->install_certificate(cell_cert()).error() == CertificateError::no_cell_trust));
    BOOST_TEST(
        (v->install_revocations(revocations(1, {})).error() == CertificateError::no_cell_trust));
    BOOST_TEST(check(*v, root, root_id).has_value());
    BOOST_TEST(check_regional(*v, root, root_id).has_value());
}

BOOST_AUTO_TEST_CASE(one_cell_moves_to_delegation_and_back) {
    // Requirement 5.5: cell 0, signed by the root, then by a certified key
    // for cell 0, then by the root again; the server keeps running
    // throughout and never needs new trust configuration.
    auto v = make(0);
    BOOST_TEST(check(v, root, root_id).has_value());
    BOOST_REQUIRE(v.install_certificate(cell_cert(5, 0)).has_value());
    BOOST_TEST(check(v, cell, cell_key_id).has_value());
    BOOST_TEST(check(v, root, root_id).has_value());
    BOOST_REQUIRE(v.install_revocations(revocations(1, {5})).has_value());
    BOOST_TEST(!check(v, cell, cell_key_id).has_value());
    BOOST_TEST(check(v, root, root_id).has_value());
}

BOOST_AUTO_TEST_CASE(installs_race_safely_with_verification) {
    BOOST_REQUIRE(verifier.install_certificate(cell_cert(5)).has_value());
    const auto sig = cell.sign(message);
    std::atomic<bool> stop{false};
    std::atomic<int> failures{0};
    std::vector<std::jthread> readers;
    for (int i = 0; i < 4; ++i) {
        readers.emplace_back([&] {
            while (!stop.load()) {
                // Every serial certifies the same key, so verification must
                // never fail while certificates rotate.
                if (!verifier.verify(message, sig, cell_key_id)) {
                    failures.fetch_add(1);
                }
            }
        });
    }
    for (std::uint64_t serial = 6; serial < 200; ++serial) {
        BOOST_REQUIRE(verifier.install_certificate(cell_cert(serial)).has_value());
    }
    stop.store(true);
    readers.clear();
    BOOST_TEST(failures.load() == 0);
}

BOOST_AUTO_TEST_CASE(the_cell_id_option_is_parsed) {
    std::optional<std::uint32_t> parsed;
    BOOST_TEST(!ak::hull::parse_cell_option("--controller-key", "7", parsed).has_value());
    BOOST_TEST(!parsed.has_value());
    BOOST_TEST(
        (ak::hull::parse_cell_option("--cell-id", "7", parsed) == std::optional<bool>{true}));
    BOOST_TEST(parsed.value_or(~0U) == 7U);
    BOOST_TEST(
        (ak::hull::parse_cell_option("--cell-id", "0x10", parsed) == std::optional<bool>{true}));
    BOOST_TEST(parsed.value_or(~0U) == 0x10U);
    BOOST_TEST(
        (ak::hull::parse_cell_option("--cell-id", "0", parsed) == std::optional<bool>{true}));
    BOOST_TEST(parsed.value_or(~0U) == 0U);
    for (const auto* bad : {"", "0x", "-1", "7x", "4294967296", "cell"}) {
        BOOST_TEST(
            (ak::hull::parse_cell_option("--cell-id", bad, parsed) == std::optional<bool>{false}));
    }
}

BOOST_AUTO_TEST_CASE(a_role_delegates_only_with_a_cell) {
    const std::array keys{ak::test::controller_key(root_id, ak::test::rfc_test1_public)};
    auto plain = ak::hull::make_controller_verifier(keys, std::nullopt);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST((ak::hull::install_cell_key_frame(*plain, revocations(1, {})).error() ==
                CertificateError::no_cell_trust));
    auto celled = ak::hull::make_controller_verifier(keys, my_cell);
    BOOST_REQUIRE(celled.has_value());
    BOOST_TEST((ak::hull::install_cell_key_frame(*celled, revocations(1, {})) ==
                InstallResult::installed));
    BOOST_TEST(check(*celled, root, root_id).has_value());
}

BOOST_AUTO_TEST_CASE(the_sink_installs_either_frame_and_answers_the_link) {
    using Status = ak::helm::oar::Status;
    auto shared = std::make_shared<SignatureVerifier>(make(my_cell));
    const auto sink = ak::hull::cell_key_sink(shared);
    BOOST_TEST((sink(cell_cert(5)) == Status::ok));
    BOOST_TEST((sink(cell_cert(5)) == Status::ok));  // redelivered after a restart
    BOOST_TEST(check(*shared, cell, cell_key_id).has_value());
    BOOST_TEST((sink(revocations(1, {5})) == Status::ok));
    BOOST_TEST((check(*shared, cell, cell_key_id).error() == VerifyError::unknown_key));
    BOOST_TEST(shared->revocations_version() == 1U);
    BOOST_TEST((sink(cell_cert(7, my_cell + 1)) == Status::failed));  // another cell's
    BOOST_TEST((sink(revocations(1, {})) == Status::failed));         // not newer
    BOOST_TEST((sink(std::vector<std::byte>(3)) == Status::bad_request));
    BOOST_TEST((sink({}) == Status::bad_request));

    const std::array keys{ak::test::controller_key(root_id, ak::test::rfc_test1_public)};
    auto plain = ak::hull::make_controller_verifier(keys, std::nullopt);
    BOOST_REQUIRE(plain.has_value());
    const auto refuse =
        ak::hull::cell_key_sink(std::make_shared<SignatureVerifier>(std::move(*plain)));
    BOOST_TEST((refuse(cell_cert(5)) == Status::unsupported));
}

// hull-agent's end of CELL_KEY_CHUNK (task 3c): chunks reassemble in order,
// anything else aborts, and the install's answer goes back to helm.
auto chunks(const std::vector<std::byte>& frame) -> std::vector<ak::helm::mailbox::CellKeyChunk> {
    namespace mb = ak::helm::mailbox;
    std::vector<mb::CellKeyChunk> out;
    for (std::size_t off = 0; off < frame.size(); off += mb::max_standing_chunk) {
        const auto n = std::min(mb::max_standing_chunk, frame.size() - off);
        mb::CellKeyChunk c{.total = static_cast<std::uint32_t>(frame.size()),
                           .offset = static_cast<std::uint32_t>(off),
                           .len = static_cast<std::uint16_t>(n),
                           .bytes = {}};
        std::copy_n(frame.begin() + static_cast<std::ptrdiff_t>(off), n, c.bytes.begin());
        out.push_back(c);
    }
    return out;
}

BOOST_AUTO_TEST_CASE(the_receiver_reassembles_and_installs) {
    using Status = ak::helm::mailbox::Status;
    ak::hull::CellKeyReceiver receiver{verifier};
    const auto cert = chunks(cell_cert(5));
    BOOST_REQUIRE(cert.size() == 1U);
    BOOST_TEST((receiver.chunk(cert[0]) == Status::ok));
    BOOST_TEST(check(verifier, cell, cell_key_id).has_value());

    // A list of 100 entries spans many chunks; only the last one answers
    // for the install.
    std::vector<std::uint64_t> serials(100);
    std::ranges::iota(serials, std::uint64_t{100});
    serials.front() = 5;  // entries are in serial order
    const auto list = chunks(revocations(1, serials));
    BOOST_REQUIRE(list.size() > 2U);
    for (std::size_t i = 0; i + 1 < list.size(); ++i) {
        BOOST_TEST((receiver.chunk(list[i]) == Status::ok));
    }
    BOOST_TEST(verifier.revocations_version() == 0U);
    BOOST_TEST((receiver.chunk(list.back()) == Status::ok));
    BOOST_TEST(verifier.revocations_version() == 1U);
    BOOST_TEST((check(verifier, cell, cell_key_id).error() == VerifyError::unknown_key));

    // A gap, a changed total or a stray continuation aborts the transfer.
    const auto next = chunks(revocations(2, serials));
    BOOST_TEST((receiver.chunk(next[0]) == Status::ok));
    BOOST_TEST((receiver.chunk(next[2]) == Status::malformed));
    BOOST_TEST((receiver.chunk(next[1]) == Status::malformed));  // nothing started now
    auto changed = next[1];
    BOOST_TEST((receiver.chunk(next[0]) == Status::ok));
    changed.total += 1;
    BOOST_TEST((receiver.chunk(changed) == Status::malformed));
    BOOST_TEST(receiver.stats().transfers_aborted == 3U);
    BOOST_TEST(verifier.revocations_version() == 1U);

    // Refusals: stale, revoked, another cell, not root-signed.
    BOOST_TEST((receiver.chunk(list.back()) == Status::malformed));  // a lone continuation
    BOOST_TEST((receiver.chunk(chunks(revocations(1, {}))[0]) == Status::conflict));
    BOOST_TEST((receiver.chunk(cert[0]) == Status::conflict));
    BOOST_TEST((receiver.chunk(chunks(cell_cert(9, my_cell + 1))[0]) == Status::conflict));
    BOOST_TEST(
        (receiver.chunk(chunks(certificate(fields(proto::CellKeyPurpose::cell, my_cell, cell_key_id,
                                                  ak::test::rfc_test2_public, 9),
                                           cell))[0]) == Status::bad_signature));
    BOOST_TEST(receiver.stats().installed == 2U);
    BOOST_TEST(receiver.stats().refused == 4U);
}

BOOST_AUTO_TEST_CASE(mailbox_answers_follow_the_install) {
    using Status = ak::helm::mailbox::Status;
    using R = std::expected<InstallResult, CertificateError>;
    BOOST_TEST((ak::hull::mailbox_status(R{InstallResult::installed}) == Status::ok));
    BOOST_TEST((ak::hull::mailbox_status(R{InstallResult::redelivered}) == Status::ok));
    BOOST_TEST((ak::hull::mailbox_status(R{std::unexpect, CertificateError::no_cell_trust}) ==
                Status::unsupported));
    BOOST_TEST((ak::hull::mailbox_status(R{std::unexpect, CertificateError::undecodable}) ==
                Status::malformed));
    BOOST_TEST((ak::hull::mailbox_status(R{std::unexpect, CertificateError::not_a_root_key}) ==
                Status::bad_signature));
    BOOST_TEST((ak::hull::mailbox_status(R{std::unexpect, CertificateError::table_full}) ==
                Status::conflict));
}

BOOST_AUTO_TEST_SUITE_END()
