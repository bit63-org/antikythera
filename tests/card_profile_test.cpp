// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/host-model-profiles/ Requirement 6.1, task 8: the card's
// model profile. Which lines a card section may hold, how it is applied
// to the image's init.conf, how ak-card-init reads the ak-provisioning
// partition (no profile, a profile checked with the image keys, anything
// else refused), and the installer's check before it writes one.

#define BOOST_TEST_MODULE card_profile_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <span>
#include <string>
#include <vector>

#include "card/card_profile.hpp"
#include "card/init_config.hpp"
#include "ed25519_test_support.hpp"
#include "proto/model_profile.hpp"
#include "test_support.hpp"

namespace card = ak::card;
namespace hull = ak::hull;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using card::InitConfigError;

namespace {

constexpr proto::KeyId key_id = 3;

constexpr std::string_view image_conf = R"(cgroup system cpus=0-1
cgroup oar cpus=2-3
service helm system /usr/bin/ak-helm
service oar-net oar /usr/bin/ak-oar-net
roles control helm
roles data oar-net
)";

constexpr std::string_view card_section =
    "# r640-bf2's ports\n"
    "link 02:00:00:00:00:01 oob0\n"
    "address oob0 10.0.0.2/24 via 10.0.0.1\n"
    "roles data helm oar-net\n";

auto record(std::string card_text) -> std::vector<std::byte> {
    auto b = hull::build_model_profile({.model = "r640-bf2",
                                        .release = 42,
                                        .key_id = key_id,
                                        .hull = "server-id partition\n",
                                        .helm = "",
                                        .card = std::move(card_text)});
    BOOST_REQUIRE(b.has_value());
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    proto::set_model_profile_signature(*b, signer.sign(proto::model_profile_signed_bytes(*b)));
    return *b;
}

auto verifier() -> hull::SignatureVerifier {
    const std::vector keys{ak::test::controller_key(key_id, ak::test::rfc_test1_public)};
    auto v = hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(v.has_value());
    return std::move(*v);
}

// The partition: the record from byte 0, then zeros.
auto partition(std::span<const std::byte> r) -> std::vector<std::byte> {
    std::vector<std::byte> p(card::card_profile_read_size);
    std::ranges::copy(r, p.begin());
    return p;
}

auto section_error(std::string_view s) -> card::InitConfigProblem {
    auto ok = card::check_card_section(s);
    BOOST_REQUIRE(!ok.has_value());
    return ok.error();
}

}  // namespace

BOOST_AUTO_TEST_SUITE(card_profile, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_card_section_holds_only_the_per_machine_lines) {
    BOOST_TEST(card::check_card_section(card_section).has_value());
    BOOST_TEST(card::check_card_section("").has_value());
    BOOST_TEST(card::check_card_section("roles combined\n").has_value());
    // Programs and cgroups belong to the image.
    BOOST_TEST((section_error("link 02:00:00:00:00:01 a\nservice x y /bin/x\n") ==
                card::InitConfigProblem{.line = 2, .error = InitConfigError::unknown_directive}));
    BOOST_TEST((section_error("cgroup extra\n").error == InitConfigError::unknown_directive));
    // Links and addresses are checked in full, on the section's lines.
    BOOST_TEST((section_error("\n\nlink 02:00:00:00:00:zz a\n") ==
                card::InitConfigProblem{.line = 3, .error = InitConfigError::bad_address}));
    BOOST_TEST((section_error("roles data\naddress oob0 10.0.0.2/33\n") ==
                card::InitConfigProblem{.line = 2, .error = InitConfigError::bad_address}));
    // A roles line names a part once, and names that could be services.
    BOOST_TEST((section_error("roles spare\n").error == InitConfigError::unknown_part));
    BOOST_TEST((section_error("roles data\nroles data\n").error == InitConfigError::unknown_part));
    BOOST_TEST((section_error("roles data Helm\n").error == InitConfigError::bad_name));
    BOOST_TEST((section_error("roles\n").error == InitConfigError::missing_field));
}

BOOST_AUTO_TEST_CASE(the_section_is_applied_to_the_image_text) {
    const auto merged = card::with_card_section(image_conf, card_section);
    BOOST_REQUIRE(merged.has_value());
    const auto c = card::parse_init_config(*merged);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->links.size() == 1U);
    BOOST_TEST(c->addresses.size() == 1U);
    // The section's roles line for data replaces the image's; control's stays.
    BOOST_REQUIRE(c->roles.size() == 2U);
    BOOST_TEST(c->roles[0].part == "control");
    BOOST_TEST(c->roles[1].part == "data");
    BOOST_TEST((c->roles[1].names == std::vector<std::string>{"helm", "oar-net"}));
    // The image's lines keep their numbers.
    BOOST_TEST(merged->starts_with(image_conf.substr(0, image_conf.find("roles data"))));
    // An image text without a final newline still ends its last line.
    const auto joined = card::with_card_section("cgroup a", "roles data\n");
    BOOST_REQUIRE(joined.has_value());
    BOOST_TEST(*joined == "cgroup a\nroles data\n");
    // A section that does not check is not applied.
    BOOST_TEST(!card::with_card_section(image_conf, "service x system /bin/x\n").has_value());
    // A roles line naming no such service fails against the whole text.
    const auto stray = card::with_card_section(image_conf, "roles data nosuch\n");
    BOOST_REQUIRE(stray.has_value());
    BOOST_TEST((card::parse_init_config(*stray).error().error == InitConfigError::unknown_program));
}

BOOST_AUTO_TEST_CASE(the_partition_holds_a_checked_profile_or_nothing) {
    const auto keys = verifier();
    // Nothing written: no profile, init.conf as it is.
    const std::vector<std::byte> zeros(card::card_profile_read_size);
    auto none = card::read_card_profile(zeros, &keys);
    BOOST_REQUIRE(none.has_value());
    BOOST_TEST(!none->has_value());
    BOOST_TEST(!card::read_card_profile({}, nullptr).value().has_value());

    const auto r = record(std::string{card_section});
    const auto got = card::read_card_profile(partition(r), &keys);
    BOOST_REQUIRE_MESSAGE(got.has_value(), (got ? std::string{} : got.error()));
    BOOST_REQUIRE(got->has_value());
    BOOST_TEST((*got)->profile.model == "r640-bf2");
    BOOST_TEST(((*got)->digest == hull::model_profile_digest(r).value()));
    const auto text = card::apply_card_profile(image_conf, **got);
    BOOST_REQUIRE(text.has_value());
    BOOST_TEST(card::parse_init_config(*text).has_value());

    // No keys compiled in: a profile is refused, not skipped.
    BOOST_TEST(!card::read_card_profile(partition(r), nullptr).has_value());
    // Not a profile, or a profile cut short.
    auto junk = zeros;
    junk[7] = std::byte{1};
    BOOST_TEST(!card::read_card_profile(junk, &keys).has_value());
    BOOST_TEST(!card::read_card_profile(std::span{r}.first(r.size() - 1), &keys).has_value());
    // A changed byte anywhere: the signature or a section digest fails.
    auto bad = partition(r);
    bad[proto::model_profile_header_size] ^= std::byte{1};
    const auto refused = card::read_card_profile(bad, &keys);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST(refused.error().find("model profile:") == 0U);
    bad = partition(r);
    bad[0x10] ^= std::byte{1};  // the model name, under the signature
    BOOST_TEST(!card::read_card_profile(bad, &keys).has_value());

    // A signed profile whose card section init cannot take.
    const auto with_service = record("service x system /bin/x\n");
    const auto checked = card::read_card_profile(partition(with_service), &keys);
    BOOST_REQUIRE(checked.has_value());
    const auto applied = card::apply_card_profile(image_conf, **checked);
    BOOST_REQUIRE(!applied.has_value());
    BOOST_TEST(applied.error().find("card section line 1") != std::string::npos);

    // A profile with no card section: a card model with fixed ports.
    const auto fixed = card::read_card_profile(partition(record("")), &keys);
    BOOST_REQUIRE(fixed.has_value());
    BOOST_TEST(card::apply_card_profile(image_conf, **fixed).value() == image_conf);
}

BOOST_AUTO_TEST_CASE(the_installer_checks_what_it_writes) {
    const auto r = record(std::string{card_section});
    BOOST_TEST(card::check_profile_to_install(r, 1U << 20).has_value());
    BOOST_TEST(!card::check_profile_to_install(r, r.size() - 1).has_value());
    auto longer = r;
    longer.push_back(std::byte{0});
    BOOST_TEST(!card::check_profile_to_install(longer, 1U << 20).has_value());
    BOOST_TEST(!card::check_profile_to_install(std::span{r}.first(100), 1U << 20).has_value());
    const auto e = card::check_profile_to_install(record("cgroup x\n"), 1U << 20);
    BOOST_REQUIRE(!e.has_value());
    BOOST_TEST(e.error().find("card section line 1") == 0U);
}

BOOST_AUTO_TEST_SUITE_END()
