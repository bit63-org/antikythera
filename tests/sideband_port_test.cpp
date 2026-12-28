// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 12: the split placement's
// sideband key file and a data role's pin of helm's key. The session over
// a real card port is tests/sideband_ethernet_netns.sh's.

#define BOOST_TEST_MODULE sideband_port_test
#include <boost/test/unit_test.hpp>

#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <string>

#include "helm/sideband_port.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
using ak::test::unit_timeout_seconds;

namespace {

struct TempDir {
    TempDir() {
        std::string tmpl =
            (std::filesystem::temp_directory_path() / "sideband_port_test.XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() { std::filesystem::remove_all(path); }
    std::filesystem::path path;
};

auto key_of(std::uint8_t b) -> helm::sideband_frame::PublicKey {
    helm::sideband_frame::PublicKey k{};
    k.fill(std::byte{b});
    return k;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(sideband_port, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_card_keeps_its_key_across_boots) {
    const TempDir dir;
    const auto file = dir.path / "sideband.key";
    const auto first = helm::load_sideband_key(file);
    BOOST_REQUIRE_MESSAGE(first.has_value(), (first ? std::string{} : first.error()));
    BOOST_TEST(std::filesystem::file_size(file) == 32U);
    struct stat st{};
    BOOST_REQUIRE(::stat(file.c_str(), &st) == 0);
    BOOST_TEST((st.st_mode & 0777U) == 0600U);
    BOOST_TEST(!std::filesystem::exists(dir.path / "sideband.key.new"));
    const auto again = helm::load_sideband_key(file);
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST((again->public_key == first->public_key));
    BOOST_TEST((again->private_key == first->private_key));

    // A file of the wrong size is refused, not replaced.
    {
        std::ofstream out{file, std::ios::binary | std::ios::trunc};
        out << "short";
    }
    const auto bad = helm::load_sideband_key(file);
    BOOST_REQUIRE(!bad.has_value());
    BOOST_TEST(bad.error().find("not a 32-byte key") != std::string::npos);
    BOOST_TEST(std::filesystem::file_size(file) == 5U);
    // Nowhere to write a new one.
    BOOST_TEST(!helm::load_sideband_key(dir.path / "missing" / "sideband.key").has_value());
}

BOOST_AUTO_TEST_CASE(the_first_key_is_pinned_and_only_it_is_taken) {
    const TempDir dir;
    helm::FilePin pin{dir.path / "helm.pin"};
    BOOST_TEST(!pin.pinned().has_value());
    BOOST_TEST(pin.accept(key_of(1)));
    BOOST_TEST((pin.pinned() == key_of(1)));
    BOOST_TEST(pin.accept(key_of(1)));
    BOOST_TEST(!pin.accept(key_of(2)));  // a moved or tapped cable
    // Another FilePin on the same file (the role restarted) holds it too.
    helm::FilePin later{dir.path / "helm.pin"};
    BOOST_TEST(!later.accept(key_of(2)));
    BOOST_TEST(later.accept(key_of(1)));
    // Removing the file pairs the card with another control card.
    std::filesystem::remove(dir.path / "helm.pin");
    BOOST_TEST(later.accept(key_of(2)));
    BOOST_TEST(!pin.accept(key_of(1)));
    // A damaged pin refuses everything.
    {
        std::ofstream out{dir.path / "helm.pin", std::ios::binary | std::ios::trunc};
        out << "x";
    }
    BOOST_TEST(!pin.accept(key_of(2)));
}

BOOST_AUTO_TEST_CASE(a_missing_card_port_is_an_error) {
    auto key = helm::make_sideband_key();
    BOOST_REQUIRE(key.has_value());
    auto e = helm::EthernetSideband::open("ak-no-such-port", helm::sideband_frame::Role::data, 1,
                                          *key, [](const auto&) { return true; });
    BOOST_REQUIRE(!e.has_value());
    BOOST_TEST(e.error().step.find("ak-no-such-port") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
