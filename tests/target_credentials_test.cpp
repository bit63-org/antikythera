// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 17, Requirement 14.2: the logins helm
// draws for an NVMe/TCP or iSCSI attachment.

#define BOOST_TEST_MODULE target_credentials_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "helm/oar_protocol.hpp"
#include "helm/target_credentials.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace oar = ak::helm::oar;
using ak::proto::GuestBlockInterface;

namespace {

constexpr std::uint64_t vm = 0x0123'4567'89ab'cdefULL;

// Bytes 0, 1, 2, ... across every call.
struct Counter {
    std::uint8_t next{0};
    auto operator()(std::span<std::byte> out) -> bool {
        for (auto& b : out) {
            b = static_cast<std::byte>(next++);
        }
        return true;
    }
};

auto chap_alphabet(std::string_view s) -> bool {
    for (const char c : s) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (!ok) {
            return false;
        }
    }
    return true;
}

}  // namespace

BOOST_AUTO_TEST_CASE(dhchap_secret_matches_the_nvme_form,
                     *boost::unit_test::timeout(ak::test::unit_timeout_seconds)) {
    // base64(key | CRC-32(key) little-endian), as nvme gen-dhchap-key and
    // the kernel's nvme_auth_extract_key have it (checked with zlib).
    std::array<std::byte, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::byte>(i);
    }
    BOOST_TEST(helm::dhchap_secret(key) ==
               "DHHC-1:00:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+KfiaR:");
}

BOOST_AUTO_TEST_CASE(nvme_tcp_logins, *boost::unit_test::timeout(ak::test::unit_timeout_seconds)) {
    auto c = helm::TargetCredentials::draw(GuestBlockInterface::nvme_tcp, vm, Counter{});
    BOOST_TEST_REQUIRE(c.has_value());
    BOOST_TEST(c->name() == "nqn.2026-12.org.bit63.kythira:host:vm-0123456789abcdef");
    BOOST_TEST(c->user().empty());
    BOOST_TEST(c->peer_user().empty());
    // The first 32 bytes are the host's, the next 32 the controller's.
    BOOST_TEST(c->secret() == "DHHC-1:00:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh+KfiaR:");
    BOOST_TEST(c->peer_secret().starts_with("DHHC-1:00:ICEi"));
    const auto a = c->access(oar::target_function_bit | 3U);
    BOOST_TEST(a.fn == (oar::target_function_bit | 3U));
    BOOST_TEST((a.interface == GuestBlockInterface::nvme_tcp));
    BOOST_TEST(a.secret == c->secret());
    // The role's codec takes it as it is.
    BOOST_TEST(oar::encode_target_access(a).has_value());

    // Moving hands the logins over and leaves none behind.
    auto moved = std::move(*c);
    BOOST_TEST(moved.secret().starts_with("DHHC-1:00:AAEC"));
    BOOST_TEST(
        c->secret().empty());  // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
}

BOOST_AUTO_TEST_CASE(iscsi_logins, *boost::unit_test::timeout(ak::test::unit_timeout_seconds)) {
    auto c = helm::TargetCredentials::draw(GuestBlockInterface::iscsi, vm, Counter{});
    BOOST_TEST_REQUIRE(c.has_value());
    BOOST_TEST(c->name() == "iqn.2026-12.org.bit63.kythira:vm-0123456789abcdef");
    BOOST_TEST(c->user() == c->name());
    BOOST_TEST(c->peer_user() == helm::target_chap_name);
    BOOST_TEST(c->secret().size() == 16U);
    BOOST_TEST(c->peer_secret().size() == 16U);
    BOOST_TEST(chap_alphabet(c->secret()));
    BOOST_TEST(chap_alphabet(c->peer_secret()));
    BOOST_TEST(c->secret() != c->peer_secret());
    // Bytes 0-15 map to the alphabet's first 16 characters.
    BOOST_TEST(c->secret() == "ABCDEFGHIJKLMNOP");
    BOOST_TEST(oar::encode_target_access(c->access(oar::target_function_bit)).has_value());
}

BOOST_AUTO_TEST_CASE(refusals, *boost::unit_test::timeout(ak::test::unit_timeout_seconds)) {
    BOOST_TEST(!helm::TargetCredentials::draw(GuestBlockInterface::nvme, vm, Counter{}));
    BOOST_TEST(!helm::TargetCredentials::draw(GuestBlockInterface::virtio_blk, vm, Counter{}));
    const auto broken = [](std::span<std::byte>) { return false; };
    BOOST_TEST(!helm::TargetCredentials::draw(GuestBlockInterface::nvme_tcp, vm, broken));
    BOOST_TEST(!helm::TargetCredentials::draw(GuestBlockInterface::iscsi, vm, broken));
    // The system source works.
    const auto a = helm::TargetCredentials::draw(GuestBlockInterface::iscsi, vm);
    const auto b = helm::TargetCredentials::draw(GuestBlockInterface::iscsi, vm);
    BOOST_TEST_REQUIRE((a && b));
    BOOST_TEST(a->secret() != b->secret());
}
