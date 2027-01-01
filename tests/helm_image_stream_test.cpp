// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 5b, design "Planned handover": the
// helm guest image stream. helm's Sender puts a descriptor and its image
// on a vsock link; hull's HelmImageReceiver takes only the image it asked
// for, signed by a helm image key, never more bytes than the descriptor
// says, and keeps it only once the whole pair verifies.

#define BOOST_TEST_MODULE helm_image_stream_test
#include <boost/test/unit_test.hpp>

#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "ed25519_test_support.hpp"
#include "helm/image_stream.hpp"
#include "helm/vsock_link.hpp"
#include "hull/helm_image_receiver.hpp"
#include "hull/measured_boot.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/host_image.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace proto = ak::proto;
using ak::helm::VsockLink;
using ak::helm::image_stream::Sender;
using ak::hull::HelmImageReceiver;
using ak::test::unit_timeout_seconds;

namespace {

constexpr ak::hull::KeyId image_key_id = 7;

struct TempDir {
    fs::path path;
    TempDir() {
        std::string tmpl = (fs::temp_directory_path() / "ak-image-stream-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() { fs::remove_all(path); }
};

struct Signed {
    std::vector<std::byte> descriptor;
    std::vector<std::byte> image;
    proto::ImageDigest digest{};
};

// An image of `size` bytes (several stream chunks) and its descriptor,
// signed by the test image key unless `sign` is false.
auto make_image(std::size_t size = 5000, bool sign = true,
                proto::HostImageKind kind = proto::HostImageKind::helm_guest) -> Signed {
    Signed s;
    for (std::size_t i = 0; i < size; ++i) {
        s.image.push_back(static_cast<std::byte>(i * 13));
    }
    proto::HostImage h;
    h.key_id = image_key_id;
    h.image_version = 4;
    h.size = s.image.size();
    h.kind = kind;
    h.digest = ak::hull::sha256(s.image).value();
    s.digest = h.digest;
    s.descriptor = proto::encode_host_image(h).value();
    if (sign) {
        const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
        proto::set_host_image_signature(s.descriptor,
                                        signer.sign(proto::host_image_signed_bytes(s.descriptor)));
    }
    return s;
}

auto keys() -> ak::hull::SignatureVerifier {
    const std::array k{ak::test::controller_key(image_key_id, ak::test::rfc_test1_public)};
    return ak::hull::SignatureVerifier::create(k).value();
}

// The two ends of one stream: helm's and hull's.
auto link_pair() -> std::pair<std::unique_ptr<VsockLink>, std::unique_ptr<VsockLink>> {
    std::array<int, 2> fds{};
    BOOST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.data()) == 0);
    return {std::move(VsockLink::adopt(fds[0]).value()),
            std::move(VsockLink::adopt(fds[1]).value())};
}

auto slurp(const fs::path& p) -> std::vector<std::byte> {
    std::ifstream in{p, std::ios::binary};
    std::vector<char> text{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    const auto bytes = std::as_bytes(std::span{text});
    return {bytes.begin(), bytes.end()};
}

// Pumps both ends until the receiver has an outcome (or `rounds` pass).
auto run(Sender& sender, HelmImageReceiver& receiver, int rounds = 10000) -> void {
    for (int i = 0; i < rounds; ++i) {
        (void)sender.pump();
        if (receiver.pump()) {
            return;
        }
    }
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_signed_image_is_staged_whole,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    TempDir dir;
    const auto verifier = keys();
    const auto s = make_image(200'000);  // bigger than the link's unsent buffer
    auto [helm_end, hull_end] = link_pair();
    Sender sender{std::move(helm_end), s.descriptor, s.image};
    HelmImageReceiver receiver{std::move(hull_end), s.digest, dir.path, verifier};
    run(sender, receiver);
    BOOST_TEST_REQUIRE(receiver.done(), receiver.failed());
    BOOST_TEST(sender.pump());
    BOOST_TEST(receiver.received() == s.image.size());
    BOOST_TEST(receiver.path() == dir.path / (proto::digest_hex(s.digest) + ".raw"));
    BOOST_TEST((slurp(receiver.path()) == s.image));
    BOOST_TEST((slurp(receiver.path().string() + ".akhi.raw") == s.descriptor));
    BOOST_TEST_REQUIRE(receiver.image().has_value());
    BOOST_TEST((receiver.image()->digest == s.digest));
    struct stat st{};
    BOOST_TEST_REQUIRE(::stat(receiver.path().c_str(), &st) == 0);
    BOOST_TEST((st.st_mode & 0777U) == 0644U);  // the VMMs read it
}

BOOST_AUTO_TEST_CASE(only_the_image_asked_for_is_taken,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    TempDir dir;
    const auto verifier = keys();
    const auto s = make_image();
    const auto other = make_image(4000);
    auto [helm_end, hull_end] = link_pair();
    Sender sender{std::move(helm_end), other.descriptor, other.image};
    HelmImageReceiver receiver{std::move(hull_end), s.digest, dir.path, verifier};
    run(sender, receiver);
    BOOST_TEST(!receiver.done());
    BOOST_TEST(receiver.failed().find("another image") != std::string::npos);
    BOOST_TEST(fs::is_empty(dir.path));
}

BOOST_AUTO_TEST_CASE(an_unsigned_or_foreign_descriptor_costs_no_image_bytes,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    TempDir dir;
    const auto verifier = keys();
    for (const auto& s :
         {make_image(5000, false), make_image(5000, true, proto::HostImageKind::hull)}) {
        auto [helm_end, hull_end] = link_pair();
        Sender sender{std::move(helm_end), s.descriptor, s.image};
        HelmImageReceiver receiver{std::move(hull_end), s.digest, dir.path, verifier};
        run(sender, receiver);
        BOOST_TEST(!receiver.done());
        BOOST_TEST(!receiver.failed().empty());
        BOOST_TEST(receiver.received() == 0U);
        BOOST_TEST(fs::is_empty(dir.path));
    }
}

BOOST_AUTO_TEST_CASE(a_stream_that_ends_short_or_runs_long_is_dropped,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    TempDir dir;
    const auto verifier = keys();
    const auto s = make_image();
    {
        // helm hangs up after half the image.
        auto [helm_end, hull_end] = link_pair();
        auto half = s.image;
        half.resize(half.size() / 2);
        auto sender = std::make_unique<Sender>(std::move(helm_end), s.descriptor, half);
        HelmImageReceiver receiver{std::move(hull_end), s.digest, dir.path, verifier};
        for (int i = 0; i < 100 && !sender->pump(); ++i) {
            (void)receiver.pump();
        }
        sender.reset();  // closes helm's end
        for (int i = 0; i < 100 && !receiver.pump(); ++i) {
        }
        BOOST_TEST(!receiver.done());
        BOOST_TEST(receiver.failed().find("short") != std::string::npos);
        BOOST_TEST(fs::is_empty(dir.path));
    }
    {
        // More bytes than the descriptor says.
        auto [helm_end, hull_end] = link_pair();
        auto longer = s.image;
        longer.push_back(std::byte{1});
        Sender sender{std::move(helm_end), s.descriptor, longer};
        HelmImageReceiver receiver{std::move(hull_end), s.digest, dir.path, verifier};
        run(sender, receiver);
        // The image is whole (and verifies) before the extra byte is read,
        // or the extra byte is refused: either way no wrong image is kept.
        if (receiver.done()) {
            BOOST_TEST((slurp(receiver.path()) == s.image));
        } else {
            BOOST_TEST(receiver.failed().find("more image bytes") != std::string::npos);
        }
    }
    {
        // The right length, the wrong bytes.
        auto [helm_end, hull_end] = link_pair();
        auto bad = s.image;
        bad[17] ^= std::byte{0x40};
        Sender sender{std::move(helm_end), s.descriptor, bad};
        HelmImageReceiver receiver{std::move(hull_end), s.digest, dir.path, verifier};
        run(sender, receiver);
        BOOST_TEST(!receiver.done());
        BOOST_TEST(receiver.failed().find("does not verify") != std::string::npos);
    }
}
