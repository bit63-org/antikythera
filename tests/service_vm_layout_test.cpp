// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/hull-host-agent/ task 13a-13b: the service_vm_layout link
// record, kept by helm in its sealed store for every frame it writes;
// and (with AK_CARDLESS_HOSTS) KvmProvisioner, which begins a host boot
// on `kvm` once hull asks for its frame on the mailbox, and checks the
// PROVISIONED event hull answers with.

#define BOOST_TEST_MODULE service_vm_layout_test
#include <boost/test/unit_test.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "helm/flash.hpp"
#include "helm/sealed_store.hpp"
#include "helm/service_vm_layout_keeper.hpp"
#include "helm/store_anchor.hpp"
#include "proto/link.hpp"
#include "proto/service_vm_layout.hpp"
#include "test_support.hpp"
#if AK_CARDLESS_HOSTS
#include "helm/ethernet_mailbox.hpp"
#include "helm/frame_link.hpp"
#include "helm/kvm_provisioning.hpp"
#include "helm/mailbox_frame.hpp"
#endif

namespace helm = ak::helm;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using helm::PolicyVerdict;
using proto::DecodeError;

namespace {

constexpr std::uint64_t server = 7;
constexpr std::string_view one_vm =
    "service-vm khold cpus 8-10 mem 8192M drives S1 net vf 0000:41:00.0/3\n";

struct Verifier final : helm::RecordVerifier {
    [[nodiscard]] auto verify(std::span<const std::byte> /*message*/,
                              std::span<const std::byte, proto::ed25519_signature_size> sig,
                              std::uint16_t /*key_id*/) const -> bool override {
        return sig[0] == std::byte{1};
    }
};

auto record(std::uint64_t generation, std::string_view text = one_vm) -> proto::ServiceVmLayout {
    proto::ServiceVmLayout l{.key_id = 1,
                             .server_id = server,
                             .generation = generation,
                             .layout = std::string{text},
                             .signature = {}};
    l.signature.fill(std::byte{1});
    return l;
}

auto frame(const proto::ServiceVmLayout& l) -> std::vector<std::byte> {
    return proto::encode_service_vm_layout(l).value();
}

auto error_of(std::span<const std::byte> b) -> DecodeError {
    const auto got = proto::decode_service_vm_layout(b);
    BOOST_REQUIRE(!got.has_value());
    return got.error();
}

struct Store {
    Store() {
        BOOST_REQUIRE(anchor.has_value());
        store.emplace(helm::SealedStore::open(flash, **anchor).value());
    }
    helm::MemoryFlash flash{64 * 1024};
    decltype(helm::SoftwareStoreAnchor::ephemeral()) anchor =
        helm::SoftwareStoreAnchor::ephemeral();
    std::optional<helm::SealedStore> store;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(codec, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips_and_an_empty_layout_is_no_service_vms) {
    for (const auto& text : {std::string{one_vm}, std::string{}}) {
        const auto l = record(2, text);
        const auto bytes = frame(l);
        BOOST_TEST(bytes.size() == proto::min_service_vm_layout_size + text.size());
        const auto got = proto::decode_service_vm_layout(bytes);
        BOOST_REQUIRE(got.has_value());
        BOOST_TEST((*got == l));
        BOOST_TEST(proto::service_vm_layout_signed_bytes(bytes).size() ==
                   bytes.size() - proto::ed25519_signature_size);
    }
}

BOOST_AUTO_TEST_CASE(decode_is_strict) {
    const auto good = frame(record(2));
    BOOST_TEST((error_of(std::span{good}.first(10)) == DecodeError::truncated));
    BOOST_TEST((error_of(std::span{good}.first(good.size() - 1)) == DecodeError::truncated));
    auto longer = good;
    longer.push_back(std::byte{0});
    BOOST_TEST((error_of(longer) == DecodeError::trailing_bytes));
    auto bad = good;
    bad[0] = std::byte{0};
    BOOST_TEST((error_of(bad) == DecodeError::bad_magic));
    bad = good;
    bad[4] = std::byte{2};
    BOOST_TEST((error_of(bad) == DecodeError::bad_version));
    bad = good;
    bad[0x1A] = std::byte{1};
    BOOST_TEST((error_of(bad) == DecodeError::reserved_not_zero));
    bad = good;
    bad[0x20] = std::byte{'\t'};  // printable ASCII and newlines only
    BOOST_TEST((error_of(bad) == DecodeError::bad_text));
    bad = good;
    bad[good.size() - proto::ed25519_signature_size - 1] = std::byte{'x'};  // no final newline
    BOOST_TEST((error_of(bad) == DecodeError::bad_text));
}

BOOST_AUTO_TEST_CASE(encode_refuses_what_decode_would) {
    auto l = record(2);
    l.server_id = 0;
    BOOST_TEST(!proto::encode_service_vm_layout(l).has_value());
    l = record(0);
    BOOST_TEST(!proto::encode_service_vm_layout(l).has_value());
    l = record(2, "no newline");
    BOOST_TEST(!proto::encode_service_vm_layout(l).has_value());
    l = record(2, std::string(proto::max_layout_size + 1, '\n'));
    BOOST_TEST(!proto::encode_service_vm_layout(l).has_value());
}

BOOST_AUTO_TEST_CASE(is_a_signed_link_record) {
    BOOST_TEST(proto::detail::known(proto::RecordType::service_vm_layout));
    BOOST_TEST(static_cast<std::uint16_t>(proto::RecordType::service_vm_layout) == 36U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(keeper, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(keeps_the_newest_verified_record_for_this_server) {
    const Verifier v;
    helm::ServiceVmLayoutKeeper k{server, nullptr, &v};
    BOOST_TEST(k.layout().empty());
    const auto two = record(2);
    BOOST_TEST((k.offer(two, frame(two)) == PolicyVerdict::kept));
    BOOST_TEST(k.layout() == std::string{one_vm});
    const auto again = record(2, "");
    BOOST_TEST((k.offer(again, frame(again)) == PolicyVerdict::stale));
    auto other = record(3);
    other.server_id = server + 1;
    BOOST_TEST((k.offer(other, frame(other)) == PolicyVerdict::wrong_server));
    auto unsigned_ = record(3);
    unsigned_.signature = {};
    BOOST_TEST((k.offer(unsigned_, frame(unsigned_)) == PolicyVerdict::bad_signature));
    // The frame must be the record's own encoding.
    const auto three = record(3, "");
    BOOST_TEST((k.offer(three, frame(two)) == PolicyVerdict::bad_signature));
    BOOST_TEST((k.offer(three, frame(three)) == PolicyVerdict::kept));
    BOOST_TEST(k.layout().empty());  // a record of no service VMs
    BOOST_TEST(k.current()->generation == 3U);

    helm::ServiceVmLayoutKeeper none{server, nullptr, nullptr};
    BOOST_TEST((none.offer(two, frame(two)) == PolicyVerdict::bad_signature));
}

BOOST_AUTO_TEST_CASE(survives_a_restart_in_the_sealed_store) {
    const Verifier v;
    Store s;
    {
        helm::ServiceVmLayoutKeeper k{server, &*s.store, &v};
        BOOST_TEST((k.load() == PolicyVerdict::none));
        const auto two = record(2);
        BOOST_TEST((k.offer(two, frame(two)) == PolicyVerdict::kept));
    }
    helm::ServiceVmLayoutKeeper k{server, &*s.store, &v};
    BOOST_TEST((k.load() == PolicyVerdict::kept));
    BOOST_TEST(k.layout() == std::string{one_vm});
    const auto old = record(1);
    BOOST_TEST((k.offer(old, frame(old)) == PolicyVerdict::stale));

    // Stored for another server (a card moved): not used.
    helm::ServiceVmLayoutKeeper moved{server + 1, &*s.store, &v};
    BOOST_TEST((moved.load() == PolicyVerdict::corrupt));
    BOOST_TEST(moved.layout().empty());
    BOOST_REQUIRE(s.store->put(helm::service_vm_layout_object, std::vector<std::byte>(3)));
    helm::ServiceVmLayoutKeeper garbage{server, &*s.store, &v};
    BOOST_TEST((garbage.load() == PolicyVerdict::corrupt));
}

BOOST_AUTO_TEST_SUITE_END()

#if AK_CARDLESS_HOSTS

namespace {

namespace mf = helm::mailbox_frame;

// helm's end of the vsock mailbox: frames pushed into `inbox` are what
// hull sent; `sent` is what helm answered.
struct Link final : helm::FrameLink {
    auto send(std::span<const std::byte> payload) -> bool override {
        sent.push_back(mf::decode(payload).value());
        return true;
    }
    auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override {
        if (inbox.empty()) {
            return std::nullopt;
        }
        const auto f = mf::encode(inbox.front());
        inbox.pop_front();
        std::ranges::copy(f, buffer.begin());
        return f.size();
    }
    [[nodiscard]] auto fd() const noexcept -> int override { return -1; }
    std::deque<mf::Frame> inbox;
    std::vector<mf::Frame> sent;
};

auto sha256(std::span<const std::byte> b) -> std::array<std::byte, 32> {
    std::array<std::byte, 32> out{};
    unsigned n = 0;
    BOOST_REQUIRE(::EVP_Digest(b.data(), b.size(), reinterpret_cast<unsigned char*>(out.data()), &n,
                               ::EVP_sha256(), nullptr) == 1);
    return out;
}

struct Helm {
    Link link;
    helm::EthernetMailbox mailbox{link, 0, [](helm::HostSlotKind, const auto&) {}};
    Store s;
    Verifier v;
    helm::ServiceVmLayoutKeeper layouts{server, &*s.store, &v};

    // hull asks for chunk `chunk`; returns helm's answer.
    auto ask(std::uint16_t chunk) -> mf::Frame {
        link.sent.clear();
        link.inbox.push_back(
            {.kind = mf::FrameKind::provision_request, .doorbell = 1, .chunk = chunk});
        mailbox.pump();
        BOOST_REQUIRE(!link.sent.empty());
        return link.sent.back();
    }
    // Every chunk of the content helm now answers with.
    auto content() -> std::vector<std::byte> {
        mf::ProvisionAssembly a;
        for (int i = 0; i < 64; ++i) {
            using Step = mf::ProvisionAssembly::Step;
            const auto step = a.offer(ask(a.next_chunk()));
            if (step == Step::done) {
                return a.content();
            }
            BOOST_REQUIRE((step == Step::more));
        }
        BOOST_FAIL("no whole content");
        return {};
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(kvm_provisioner, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_first_ask_begins_a_boot_with_the_layout) {
    Helm h;
    const auto two = record(2);
    BOOST_REQUIRE((h.layouts.offer(two, frame(two)) == PolicyVerdict::kept));
    helm::KvmProvisioner p{
        {.server_id = server, .cell_id = 4}, &*h.s.store, h.s.anchor->get(), &h.layouts, h.mailbox};
    p.step();
    BOOST_TEST(p.stats().boots_begun == 0U);  // not asked yet: no epoch spent

    BOOST_TEST((h.ask(0).status == mf::ProvisionStatus::not_yet));
    p.step();
    BOOST_REQUIRE(p.frame().has_value());
    BOOST_TEST(p.stats().boots_begun == 1U);
    BOOST_TEST(p.frame()->boot_epoch > 0U);
    BOOST_TEST((p.frame()->mailbox == proto::MailboxTransport::ethernet));
    BOOST_TEST((p.frame()->cell_id == std::optional<std::uint32_t>{4}));
    BOOST_TEST(p.frame()->layout == std::string{one_vm});

    const auto content = h.content();
    const auto decoded = proto::decode_provisioning(content);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST((*decoded == *p.frame()));

    // One boot per helm life: more asks spend no epoch.
    (void)h.ask(0);
    p.step();
    BOOST_TEST(p.stats().boots_begun == 1U);

    // PROVISIONED: this frame's epoch and digest match; anything else not.
    const helm::mailbox::Provisioned told{.boot_epoch = p.frame()->boot_epoch,
                                          .sha256 = sha256(content)};
    BOOST_TEST((p.on_provisioned(told) == helm::ProvisionedVerdict::matched));
    auto wrong = told;
    wrong.sha256[0] ^= std::byte{1};
    BOOST_TEST((p.on_provisioned(wrong) == helm::ProvisionedVerdict::mismatched));
    wrong = told;
    wrong.boot_epoch += 1;
    BOOST_TEST((p.on_provisioned(wrong) == helm::ProvisionedVerdict::mismatched));
    BOOST_TEST(p.stats().provisioned == 3U);
    BOOST_TEST(p.stats().mismatches == 2U);
}

// Each helm life that writes a frame advances the epoch; a promoted
// standby, which wrote none, takes hull's word.
BOOST_AUTO_TEST_CASE(a_new_helm_life_has_a_newer_epoch) {
    Helm h;
    std::uint64_t first = 0;
    {
        helm::KvmProvisioner p{{.server_id = server, .cell_id = {}},
                               &*h.s.store,
                               h.s.anchor->get(),
                               nullptr,
                               h.mailbox};
        (void)h.ask(0);
        p.step();
        BOOST_REQUIRE(p.frame().has_value());
        first = p.frame()->boot_epoch;
        BOOST_TEST(p.frame()->layout.empty());
    }
    helm::EthernetMailbox again{h.link, 0, [](helm::HostSlotKind, const auto&) {}};
    helm::KvmProvisioner p{
        {.server_id = server, .cell_id = {}}, &*h.s.store, h.s.anchor->get(), nullptr, again};
    BOOST_TEST((p.on_provisioned({.boot_epoch = first, .sha256 = {std::byte{1}}}) ==
                helm::ProvisionedVerdict::unverified));
    h.link.inbox.push_back({.kind = mf::FrameKind::provision_request, .doorbell = 1, .chunk = 0});
    again.pump();
    p.step();
    BOOST_REQUIRE(p.frame().has_value());
    BOOST_TEST(p.frame()->boot_epoch > first);
}

BOOST_AUTO_TEST_CASE(an_unenrolled_helm_says_unprovisioned) {
    Helm h;
    helm::KvmProvisioner p{
        {.server_id = 0, .cell_id = {}}, &*h.s.store, h.s.anchor->get(), nullptr, h.mailbox};
    BOOST_TEST((h.ask(0).status == mf::ProvisionStatus::unprovisioned));
    p.step();
    BOOST_TEST(!p.frame().has_value());
    BOOST_TEST(p.stats().boots_begun == 0U);
}

BOOST_AUTO_TEST_CASE(without_a_store_every_boot_fails) {
    Helm h;
    helm::KvmProvisioner p{
        {.server_id = server, .cell_id = {}}, nullptr, nullptr, nullptr, h.mailbox};
    (void)h.ask(0);
    p.step();
    BOOST_TEST(!p.frame().has_value());
    BOOST_TEST(p.stats().boot_failures == 1U);
    BOOST_TEST(p.last_failure().has_value());
}

// Task 13e: while helm enrolls, hull is told "unprovisioned" on every ask,
// hears helm's heartbeat, and nothing it sends reaches anyone.
BOOST_AUTO_TEST_CASE(an_enrolling_helm_says_unprovisioned_and_beats) {
    Link link;
    using Clock = helm::EthernetMailbox::Clock;
    Clock::time_point t{};
    helm::UnenrolledMailbox mb{link, std::chrono::milliseconds{5000}, [&t] { return t; }};

    const auto heartbeats = [&link] {
        return std::ranges::count_if(
            link.sent, [](const mf::Frame& f) { return f.kind == mf::FrameKind::heartbeat; });
    };
    mb.step();
    BOOST_TEST(heartbeats() == 1);  // at once: the supervisor's grace starts now
    t += std::chrono::milliseconds{4999};
    mb.step();
    BOOST_TEST(heartbeats() == 1);
    t += std::chrono::milliseconds{1};
    mb.step();
    BOOST_TEST(heartbeats() == 2);

    for (std::uint16_t i = 0; i < 3; ++i) {
        link.inbox.push_back(
            {.kind = mf::FrameKind::provision_request, .doorbell = 1U + i, .chunk = 0});
        mb.step();
        const auto& answer = link.sent.back();
        BOOST_TEST((answer.kind == mf::FrameKind::provision));
        BOOST_TEST((answer.status == mf::ProvisionStatus::unprovisioned));
        BOOST_TEST(answer.provisioning.empty());
    }
    BOOST_TEST(mb.stats().provision_unprovisioned == 3U);

    // hull's hello (epoch 0: no frame yet) then an event: acknowledged, so
    // hull does not resend it, and dropped.
    link.inbox.push_back({.kind = mf::FrameKind::hello, .epoch = 0, .doorbell = 1});
    link.inbox.push_back({.kind = mf::FrameKind::event, .epoch = 0, .doorbell = 1});
    mb.step();
    BOOST_TEST(mb.dropped() == 1U);
}

BOOST_AUTO_TEST_SUITE_END()

#endif  // AK_CARDLESS_HOSTS
