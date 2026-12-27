// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 5b: a kvm host's helm disk boot
// entries, which a helm guest cannot reach, set by hull on helm's
// request. The HELM_DISK_BOOT body and answer, hull's handler over the
// host's variables (only the two slots' entries move), and helm's
// RelayedBootControl driving HelmDiskUpdater through hull: a pair is
// written and armed, the host boots it, and keep_image promotes it.

#define BOOST_TEST_MODULE helm_disk_boot_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <openssl/sha.h>

#include "common/wire.hpp"
#include "helm/card_slots.hpp"
#include "helm/efi_vars.hpp"
#include "helm/helm_disk.hpp"
#include "helm/helm_disk_boot.hpp"
#include "helm/mailbox.hpp"
#include "hull/helm_disk_boot.hpp"
#include "proto/host_image.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace hull = ak::hull;
namespace mb = ak::helm::mailbox;
namespace proto = ak::proto;
namespace objstore = ak::objstore;
using ak::test::unit_timeout_seconds;
using helm::DiskSlot;
using helm::DiskUpdateResult;
using Bytes = std::vector<std::byte>;

namespace {

using EfiMap = std::map<std::string, Bytes>;

class FakeEfi final : public helm::EfiVariables {
public:
    explicit FakeEfi(EfiMap v) : vars{std::move(v)} {}
    auto read(std::string_view name)
        -> std::expected<std::optional<Bytes>, helm::EfiError> override {
        const auto it = vars.find(std::string{name});
        if (it == vars.end()) {
            return std::optional<Bytes>{};
        }
        return std::optional{it->second};
    }
    auto write(std::string_view name, std::span<const std::byte> data)
        -> std::expected<void, helm::EfiError> override {
        if (fail_writes) {
            return std::unexpected(helm::EfiError::io);
        }
        vars[std::string{name}].assign(data.begin(), data.end());
        return {};
    }
    EfiMap vars;
    bool fail_writes{false};
};

auto u16(std::uint16_t v) -> Bytes {
    Bytes out;
    ak::wire::Writer w{out};
    w.le16(v);
    return out;
}

auto load_option(std::string_view description) -> Bytes {
    Bytes out;
    ak::wire::Writer w{out};
    w.le32(1);  // active
    w.le16(4);
    for (const char c : description) {
        w.le16(static_cast<std::uint16_t>(c));
    }
    w.le16(0);
    for (int i = 0; i < 4; ++i) {
        w.u8(0x7F);
    }
    return out;
}

auto order(const Bytes& b) -> std::vector<std::uint16_t> {
    return helm::parse_boot_order(b).value();
}

// 0002 = slot A, 0004 = slot B, 0000 = the host's PXE entry, last.
auto host_vars() -> EfiMap {
    EfiMap vars;
    vars["Boot0000"] = load_option("Integrated NIC 1 Port 1 PXE IPv6");
    vars["Boot0002"] = load_option("ak-helm-a");
    vars["Boot0004"] = load_option("ak-helm-b");
    vars["BootOrder"] = helm::encode_boot_order(std::vector<std::uint16_t>{2, 4, 0});
    vars["BootCurrent"] = u16(2);
    return vars;
}

auto digest_of(std::span<const std::byte> b) -> proto::ImageDigest {
    proto::ImageDigest d{};
    SHA256(reinterpret_cast<const unsigned char*>(b.data()), b.size(),
           reinterpret_cast<unsigned char*>(d.data()));
    return d;
}

auto image(char tag, std::uint8_t seed) -> Bytes {
    Bytes out(512, static_cast<std::byte>(seed));
    out[0] = static_cast<std::byte>(tag);
    return out;
}

auto descriptor(std::span<const std::byte> img, proto::HostImageKind kind) -> Bytes {
    proto::HostImage h{.key_id = 1,
                       .image_version = 1,
                       .size = img.size(),
                       .kind = kind,
                       .digest = digest_of(img),
                       .signature = {}};
    h.signature.fill(std::byte{0x5A});
    return proto::encode_host_image(h).value();
}

class FakeStorage final : public helm::HelmDiskStorage {
public:
    auto write_slot(DiskSlot slot, const helm::SlotPair& /*pair*/)
        -> std::expected<void, helm::SlotWriteError> override {
        written.push_back(slot);
        return {};
    }
    std::vector<DiskSlot> written;
};

// A HELM_DISK_BOOT body as hull would decode it from a slot.
auto message(const mb::HelmDiskBoot& request) -> mb::Message {
    const auto body = mb::encode_body(request);
    mb::Message m;
    m.header = {.type = mb::Type::helm_disk_boot,
                .seq = 1,
                .body_len = static_cast<std::uint16_t>(body.size()),
                .key_id = mb::no_key_id,
                .server_id = 7};
    std::ranges::copy(body, m.body.begin());
    return m;
}

auto raw(std::initializer_list<std::uint8_t> bytes) -> mb::Message {
    mb::Message m;
    m.header = {.type = mb::Type::helm_disk_boot,
                .seq = 1,
                .body_len = static_cast<std::uint16_t>(bytes.size()),
                .key_id = mb::no_key_id,
                .server_id = 7};
    std::size_t i = 0;
    for (const auto b : bytes) {
        m.body[i++] = std::byte{b};
    }
    return m;
}

auto state_of(const hull::CommandOutcome& o) -> mb::HelmDiskBootState {
    BOOST_REQUIRE((o.status == mb::Status::ok));
    const auto s = mb::decode_helm_disk_boot_state(o.payload);
    BOOST_REQUIRE(s.has_value());
    return *s;
}

// helm's control wired to hull's handler: each request is encoded,
// decoded as hull would, handled, and the answer handed back at once.
struct Loop {
    FakeEfi efi{host_vars()};
    hull::HelmDiskBoot hull_side{efi};
    helm::RelayedBootControl helm_side;
    std::vector<mb::HelmDiskBoot> sent;

    Loop() {
        helm_side.set_post([this](const mb::HelmDiskBoot& request) {
            sent.push_back(request);
            deliver(request);
            return true;
        });
    }
    auto deliver(const mb::HelmDiskBoot& request) -> void {
        const auto body = mb::decode_body(message(request));
        BOOST_REQUIRE(body.has_value());
        const auto out = hull_side.helm_disk_boot(std::get<mb::HelmDiskBoot>(*body));
        std::optional<mb::HelmDiskBootState> s;
        if (out.status == mb::Status::ok) {
            s = mb::decode_helm_disk_boot_state(out.payload).value();
        }
        helm_side.answered(out.status, s);
    }
    auto read() -> void { deliver({.op = mb::HelmDiskBootOp::read, .slot = 0}); }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(helm_disk_boot, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_body_and_answer_round_trip_and_bad_ones_are_refused) {
    BOOST_TEST(mb::is_helm_command(mb::Type::helm_disk_boot));
    for (const mb::HelmDiskBoot b :
         {mb::HelmDiskBoot{.op = mb::HelmDiskBootOp::read, .slot = 0},
          mb::HelmDiskBoot{.op = mb::HelmDiskBootOp::arm_next, .slot = 1},
          mb::HelmDiskBoot{.op = mb::HelmDiskBootOp::make_primary, .slot = 2}}) {
        const auto body = mb::decode_body(message(b));
        BOOST_REQUIRE(body.has_value());
        BOOST_TEST((std::get<mb::HelmDiskBoot>(*body) == b));
        BOOST_TEST((mb::type_of(*body) == mb::Type::helm_disk_boot));
    }
    for (const auto& bad : {raw({3, 1, 0, 0, 0, 0, 0, 0}),     // unknown op
                            raw({0, 1, 0, 0, 0, 0, 0, 0}),     // read names a slot
                            raw({1, 0, 0, 0, 0, 0, 0, 0}),     // arm names none
                            raw({2, 3, 0, 0, 0, 0, 0, 0}),     // no slot 3
                            raw({1, 1, 0, 0, 0, 0, 0, 1})}) {  // reserved byte set
        BOOST_TEST((mb::decode_body(bad).error() == mb::BodyError::invalid_field));
    }
    BOOST_TEST(
        (mb::decode_body(raw({1, 1, 0, 0, 0, 0, 0})).error() == mb::BodyError::wrong_length));

    const mb::HelmDiskBootState s{.running = 2, .primary = 1, .next = 0};
    const auto bytes = mb::encode_helm_disk_boot_state(s);
    BOOST_TEST((mb::decode_helm_disk_boot_state(bytes).value() == s));
    for (const auto& bad :
         {std::array<std::byte, 4>{std::byte{0}, std::byte{1}, std::byte{0}, std::byte{0}},
          std::array<std::byte, 4>{std::byte{1}, std::byte{1}, std::byte{3}, std::byte{0}},
          std::array<std::byte, 4>{std::byte{1}, std::byte{1}, std::byte{0}, std::byte{9}}}) {
        BOOST_TEST(!mb::decode_helm_disk_boot_state(bad).has_value());
    }
    BOOST_TEST(!mb::decode_helm_disk_boot_state(std::span{bytes}.first(3)).has_value());

    // An ok answer may carry the entries; an answer to anything else may not.
    mb::Response rsp{
        .in_reply_to = 1, .command = mb::Type::helm_disk_boot, .status = mb::Status::ok};
    rsp.payload_len = 4;
    std::ranges::copy(bytes, rsp.payload.begin());
    const auto rb = mb::encode_body(rsp);
    mb::Message m;
    m.header = {.type = mb::Type::response,
                .seq = 0,
                .body_len = static_cast<std::uint16_t>(rb.size()),
                .key_id = mb::no_key_id};
    std::ranges::copy(rb, m.body.begin());
    const auto decoded = mb::decode_body(m);
    BOOST_REQUIRE(decoded.has_value());
    BOOST_TEST(std::get<mb::Response>(*decoded).payload_len == 4U);
}

BOOST_AUTO_TEST_CASE(hull_moves_only_the_two_slots_entries) {
    FakeEfi efi{host_vars()};
    hull::HelmDiskBoot h{efi};
    auto s = state_of(h.helm_disk_boot({.op = mb::HelmDiskBootOp::read, .slot = 0}));
    BOOST_TEST((s == mb::HelmDiskBootState{.running = 1, .primary = 1, .next = 0}));

    s = state_of(h.helm_disk_boot({.op = mb::HelmDiskBootOp::arm_next, .slot = 2}));
    BOOST_TEST((efi.vars.at("BootNext") == u16(4)));
    BOOST_TEST(s.next == 2U);

    s = state_of(h.helm_disk_boot({.op = mb::HelmDiskBootOp::make_primary, .slot = 2}));
    BOOST_TEST(order(efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{4, 2, 0}),
               boost::test_tools::per_element());
    BOOST_TEST(s.primary == 2U);
    BOOST_TEST(h.stats().reads == 1U);
    BOOST_TEST(h.stats().armed == 1U);
    BOOST_TEST(h.stats().promoted == 1U);
    // Every other variable is as the host had it.
    const auto before = host_vars();
    for (const auto* name : {"Boot0000", "Boot0002", "Boot0004", "BootCurrent"}) {
        BOOST_TEST((efi.vars.at(name) == before.at(name)));
    }

    // A BootNext naming something else is reported as none and left alone.
    efi.vars["BootNext"] = u16(0);
    s = state_of(h.helm_disk_boot({.op = mb::HelmDiskBootOp::read, .slot = 0}));
    BOOST_TEST(s.next == mb::helm_disk_no_next);
    BOOST_TEST((efi.vars.at("BootNext") == u16(0)));
}

BOOST_AUTO_TEST_CASE(hull_fails_without_the_entries_or_a_write) {
    FakeEfi efi{host_vars()};
    hull::HelmDiskBoot h{efi};
    efi.fail_writes = true;
    BOOST_TEST((h.helm_disk_boot({.op = mb::HelmDiskBootOp::arm_next, .slot = 2}).status ==
                mb::Status::internal_error));
    efi.fail_writes = false;
    efi.vars.erase("Boot0004");
    const auto out = h.helm_disk_boot({.op = mb::HelmDiskBootOp::read, .slot = 0});
    BOOST_TEST((out.status == mb::Status::internal_error));
    BOOST_TEST(out.payload.empty());
    BOOST_TEST(h.stats().failed == 2U);
}

BOOST_AUTO_TEST_CASE(nothing_is_known_until_hull_answers) {
    helm::RelayedBootControl c;
    BOOST_TEST(!c.known());
    BOOST_TEST((c.read().error() == helm::BootControlError::efi));
    // No way to hull yet: nothing can be armed.
    BOOST_TEST(!c.arm_next({}, proto::CardSlot::b).has_value());
    c.answered(mb::Status::timed_out, std::nullopt);
    BOOST_TEST(!c.known());
    BOOST_TEST(c.stats().refused == 1U);
    c.answered(mb::Status::ok, mb::HelmDiskBootState{.running = 2, .primary = 1, .next = 0});
    const auto s = c.read();
    BOOST_REQUIRE(s.has_value());
    BOOST_TEST((s->running == proto::CardSlot::b));
    BOOST_TEST((s->primary == proto::CardSlot::a));
    c.forget();
    BOOST_TEST(!c.known());
}

BOOST_AUTO_TEST_CASE(an_update_is_armed_booted_and_kept_through_hull) {
    using Clock = helm::HelmDiskUpdater::Clock;
    const auto now = Clock::time_point{} + std::chrono::hours{1};
    Loop loop;
    FakeStorage storage;
    std::map<proto::ImageDigest, Bytes> layer;
    const auto fetch = [&layer](const proto::HostImage& img,
                                objstore::ObjectStore::Clock::time_point)
        -> std::expected<Bytes, objstore::FetchError> {
        const auto it = layer.find(img.digest);
        if (it == layer.end()) {
            return std::unexpected(objstore::FetchError::not_found);
        }
        return it->second;
    };
    auto updater = std::make_unique<helm::HelmDiskUpdater>(nullptr, loop.helm_side, storage, fetch);
    // Not booted until hull has said where the host booted from.
    BOOST_TEST(!updater->boot(now).has_value());
    loop.read();
    BOOST_REQUIRE(updater->boot(now).has_value());

    const auto uki = image('U', 1);
    const auto guest = image('G', 2);
    layer[digest_of(uki)] = uki;
    layer[digest_of(guest)] = guest;
    BOOST_TEST((updater->apply(descriptor(uki, proto::HostImageKind::hull),
                               descriptor(guest, proto::HostImageKind::helm_guest), {},
                               {}) == DiskUpdateResult::written));
    BOOST_TEST((storage.written == std::vector<DiskSlot>{DiskSlot::b}));
    BOOST_TEST((loop.efi.vars.at("BootNext") == u16(4)));
    BOOST_TEST((loop.helm_side.state()->next == 2U));

    // The host power-cycles into slot B; a new helm asks hull again.
    loop.efi.vars.erase("BootNext");
    loop.efi.vars["BootCurrent"] = u16(4);
    loop.helm_side.forget();
    loop.read();
    // Descriptors lived in memory only here (no store): the updater that
    // wrote them knows the pair.
    BOOST_REQUIRE(updater->boot(now).has_value());
    BOOST_TEST((updater->status()->running == DiskSlot::b));
    BOOST_TEST(updater->status()->trial);
    BOOST_TEST(updater->keep(digest_of(uki), now).value());
    BOOST_TEST(order(loop.efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{2, 4, 0}),
               boost::test_tools::per_element());  // one of two: not yet
    BOOST_TEST(updater->keep(digest_of(guest), now).value());
    BOOST_TEST(order(loop.efi.vars.at("BootOrder")) == (std::vector<std::uint16_t>{4, 2, 0}),
               boost::test_tools::per_element());
    BOOST_TEST(!updater->status()->trial);
    BOOST_TEST(loop.sent.size() == 2U);  // arm_next, then make_primary
    BOOST_TEST(loop.helm_side.stats().refused == 0U);
}

BOOST_AUTO_TEST_SUITE_END()
