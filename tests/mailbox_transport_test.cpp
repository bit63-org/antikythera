// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/dpu-profiles/ task 2, Requirements 1.2 and 1.4: helm's
// Mailbox and hull's MailboxClient work over a transport that is not BAR0.
// A pair of in-memory transports stands in for the Ethernet mailbox of
// task 3: helm's side keeps the command slot and doorbell it was given and
// hull's side reads them, and hull's sends reach helm's Mailbox directly.
// The mailbox_client and mailbox_device suites run the same code over the
// BAR0 register file.

#define BOOST_TEST_MODULE mailbox_transport_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "ed25519_test_support.hpp"
#include "helm/mailbox.hpp"
#include "helm/mailbox_device.hpp"
#include "helm/mailbox_transport.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/mailbox_transport.hpp"
#include "test_support.hpp"

namespace mb = ak::helm::mailbox;
using ak::helm::HostSlotKind;
using ak::helm::Mailbox;
using ak::hull::AttachError;
using ak::hull::CommandOutcome;
using ak::hull::HullSlot;
using ak::hull::KeyId;
using ak::hull::MailboxClient;
using ak::hull::SequenceTracker;
using ak::hull::SignatureVerifier;
using ak::test::controller_key;
using ak::test::TestSigner;
using ak::test::unit_timeout_seconds;

namespace {

constexpr KeyId controller = 1;
constexpr mb::ServerId this_server = 7;
constexpr std::uint64_t sample_vm = 42;

// helm's end: what it was last told to present, as a link would carry it.
class LinkHelmSide final : public ak::helm::MailboxTransport {
public:
    auto post_command(const mb::Slot& slot, std::uint32_t doorbell) -> bool override {
        if (!link_up) {
            return false;
        }
        command = slot;
        command_doorbell = doorbell;
        return true;
    }
    auto reset() -> void override {
        command = {};
        command_doorbell = 0;
        ++resets;
    }

    bool link_up{true};
    mb::Slot command{};
    std::uint32_t command_doorbell{0};
    int resets{0};
};

// hull's end of the same link.
class LinkHullSide final : public ak::hull::MailboxTransport {
public:
    LinkHullSide(LinkHelmSide& helm, Mailbox& mailbox) : _helm{&helm}, _mailbox{&mailbox} {}

    auto attach() -> std::expected<void, AttachError> override {
        if (!peer_speaks_v3) {
            return std::unexpected(AttachError::bad_version);
        }
        return {};
    }
    auto command_doorbell() -> std::uint32_t override { return _helm->command_doorbell; }
    auto read_command() -> mb::Slot override {
        ++command_reads;
        return _helm->command;
    }
    auto send(HullSlot which, const mb::Slot& slot) -> void override {
        _mailbox->host_slot(
            which == HullSlot::response ? HostSlotKind::response : HostSlotKind::event, slot);
    }

    bool peer_speaks_v3{true};
    int command_reads{0};

private:
    LinkHelmSide* _helm;
    Mailbox* _mailbox;
};

struct RecordingHandler final : ak::hull::CommandHandler {
    auto handle(const mb::Message& msg, const mb::Body& /*body*/) -> CommandOutcome override {
        seen.push_back(msg.header.seq);
        return {};
    }
    std::vector<std::uint64_t> seen;
};

auto make_verifier() -> SignatureVerifier {
    const std::array keys{controller_key(controller, ak::test::rfc_test1_public)};
    auto v = SignatureVerifier::create(keys);
    if (!v) {
        throw std::runtime_error("key table");
    }
    return std::move(*v);
}

struct Fixture {
    TestSigner signer{ak::test::rfc_test1_secret};
    SignatureVerifier verifier = make_verifier();
    SequenceTracker sequence;
    RecordingHandler handler;
    std::vector<std::pair<HostSlotKind, mb::Slot>> to_helm;
    Mailbox mailbox{
        [this](HostSlotKind kind, const mb::Slot& slot) { to_helm.emplace_back(kind, slot); }};
    LinkHelmSide helm_side;
    LinkHullSide hull_side{helm_side, mailbox};
    MailboxClient client{hull_side, this_server, verifier, sequence, handler};

    Fixture() {
        mailbox.set_transport(helm_side);
        BOOST_REQUIRE(client.attach().has_value());
    }

    [[nodiscard]] auto destroy(std::uint64_t seq) const -> mb::Slot {
        const auto bytes = mb::encode_body(mb::DestroyVm{.vm_id = sample_vm});
        return signer.signed_slot({.type = mb::Type::destroy_vm,
                                   .seq = seq,
                                   .body_len = static_cast<std::uint16_t>(bytes.size()),
                                   .key_id = controller,
                                   .server_id = this_server},
                                  bytes);
    }

    [[nodiscard]] auto response_to() const -> std::optional<std::uint64_t> {
        if (to_helm.size() != 1U || to_helm[0].first != HostSlotKind::response) {
            return std::nullopt;
        }
        const auto msg = mb::decode(to_helm[0].second);
        if (!msg) {
            return std::nullopt;
        }
        const auto body = mb::decode_body(*msg);
        if (!body) {
            return std::nullopt;
        }
        return std::get<mb::Response>(*body).in_reply_to;
    }
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(mailbox_transport, Fixture,
                         *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_command_crosses_a_transport_that_is_not_bar0) {
    BOOST_TEST(mailbox.post_command(destroy(1)));
    BOOST_TEST(helm_side.command_doorbell == 1U);
    BOOST_TEST(client.service());
    BOOST_TEST(hull_side.command_reads == 1);
    BOOST_TEST(handler.seen == std::vector<std::uint64_t>{1});
    BOOST_TEST((response_to() == std::optional<std::uint64_t>{1}));
    BOOST_TEST(mailbox.stats().commands_posted == 1U);
    BOOST_TEST(mailbox.stats().responses == 1U);

    // No new doorbell, no new command.
    BOOST_TEST(!client.service());
    BOOST_TEST(hull_side.command_reads == 1);

    // Events travel the same way.
    to_helm.clear();
    BOOST_TEST(client.send_event(mb::VmExited{.vm_id = sample_vm}));
    BOOST_REQUIRE(to_helm.size() == 1U);
    BOOST_TEST((to_helm[0].first == HostSlotKind::event));
    BOOST_TEST(mailbox.stats().events == 1U);
}

BOOST_AUTO_TEST_CASE(a_command_the_transport_cannot_deliver_is_never_seen) {
    BOOST_TEST(mailbox.post_command(destroy(1)));
    BOOST_TEST(client.service());
    to_helm.clear();

    helm_side.link_up = false;
    BOOST_TEST(!mailbox.post_command(destroy(2)));
    BOOST_TEST(mailbox.stats().commands_unposted == 1U);
    BOOST_TEST(helm_side.command_doorbell == 1U);
    BOOST_TEST(!client.service());
    BOOST_TEST(handler.seen.size() == 1U);

    // The doorbell resumes where it was, so hull sees the next one change.
    helm_side.link_up = true;
    BOOST_TEST(mailbox.post_command(destroy(3)));
    BOOST_TEST(helm_side.command_doorbell == 2U);
    BOOST_TEST(client.service());
    BOOST_TEST(handler.seen == (std::vector<std::uint64_t>{1, 3}));
}

BOOST_AUTO_TEST_CASE(a_reset_starts_the_doorbell_again) {
    BOOST_TEST(mailbox.post_command(destroy(1)));
    mailbox.reset();
    BOOST_TEST(helm_side.resets == 1);
    BOOST_TEST(helm_side.command_doorbell == 0U);
    BOOST_TEST(mailbox.post_command(destroy(2)));
    BOOST_TEST(helm_side.command_doorbell == 1U);
}

BOOST_AUTO_TEST_CASE(attach_asks_the_transport) {
    hull_side.peer_speaks_v3 = false;
    BOOST_TEST((client.attach().error() == AttachError::bad_version));
}

BOOST_AUTO_TEST_CASE(a_mailbox_with_no_transport_posts_nothing) {
    Mailbox bare{{}};
    BOOST_TEST(!bare.post_command(destroy(1)));
    BOOST_TEST(bare.stats().commands_unposted == 1U);
    bare.reset();  // harmless
}

BOOST_AUTO_TEST_SUITE_END()

// The BAR0 transport over helm's register file: the same Mailbox, the
// register layout of helm/mailbox.hpp.
BOOST_AUTO_TEST_CASE(mmio_transport_moves_slots_through_bar0,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    std::vector<std::pair<HostSlotKind, mb::Slot>> rang;
    ak::helm::MailboxDevice device{
        [] { return true; },
        [&rang](HostSlotKind kind, const mb::Slot& slot) { rang.emplace_back(kind, slot); }};
    struct Window final : ak::hull::MmioWindow {
        explicit Window(ak::helm::MailboxDevice& d) : device{&d} {}
        auto read32(std::size_t offset) -> std::uint32_t override {
            std::array<std::byte, 4> b{};
            BOOST_REQUIRE(device->read(offset, b));
            return static_cast<std::uint32_t>(b[0]) | (static_cast<std::uint32_t>(b[1]) << 8U) |
                   (static_cast<std::uint32_t>(b[2]) << 16U) |
                   (static_cast<std::uint32_t>(b[3]) << 24U);
        }
        auto write32(std::size_t offset, std::uint32_t v) -> void override {
            const std::array b{static_cast<std::byte>(v), static_cast<std::byte>(v >> 8U),
                               static_cast<std::byte>(v >> 16U), static_cast<std::byte>(v >> 24U)};
            BOOST_REQUIRE(device->write(offset, b));
        }
        ak::helm::MailboxDevice* device;
    } window{device};
    ak::hull::MmioTransport bar0{window};
    BOOST_TEST(bar0.attach().has_value());
    BOOST_TEST(bar0.command_doorbell() == 0U);

    mb::Slot slot{};
    slot.fill(std::byte{0x5A});
    BOOST_TEST(device.post_command(slot));
    BOOST_TEST(bar0.command_doorbell() == 1U);
    BOOST_TEST((bar0.read_command() == slot));

    mb::Slot reply{};
    reply.fill(std::byte{0xA5});
    bar0.send(HullSlot::event, reply);
    BOOST_REQUIRE(rang.size() == 1U);
    BOOST_TEST((rang[0].first == HostSlotKind::event));
    BOOST_TEST((rang[0].second == reply));
    BOOST_TEST(device.stats().events == 1U);
}
