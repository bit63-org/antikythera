// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/dpu-profiles/ Requirement 2.2-2.3, task 3: hull's userspace
// virtio-net driver against antikythera's own virtio-net device model
// (oar's VirtioNetFunction on the shared virtio core), standing in for a
// BlueField-2's emulated function behind VFIO. Initialization and feature
// negotiation, the frames it sends, the ethertype filter, buffer reuse
// over many frames, the receive interrupt, a card that corrupts the
// rings, and the whole Ethernet mailbox carried over it.

#define BOOST_TEST_MODULE virtio_net_driver_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include "ed25519_test_support.hpp"
#include "helm/ethernet_mailbox.hpp"
#include "helm/frame_link.hpp"
#include "helm/mailbox.hpp"
#include "helm/mailbox_frame.hpp"
#include "helm/mailbox_transport.hpp"
#include "hull/ethernet_transport.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/pci_function.hpp"
#include "hull/virtio_net_driver.hpp"
#include "oar/net/virtio_net.hpp"
#include "oar/virtio/function.hpp"
#include "oar/virtio/guest_memory.hpp"
#include "oar/virtio/pci.hpp"
#include "test_support.hpp"
#include "virtio_net_model.hpp"

namespace virtio = ak::oar::virtio;
namespace net = ak::oar::net;
namespace vn = ak::hull::virtio_net;
namespace mb = ak::helm::mailbox;
namespace mf = ak::helm::mailbox_frame;
using ak::hull::VirtioNetDriver;
using ak::hull::VirtioNetError;
using ak::test::unit_timeout_seconds;
using ak::test::virtio_model::card_mac;
using ak::test::virtio_model::ModelFunction;
using ak::test::virtio_model::ModelOptions;

namespace {

using Bytes = std::vector<std::byte>;

constexpr std::uint16_t mailbox_type = mf::ethertype;

// An Ethernet frame as it crosses the card.
auto ethernet(std::uint16_t type, std::span<const std::byte> payload,
              std::array<std::uint8_t, 6> src = {0x02, 0, 0, 0, 0, 0x01}) -> Bytes {
    Bytes f(6, std::byte{0xFF});
    for (const auto b : src) {
        f.push_back(static_cast<std::byte>(b));
    }
    f.push_back(static_cast<std::byte>(type >> 8U));
    f.push_back(static_cast<std::byte>(type & 0xFFU));
    f.insert(f.end(), payload.begin(), payload.end());
    return f;
}

auto pattern(std::size_t n, int seed) -> Bytes {
    Bytes b(n);
    for (std::size_t i = 0; i < n; ++i) {
        b[i] = static_cast<std::byte>((i * 7 + static_cast<std::size_t>(seed)) & 0xFFU);
    }
    return b;
}

auto make_driver(ModelFunction& f) -> std::unique_ptr<VirtioNetDriver> {
    auto d = VirtioNetDriver::create(f, mailbox_type);
    BOOST_REQUIRE_MESSAGE(d.has_value(), "create: " << (d ? "" : to_string(d.error())));
    return std::move(*d);
}

auto readable(int fd) -> bool {
    pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
    return ::poll(&p, 1, 0) == 1;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(virtio_net_driver, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(brings_the_function_up_with_minimal_features) {
    ModelFunction f;
    const auto d = make_driver(f);
    BOOST_TEST(d->healthy());
    BOOST_TEST(f.model().pci().live());
    BOOST_TEST(f.model().pci().negotiated(virtio::feature_version_1));
    BOOST_TEST(f.model().pci().negotiated(net::virtio_net_f_mac));
    BOOST_TEST(!f.model().pci().negotiated(virtio::feature_event_idx));
    BOOST_TEST(!f.model().pci().negotiated(virtio::feature_indirect_desc));
    BOOST_TEST(!f.model().pci().negotiated(net::virtio_net_f_mtu));
    BOOST_TEST((d->mac() == card_mac));
    BOOST_TEST(f.access_errors == 0);
}

BOOST_AUTO_TEST_CASE(sends_mailbox_frames_to_the_broadcast_address) {
    ModelFunction f;
    const auto d = make_driver(f);
    const auto payload = pattern(mf::data_frame_size, 1);
    BOOST_TEST(d->send(payload));
    BOOST_REQUIRE(f.sent.size() == 1U);
    BOOST_TEST((f.sent[0] == ethernet(mailbox_type, payload, card_mac)));
    BOOST_TEST(d->stats().frames_out == 1U);
    BOOST_TEST(f.model().counters().tx_frames == 1U);
    BOOST_TEST(f.model().counters().tx_drop_spoofed == 0U);
    BOOST_TEST(!d->send(pattern(vn::max_payload + 1, 2)));
    BOOST_TEST(d->stats().too_long == 1U);
}

BOOST_AUTO_TEST_CASE(takes_only_the_mailbox_ethertype) {
    ModelFunction f;
    const auto d = make_driver(f);
    const auto payload = pattern(100, 3);
    BOOST_TEST((f.deliver(ethernet(0x0800, payload)) == net::RxResult::delivered));
    BOOST_TEST((f.deliver(ethernet(0x8100, ethernet(mailbox_type, payload))) ==
                net::RxResult::delivered));  // VLAN-tagged
    BOOST_TEST((f.deliver(ethernet(0x86DD, payload)) == net::RxResult::delivered));
    BOOST_TEST((f.deliver(ethernet(mailbox_type, payload)) == net::RxResult::delivered));
    std::array<std::byte, mf::max_frame_size> buffer{};
    const auto n = d->receive(buffer);
    BOOST_REQUIRE(n.has_value());
    BOOST_TEST(*n == payload.size());
    BOOST_TEST(std::ranges::equal(std::span{buffer}.first(*n), payload));
    BOOST_TEST(!d->receive(buffer).has_value());
    BOOST_TEST(d->stats().dropped_ethertype == 3U);
    BOOST_TEST(d->stats().frames_in == 1U);
}

BOOST_AUTO_TEST_CASE(reports_the_full_length_of_a_frame_too_big_for_the_buffer) {
    ModelFunction f;
    const auto d = make_driver(f);
    BOOST_TEST((f.deliver(ethernet(mailbox_type, pattern(600, 4))) == net::RxResult::delivered));
    std::array<std::byte, 64> small{};
    BOOST_TEST((d->receive(small) == std::optional<std::size_t>{600}));
}

BOOST_AUTO_TEST_CASE(reuses_its_buffers_over_many_frames) {
    ModelFunction f;
    const auto d = make_driver(f);
    std::array<std::byte, mf::max_frame_size> buffer{};
    for (int i = 0; i < 200; ++i) {
        const auto out = pattern(64 + (static_cast<std::size_t>(i) % 200), i);
        BOOST_REQUIRE(d->send(out));
        const auto in = pattern(46 + (static_cast<std::size_t>(i) % 228), i + 1);
        BOOST_REQUIRE((f.deliver(ethernet(mailbox_type, in)) == net::RxResult::delivered));
        const auto n = d->receive(buffer);
        BOOST_REQUIRE(n.has_value());
        BOOST_REQUIRE(std::ranges::equal(std::span{buffer}.first(*n), in));
    }
    BOOST_TEST(f.sent.size() == 200U);
    BOOST_TEST(d->stats().ring_errors == 0U);
    BOOST_TEST(d->stats().tx_full == 0U);
    BOOST_TEST(f.access_errors == 0);
}

BOOST_AUTO_TEST_CASE(a_full_receive_ring_drops_at_the_card) {
    ModelFunction f;
    const auto d = make_driver(f);
    int delivered = 0;
    for (int i = 0; i < 40; ++i) {
        if (f.deliver(ethernet(mailbox_type, pattern(50, i))) == net::RxResult::delivered) {
            ++delivered;
        }
    }
    BOOST_TEST(delivered == vn::max_queue_size);
    std::array<std::byte, mf::max_frame_size> buffer{};
    int received = 0;
    while (d->receive(buffer)) {
        ++received;
    }
    BOOST_TEST(received == delivered);
    // The buffers went back: the card can deliver again.
    BOOST_TEST((f.deliver(ethernet(mailbox_type, pattern(50, 99))) == net::RxResult::delivered));
}

BOOST_AUTO_TEST_CASE(receive_raises_vector_zero_and_receive_clears_it) {
    ModelFunction f{{.interrupt = true}};
    const auto d = make_driver(f);
    BOOST_TEST(d->fd() >= 0);
    BOOST_TEST(!readable(d->fd()));
    BOOST_TEST(d->send(pattern(60, 1)));  // transmit raises nothing
    BOOST_TEST(f.raised.empty());
    BOOST_TEST((f.deliver(ethernet(mailbox_type, pattern(60, 2))) == net::RxResult::delivered));
    BOOST_TEST((f.raised == std::vector<std::uint16_t>{0}));
    BOOST_TEST(readable(d->fd()));
    std::array<std::byte, mf::max_frame_size> buffer{};
    BOOST_TEST(d->receive(buffer).has_value());
    BOOST_TEST(!d->receive(buffer).has_value());
    BOOST_TEST(!readable(d->fd()));
}

BOOST_AUTO_TEST_CASE(refuses_what_it_cannot_drive) {
    {
        ModelFunction f{{.vendor = 0x8086}};
        const auto d = VirtioNetDriver::create(f, mailbox_type);
        BOOST_TEST((!d && d.error() == VirtioNetError::not_virtio_net));
    }
    {
        ModelFunction f{{.window = vn::dma_window_size / 2}};
        const auto d = VirtioNetDriver::create(f, mailbox_type);
        BOOST_TEST((!d && d.error() == VirtioNetError::dma_window_too_small));
    }
    BOOST_TEST(std::string_view{to_string(VirtioNetError::features_refused)} == "features_refused");
}

BOOST_AUTO_TEST_CASE(a_card_that_corrupts_the_ring_stops_the_link) {
    ModelFunction f;
    const auto d = make_driver(f);
    // The receive queue's used index (window offset 0x2000 + 2) jumps
    // beyond anything posted.
    auto idx = f.window().subspan(0x2002, 2);
    idx[0] = std::byte{0x40};
    std::array<std::byte, mf::max_frame_size> buffer{};
    BOOST_TEST(!d->receive(buffer).has_value());
    BOOST_TEST(!d->healthy());
    BOOST_TEST(d->stats().ring_errors == 1U);
    BOOST_TEST(!d->send(pattern(60, 1)));
}

BOOST_AUTO_TEST_CASE(a_used_id_outside_the_ring_stops_the_link) {
    ModelFunction f;
    const auto d = make_driver(f);
    BOOST_TEST((f.deliver(ethernet(mailbox_type, pattern(60, 1))) == net::RxResult::delivered));
    // Rewrite the used element's id (window 0x2004) to one never posted.
    auto id = f.window().subspan(0x2004, 4);
    id[0] = std::byte{0xFF};
    std::array<std::byte, mf::max_frame_size> buffer{};
    BOOST_TEST(!d->receive(buffer).has_value());
    BOOST_TEST(d->stats().ring_errors == 1U);
}

BOOST_AUTO_TEST_CASE(a_function_needing_reset_is_reported) {
    ModelFunction f;
    const auto d = make_driver(f);
    f.model().pci().fail();
    std::array<std::byte, mf::max_frame_size> buffer{};
    BOOST_TEST(!d->receive(buffer).has_value());
    BOOST_TEST(!d->healthy());
    BOOST_TEST(d->stats().needs_reset == 1U);
}

BOOST_AUTO_TEST_CASE(destroying_the_driver_resets_the_function) {
    ModelFunction f;
    {
        const auto d = make_driver(f);
        BOOST_TEST(f.model().pci().live());
    }
    BOOST_TEST(!f.model().pci().live());
    BOOST_TEST(f.model().pci().status() == 0);
}

// host-model-profiles task 3: hull-init reads a candidate's MAC to tell
// the mailbox function from guest NICs with the same IDs, without
// bringing it up, and leaves it reset for the agent.
BOOST_AUTO_TEST_CASE(probes_the_mac_without_bringing_the_function_up) {
    ModelFunction f{{.mac = {0x02, 'A', 'K', 'M', 'B', 0x01}}};
    const auto mac = VirtioNetDriver::probe_mac(f);
    BOOST_REQUIRE(mac.has_value());
    BOOST_REQUIRE(mac->has_value());
    BOOST_TEST((**mac == std::array<std::uint8_t, 6>{0x02, 'A', 'K', 'M', 'B', 0x01}));
    BOOST_TEST(!f.model().pci().live());
    BOOST_TEST(f.model().pci().status() == 0);
    BOOST_TEST(f.access_errors == 0);
    // The agent brings it up afterwards as usual.
    const auto d = make_driver(f);
    BOOST_TEST(d->healthy());

    ModelFunction other{{.vendor = 0x8086}};
    BOOST_TEST((VirtioNetDriver::probe_mac(other).error() == VirtioNetError::not_virtio_net));
}

// The whole mailbox: helm's EthernetMailbox on the representor side,
// hull's EthernetTransport and MailboxClient over the driver.
BOOST_AUTO_TEST_CASE(carries_the_ethernet_mailbox) {
    // helm's end of the link: what the card transmits arrives here, and
    // what helm sends the card delivers to the function.
    struct Representor final : ak::helm::FrameLink {
        ModelFunction* card{nullptr};
        std::deque<Bytes> inbox;
        auto send(std::span<const std::byte> payload) -> bool override {
            return card->deliver(ethernet(mailbox_type, payload)) == net::RxResult::delivered;
        }
        auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override {
            if (inbox.empty()) {
                return std::nullopt;
            }
            const Bytes f = std::move(inbox.front());
            inbox.pop_front();
            std::ranges::copy(
                f.begin(),
                f.begin() + static_cast<std::ptrdiff_t>(std::min(f.size(), buffer.size())),
                buffer.begin());
            return f.size();
        }
        [[nodiscard]] auto fd() const noexcept -> int override { return -1; }
    };
    struct Handler final : ak::hull::CommandHandler {
        auto handle(const mb::Message& msg, const mb::Body& /*body*/)
            -> ak::hull::CommandOutcome override {
            seen.push_back(msg.header.seq);
            return {};
        }
        std::vector<std::uint64_t> seen;
    };

    ModelFunction card;
    Representor rep;
    rep.card = &card;
    card.on_transmit = [&rep](const Bytes& frame) {
        BOOST_REQUIRE(frame.size() >= vn::ethernet_header_size);
        rep.inbox.emplace_back(frame.begin() + vn::ethernet_header_size, frame.end());
    };
    const auto driver = make_driver(card);

    constexpr ak::hull::KeyId controller = 1;
    constexpr mb::ServerId server = 7;
    constexpr std::uint32_t epoch = 9;
    const std::array keys{ak::test::controller_key(controller, ak::test::rfc_test1_public)};
    auto verifier = ak::hull::SignatureVerifier::create(keys);
    BOOST_REQUIRE(verifier.has_value());
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    ak::hull::SequenceTracker sequence;
    Handler handler;

    std::vector<std::pair<ak::helm::HostSlotKind, mb::Slot>> to_helm;
    ak::helm::Mailbox mailbox{[&to_helm](ak::helm::HostSlotKind kind, const mb::Slot& slot) {
        to_helm.emplace_back(kind, slot);
    }};
    ak::helm::EthernetMailbox helm{rep, epoch,
                                   [&mailbox](ak::helm::HostSlotKind kind, const mb::Slot& slot) {
                                       mailbox.host_slot(kind, slot);
                                   }};
    mailbox.set_transport(helm);
    ak::hull::EthernetTransport hull{*driver, epoch};
    ak::hull::MailboxClient client{hull, server, *verifier, sequence, handler};
    BOOST_REQUIRE(client.attach().has_value());

    const auto settle = [&] {
        for (int i = 0; i < 20; ++i) {
            helm.pump();
            (void)client.service();
        }
    };
    settle();
    BOOST_REQUIRE(hull.hello_acknowledged());
    for (std::uint64_t seq = 1; seq <= 3; ++seq) {
        const auto body = mb::encode_body(mb::DestroyVm{.vm_id = 40 + seq});
        BOOST_REQUIRE(mailbox.post_command(
            signer.signed_slot({.type = mb::Type::destroy_vm,
                                .seq = seq,
                                .body_len = static_cast<std::uint16_t>(body.size()),
                                .key_id = controller,
                                .server_id = server},
                               body)));
        settle();
        BOOST_TEST(to_helm.size() == seq);
    }
    BOOST_TEST((handler.seen == std::vector<std::uint64_t>{1, 2, 3}));
    BOOST_TEST(driver->stats().ring_errors == 0U);
    BOOST_TEST(card.access_errors == 0);
}

BOOST_AUTO_TEST_SUITE_END()
