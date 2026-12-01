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

namespace virtio = ak::oar::virtio;
namespace net = ak::oar::net;
namespace vn = ak::hull::virtio_net;
namespace mb = ak::helm::mailbox;
namespace mf = ak::helm::mailbox_frame;
using ak::hull::VirtioNetDriver;
using ak::hull::VirtioNetError;
using ak::test::unit_timeout_seconds;

namespace {

using Bytes = std::vector<std::byte>;

constexpr std::uint64_t window_iova = 0x8000'0000;
constexpr std::uint16_t mailbox_type = mf::ethertype;
constexpr std::array<std::uint8_t, 6> card_mac{0x02, 0x00, 0x00, 0x00, 0x00, 0x07};

auto to_mac(const std::array<std::uint8_t, 6>& m) -> net::MacAddress {
    net::MacAddress out{};
    for (std::size_t i = 0; i < m.size(); ++i) {
        out.at(i) = static_cast<std::byte>(m.at(i));
    }
    return out;
}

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

struct ModelOptions {
    std::size_t window = vn::dma_window_size;
    bool interrupt = false;
    std::uint16_t vendor = virtio::pci_vendor_virtio;
};

// The emulated function: config space built from the model's capability
// list, BAR 0 routed to it, the DMA window registered as its guest memory.
class ModelFunction final : public ak::hull::HostFunction,
                            public virtio::InterruptSink,
                            public net::FrameSink {
public:
    explicit ModelFunction(ModelOptions o = {}) : _window(o.window), _vendor{o.vendor} {
        if (!_memory.add_region(window_iova, _window)) {
            throw std::runtime_error("window");
        }
        auto n = net::VirtioNetFunction::create(
            {.identity = {.nic_id = net::geneve::NicId{5}, .mac = to_mac(card_mac), .mtu = 1500},
             .queue_size = 256},
            _memory, *this, *this);
        if (!n) {
            throw std::runtime_error("model");
        }
        _net = std::move(*n);
        if (o.interrupt) {
            _irq = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        }
        build_config();
    }
    ModelFunction(const ModelFunction&) = delete;
    auto operator=(const ModelFunction&) -> ModelFunction& = delete;
    ModelFunction(ModelFunction&&) = delete;
    auto operator=(ModelFunction&&) -> ModelFunction& = delete;
    ~ModelFunction() override {
        if (_irq >= 0) {
            ::close(_irq);
        }
    }

    // HostFunction.
    auto config_read(std::uint32_t offset, std::size_t width)
        -> std::optional<std::uint32_t> override {
        if (offset + width > _config.size()) {
            return std::nullopt;
        }
        std::uint32_t v = 0;
        std::memcpy(&v, _config.data() + offset, width);
        return v;
    }
    auto config_write(std::uint32_t /*offset*/, std::size_t /*width*/, std::uint32_t /*value*/)
        -> bool override {
        return true;
    }
    auto bar_read(std::uint8_t bar, std::uint64_t offset, std::size_t width)
        -> std::optional<std::uint64_t> override {
        if (bar != virtio::bar_layout::bar_index) {
            ++access_errors;
            return std::nullopt;
        }
        const auto v = _net->pci().bar_read(static_cast<std::uint32_t>(offset), width);
        if (!v) {
            ++access_errors;
            return 0;  // as the transport completes it
        }
        return *v;
    }
    auto bar_write(std::uint8_t bar, std::uint64_t offset, std::size_t width, std::uint64_t value)
        -> bool override {
        if (bar != virtio::bar_layout::bar_index) {
            ++access_errors;
            return false;
        }
        if (!_net->pci().bar_write(static_cast<std::uint32_t>(offset), width, value)) {
            ++access_errors;
        }
        return true;
    }
    auto dma() -> ak::hull::DmaWindow override { return {.memory = _window, .iova = window_iova}; }
    [[nodiscard]] auto irq_fd() const noexcept -> int override { return _irq; }

    // InterruptSink.
    auto raise(std::uint16_t vector) -> void override {
        raised.push_back(vector);
        if (_irq >= 0) {
            const std::uint64_t one = 1;
            [[maybe_unused]] const ssize_t n = ::write(_irq, &one, sizeof(one));
        }
    }
    // FrameSink.
    auto transmit(const net::TxFrame& frame) -> void override {
        sent.emplace_back(frame.frame.begin(), frame.frame.end());
        if (on_transmit) {
            on_transmit(sent.back());
        }
    }

    auto deliver(std::span<const std::byte> frame) -> net::RxResult { return _net->deliver(frame); }
    [[nodiscard]] auto model() -> net::VirtioNetFunction& { return *_net; }
    [[nodiscard]] auto window() -> std::span<std::byte> { return _window; }

    std::vector<Bytes> sent;
    std::vector<std::uint16_t> raised;
    std::function<void(const Bytes&)> on_transmit;
    int access_errors{0};

private:
    auto build_config() -> void {
        auto put16 = [this](std::size_t at, std::uint16_t v) { std::memcpy(&_config[at], &v, 2); };
        put16(0x00, _vendor);
        put16(0x02, _net->pci().identity().device_id);
        put16(0x06, 0x10);  // capability list
        _config[0x34] = std::byte{0x40};
        const auto caps = _net->pci().capabilities();
        std::size_t at = 0x40;
        for (std::size_t i = 0; i < caps.size(); ++i) {
            const std::size_t size = virtio::encode_capability(caps[i], 0).size();
            const std::size_t next = at + ((size + 3) & ~std::size_t{3});
            const auto last = i + 1 == caps.size();
            const auto bytes = virtio::encode_capability(
                caps[i], last ? std::uint8_t{0} : static_cast<std::uint8_t>(next));
            std::ranges::copy(bytes, _config.begin() + static_cast<std::ptrdiff_t>(at));
            at = next;
        }
    }

    std::vector<std::byte> _window;
    std::uint16_t _vendor;
    virtio::GuestMemory _memory;
    std::unique_ptr<net::VirtioNetFunction> _net;
    std::array<std::byte, 256> _config{};
    int _irq{-1};
};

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
