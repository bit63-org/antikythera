// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/dpu-profiles/ Requirement 2, task 3: helm's EthernetMailbox
// and hull's EthernetTransport joined by an in-memory link that can lose
// frames, with the Mailbox and MailboxClient above them as ak-helm and
// hull-agent use them. Each command is taken once and answered once even
// when frames or their acknowledgements are lost, responses and events
// arrive once and in order, a new agent never acts on a command meant for
// the last one, and frames from another boot are dropped.
//
// Built twice: as ethernet_mailbox_test over the in-memory link, and as
// ethernet_mailbox_vsock_test (AK_TEST_OVER_VSOCK) with every frame that
// is not lost crossing a real VsockLink pair on a Unix socketpair, as the
// `kvm` profile carries the same frames (.kiro/specs/helm-kvm-guests/
// task 2).

#define BOOST_TEST_MODULE ethernet_mailbox_test
#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

#include <sys/socket.h>

#include "ed25519_test_support.hpp"
#include "helm/ethernet_mailbox.hpp"
#include "helm/frame_link.hpp"
#ifdef AK_TEST_OVER_VSOCK
#include "helm/vsock_link.hpp"  // only built with AK_CARDLESS_HOSTS
#endif
#include "helm/mailbox.hpp"
#include "helm/mailbox_frame.hpp"
#include "helm/mailbox_transport.hpp"
#include "helm/sideband_frame.hpp"
#include "hull/ethernet_transport.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/provision_fetch.hpp"
#include "proto/provisioning.hpp"
#include "test_support.hpp"

namespace mb = ak::helm::mailbox;
namespace mf = ak::helm::mailbox_frame;
using ak::helm::EthernetMailbox;
using ak::helm::HostSlotKind;
using ak::helm::Mailbox;
using ak::hull::CommandOutcome;
using ak::hull::EthernetTransport;
using ak::hull::KeyId;
using ak::hull::MailboxClient;
using ak::hull::SequenceTracker;
using ak::hull::SignatureVerifier;
using ak::test::controller_key;
using ak::test::TestSigner;
using ak::test::unit_timeout_seconds;
using namespace std::chrono_literals;

namespace {

constexpr KeyId controller = 1;
constexpr mb::ServerId this_server = 7;
constexpr std::uint64_t epoch = 0x1'0000'0005;  // only the low 32 bits travel
constexpr std::uint64_t sample_vm = 42;

// One end of a point-to-point link. `drop` decides, per frame sent, whether
// it is lost on the way. Over vsock, a frame that is not lost is written to
// this end's VsockLink and read off the peer's into its inbox.
class Wire final : public ak::helm::FrameLink {
public:
    auto send(std::span<const std::byte> payload) -> bool override {
        sent.emplace_back(payload.begin(), payload.end());
        if (refuse) {
            return false;
        }
        if (drop && drop(payload)) {
            return true;  // gone on the wire
        }
#ifdef AK_TEST_OVER_VSOCK
        if (stream) {
            return stream->send(payload);
        }
#endif
        peer->inbox.emplace_back(payload.begin(), payload.end());
        return true;
    }
    // Moves every frame the stream has whole into the inbox.
    auto pull() -> void {
#ifdef AK_TEST_OVER_VSOCK
        if (!stream) {
            return;
        }
        std::array<std::byte, ak::helm::default_vsock_max_payload> buf{};
        while (const auto n = stream->receive(buf)) {
            inbox.emplace_back(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*n));
        }
#endif
    }
    [[nodiscard]] auto idle() -> bool {
        pull();
        return inbox.empty();
    }
    auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override {
        pull();
        if (inbox.empty()) {
            return std::nullopt;
        }
        const auto frame = std::move(inbox.front());
        inbox.pop_front();
        std::ranges::copy(
            frame.begin(),
            frame.begin() + static_cast<std::ptrdiff_t>(std::min(frame.size(), buffer.size())),
            buffer.begin());
        return frame.size();
    }
    [[nodiscard]] auto fd() const noexcept -> int override { return -1; }

    Wire* peer{nullptr};
    std::deque<std::vector<std::byte>> inbox;
    std::vector<std::vector<std::byte>> sent;
    std::function<bool(std::span<const std::byte>)> drop;
    bool refuse{false};
#ifdef AK_TEST_OVER_VSOCK
    std::unique_ptr<ak::helm::VsockLink> stream;
#endif
};

#ifdef AK_TEST_OVER_VSOCK
// Joins two wires by a socketpair, each end a VsockLink.
auto join_by_vsock(Wire& a, Wire& b) -> void {
    std::array<int, 2> fds{};
    BOOST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.data()) == 0);
    auto left = ak::helm::VsockLink::adopt(fds[0]);
    auto right = ak::helm::VsockLink::adopt(fds[1]);
    BOOST_REQUIRE(left.has_value());
    BOOST_REQUIRE(right.has_value());
    a.stream = std::move(*left);
    b.stream = std::move(*right);
}
#endif

auto kind_of(std::span<const std::byte> frame) -> mf::FrameKind {
    return static_cast<mf::FrameKind>(frame[5]);
}

// Drops the next `n` frames of `kind` (for acks, of acks of `acked`).
auto drop_next(int n, mf::FrameKind kind, std::optional<mf::FrameKind> acked = std::nullopt)
    -> std::function<bool(std::span<const std::byte>)> {
    return [n, kind, acked](std::span<const std::byte> f) mutable {
        if (n == 0 || kind_of(f) != kind) {
            return false;
        }
        if (acked && static_cast<mf::FrameKind>(f[mf::header_size]) != *acked) {
            return false;
        }
        --n;
        return true;
    };
}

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

struct Rig {
    TestSigner signer{ak::test::rfc_test1_secret};
    SignatureVerifier verifier = make_verifier();
    SequenceTracker sequence;
    RecordingHandler handler;

    Wire helm_wire;
    Wire hull_wire;
    EthernetMailbox::Clock::time_point now{EthernetMailbox::Clock::time_point{} + 1h};

    std::vector<std::pair<HostSlotKind, mb::Slot>> to_helm;
    Mailbox mailbox{
        [this](HostSlotKind kind, const mb::Slot& slot) { to_helm.emplace_back(kind, slot); }};
    EthernetMailbox helm{
        helm_wire, static_cast<std::uint32_t>(epoch),
        [this](HostSlotKind kind, const mb::Slot& slot) { mailbox.host_slot(kind, slot); },
        EthernetMailbox::default_resend, [this] { return now; }};
    EthernetTransport hull{hull_wire, epoch, EthernetTransport::default_resend,
                           [this] { return now; }};
    MailboxClient client{hull, this_server, verifier, sequence, handler};

    // Joined before the transports below are built, so attach() reads the
    // stream from its start.
    bool joined = [this] {
#ifdef AK_TEST_OVER_VSOCK
        join_by_vsock(helm_wire, hull_wire);
#else
        (void)this;
#endif
        return true;
    }();

    Rig() {
        helm_wire.peer = &hull_wire;
        hull_wire.peer = &helm_wire;
        mailbox.set_transport(helm);
        BOOST_REQUIRE(client.attach().has_value());
        settle();
        BOOST_REQUIRE(hull.hello_acknowledged());
    }

    // Lets both ends handle what they have been sent, resending what is
    // due, until the link is quiet.
    auto settle() -> void {
        for (int round = 0; round < 50; ++round) {
            const bool quiet = helm_wire.idle() && hull_wire.idle();
            helm.pump();
            helm.tick();
            (void)client.service();
            if (quiet && helm_wire.idle() && hull_wire.idle()) {
                return;
            }
        }
    }

    // Moves time on past the resend interval, then settles.
    auto later() -> void {
        now += 100ms;
        settle();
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

    [[nodiscard]] auto responses_to() const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        for (const auto& [kind, slot] : to_helm) {
            if (kind != HostSlotKind::response) {
                continue;
            }
            const auto msg = mb::decode(slot);
            BOOST_REQUIRE(msg.has_value());
            out.push_back(std::get<mb::Response>(*mb::decode_body(*msg)).in_reply_to);
        }
        return out;
    }
};

}  // namespace

BOOST_FIXTURE_TEST_SUITE(ethernet_mailbox, Rig, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_command_is_taken_and_answered) {
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_TEST(handler.seen == std::vector<std::uint64_t>{1});
    BOOST_TEST(responses_to() == std::vector<std::uint64_t>{1});
    BOOST_TEST(hull.stats().commands == 1U);
    // Nothing is left to resend on either side.
    const auto sent = helm_wire.sent.size() + hull_wire.sent.size();
    later();
    BOOST_TEST(helm_wire.sent.size() + hull_wire.sent.size() == sent);
}

BOOST_AUTO_TEST_CASE(a_lost_command_is_resent) {
    helm_wire.drop = drop_next(1, mf::FrameKind::command);
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_TEST(handler.seen.empty());
    later();
    BOOST_TEST(handler.seen == std::vector<std::uint64_t>{1});
    BOOST_TEST(helm.stats().resends == 1U);
}

BOOST_AUTO_TEST_CASE(a_lost_command_ack_does_not_run_it_twice) {
    hull_wire.drop = drop_next(1, mf::FrameKind::ack, mf::FrameKind::command);
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    later();  // helm resends; hull sees the same doorbell and only acks
    BOOST_TEST(handler.seen == std::vector<std::uint64_t>{1});
    BOOST_TEST(responses_to() == std::vector<std::uint64_t>{1});
    BOOST_TEST(hull.stats().commands == 1U);
}

BOOST_AUTO_TEST_CASE(a_lost_response_is_resent_and_a_lost_ack_is_not_repeated) {
    hull_wire.drop = drop_next(1, mf::FrameKind::response);
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_TEST(responses_to().empty());
    later();
    BOOST_TEST(responses_to() == std::vector<std::uint64_t>{1});

    helm_wire.drop = drop_next(1, mf::FrameKind::ack, mf::FrameKind::response);
    BOOST_TEST(mailbox.post_command(destroy(2)));
    settle();
    later();  // hull resends response 2; helm acks it again but hands it on once
    BOOST_TEST(responses_to() == (std::vector<std::uint64_t>{1, 2}));
    BOOST_TEST(helm.stats().duplicates == 1U);
}

BOOST_AUTO_TEST_CASE(events_arrive_once_and_in_order) {
    // The second of three is lost: helm drops the third until the second
    // comes again, and hull resends both.
    int n = 0;
    hull_wire.drop = [&n](std::span<const std::byte> f) {
        return kind_of(f) == mf::FrameKind::event && ++n == 2;
    };
    for (std::uint64_t vm = 1; vm <= 3; ++vm) {
        BOOST_TEST(client.send_event(mb::VmExited{.vm_id = vm}));
    }
    settle();
    later();
    std::vector<std::uint64_t> vms;
    for (const auto& [kind, slot] : to_helm) {
        BOOST_REQUIRE((kind == HostSlotKind::event));
        const auto msg = mb::decode(slot);
        vms.push_back(std::get<mb::VmExited>(*mb::decode_body(*msg)).vm_id);
    }
    BOOST_TEST(vms == (std::vector<std::uint64_t>{1, 2, 3}));
    BOOST_TEST(helm.stats().out_of_order == 1U);
    BOOST_TEST(mailbox.stats().events == 3U);
}

BOOST_AUTO_TEST_CASE(a_new_agent_never_runs_the_last_ones_command) {
    // The command is lost, and the agent restarts before helm resends it.
    helm_wire.drop = drop_next(1, mf::FrameKind::command);
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_TEST(client.attach().has_value());
    settle();
    later();
    BOOST_TEST(handler.seen.empty());
    BOOST_TEST(helm.stats().hellos == 2U);

    // The next command reaches the new agent.
    BOOST_TEST(mailbox.post_command(destroy(2)));
    settle();
    BOOST_TEST(handler.seen == std::vector<std::uint64_t>{2});
}

BOOST_AUTO_TEST_CASE(no_command_is_taken_before_hello_is_acknowledged) {
    helm_wire.drop = drop_next(1, mf::FrameKind::ack, mf::FrameKind::hello);
    BOOST_TEST(client.attach().has_value());
    settle();
    BOOST_TEST(!hull.hello_acknowledged());
    // A command helm sent before it saw the new hello is not taken.
    helm_wire.pull();
    helm_wire.inbox.clear();
    hull_wire.inbox.push_back(mf::encode({.kind = mf::FrameKind::command,
                                          .epoch = static_cast<std::uint32_t>(epoch),
                                          .doorbell = 9,
                                          .slot = destroy(5)}));
    (void)client.service();
    BOOST_TEST(hull.stats().before_hello == 1U);
    later();  // the hello is resent and acknowledged
    BOOST_TEST(hull.hello_acknowledged());
    BOOST_TEST(handler.seen.empty());
}

// bluefield2-control-card task 12: helm restarts in place under a running
// hull, which sends no new hello and goes on numbering from where it was.
// The new helm rings a doorbell hull has not just seen, and takes hull's
// next response whatever its number.
BOOST_AUTO_TEST_CASE(a_helm_restarted_in_place_reaches_the_same_agent) {
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_REQUIRE(responses_to() == std::vector<std::uint64_t>{1});

    std::vector<std::pair<HostSlotKind, mb::Slot>> to_new;
    Mailbox mailbox2{
        [&to_new](HostSlotKind kind, const mb::Slot& slot) { to_new.emplace_back(kind, slot); }};
    EthernetMailbox helm2{
        helm_wire, 0,
        [&mailbox2](HostSlotKind kind, const mb::Slot& slot) { mailbox2.host_slot(kind, slot); },
        EthernetMailbox::default_resend, [this] { return now; }};
    mailbox2.set_transport(helm2);
    const auto settle2 = [&] {
        for (int round = 0; round < 50; ++round) {
            helm2.pump();
            helm2.tick();
            (void)client.service();
        }
    };
    helm2.resume_epoch(static_cast<std::uint32_t>(epoch));
    // From zero the new helm would ring 1 again, the doorbell hull last
    // saw, and hull would take it for a resend.
    mailbox2.continue_doorbell(0x5EED);
    BOOST_TEST(mailbox2.post_command(destroy(2)));
    settle2();
    BOOST_TEST(handler.seen == (std::vector<std::uint64_t>{1, 2}));
    BOOST_REQUIRE(to_new.size() == 1U);
    BOOST_TEST(
        std::get<mb::Response>(*mb::decode_body(*mb::decode(to_new[0].second))).in_reply_to == 2U);
    // And on from there, events too.
    BOOST_TEST(client.send_event(mb::VmExited{.vm_id = 4}));
    BOOST_TEST(mailbox2.post_command(destroy(3)));
    settle2();
    BOOST_TEST(handler.seen == (std::vector<std::uint64_t>{1, 2, 3}));
    BOOST_TEST(to_new.size() == 3U);
    BOOST_TEST(helm2.stats().out_of_order == 0U);
}

BOOST_AUTO_TEST_CASE(a_helm_restarted_as_for_a_new_boot_does_not) {
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    std::size_t delivered = 0;
    EthernetMailbox helm2{
        helm_wire, 0,
        [&delivered](HostSlotKind /*kind*/, const mb::Slot& /*slot*/) { ++delivered; },
        EthernetMailbox::default_resend, [this] { return now; }};
    Mailbox mailbox2{{}};
    mailbox2.set_transport(helm2);
    helm2.set_epoch(static_cast<std::uint32_t>(epoch));
    BOOST_TEST(mailbox2.post_command(destroy(2)));  // doorbell 1 again
    for (int round = 0; round < 50; ++round) {
        helm2.pump();
        (void)client.service();
    }
    BOOST_TEST(handler.seen == std::vector<std::uint64_t>{1});  // taken for a resend
    BOOST_TEST(delivered == 0U);
}

BOOST_AUTO_TEST_CASE(frames_of_another_boot_are_dropped) {
    helm.set_epoch(6);
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_TEST(handler.seen.empty());
    BOOST_TEST(hull.stats().wrong_epoch >= 1U);
}

BOOST_AUTO_TEST_CASE(a_refused_send_fails_the_post) {
    helm_wire.refuse = true;
    BOOST_TEST(!mailbox.post_command(destroy(1)));
    BOOST_TEST(mailbox.stats().commands_unposted == 1U);
    BOOST_TEST(helm.stats().send_failures == 1U);
    helm_wire.refuse = false;
    later();  // nothing pending to resend
    BOOST_TEST(handler.seen.empty());
}

BOOST_AUTO_TEST_CASE(garbage_is_counted_and_ignored) {
    hull_wire.inbox.push_back(std::vector<std::byte>(10, std::byte{0xFF}));
    hull_wire.inbox.push_back(std::vector<std::byte>(mf::max_frame_size + 1, std::byte{0}));
    helm_wire.inbox.push_back(mf::encode({.kind = mf::FrameKind::command,
                                          .epoch = static_cast<std::uint32_t>(epoch),
                                          .doorbell = 1}));
    settle();
    BOOST_TEST(hull.stats().bad_frames == 2U);
    BOOST_TEST(helm.stats().unexpected == 1U);  // helm receives no commands
    BOOST_TEST(handler.seen.empty());
}

// storage-vm-nvme task 19b: on a host_storage card the host port also
// carries helm's sideband frames to the storage VMs (same ethertype,
// magic AKSB). hull hands them to its sideband sink unread, helm's
// mailbox leaves them to the sideband's own socket, and neither counts
// them as bad nor lets them disturb the mailbox.
BOOST_AUTO_TEST_CASE(sideband_frames_share_the_host_port) {
    std::vector<std::byte> aksb(ak::helm::sideband_frame::hello_frame_size, std::byte{0x5A});
    for (std::size_t i = 0; i < 4; ++i) {
        aksb[i] = static_cast<std::byte>(ak::helm::sideband_frame::magic >> (8U * i));
    }
    aksb[5] = std::byte{2};  // storage VM 2
    BOOST_TEST(ak::helm::sideband_frame::has_magic(aksb));
    BOOST_TEST(ak::helm::sideband_frame::frame_slot(aksb) == 2U);
    std::vector<std::vector<std::byte>> sunk;
    hull.set_sideband_sink(
        [&sunk](std::span<const std::byte> f) { sunk.emplace_back(f.begin(), f.end()); });
    hull_wire.inbox.push_back(aksb);
    helm_wire.inbox.push_back(aksb);
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_TEST_REQUIRE(sunk.size() == 1U);
    BOOST_TEST((sunk[0] == aksb));
    BOOST_TEST(hull.stats().sideband_frames == 1U);
    BOOST_TEST(hull.stats().bad_frames == 0U);
    BOOST_TEST(helm.stats().sideband_frames == 1U);
    BOOST_TEST(helm.stats().unexpected == 0U);
    BOOST_TEST((handler.seen == std::vector<std::uint64_t>{1}));
    // And hull's own sideband frames reach the link as they are.
    BOOST_TEST(hull.send_sideband(aksb));
    BOOST_TEST((hull_wire.sent.back() == aksb));
}

BOOST_AUTO_TEST_CASE(a_full_queue_drops_the_oldest) {
    hull_wire.drop = [](std::span<const std::byte> f) {
        return kind_of(f) == mf::FrameKind::event;
    };
    for (std::uint64_t vm = 1; vm <= EthernetTransport::max_unacked + 2; ++vm) {
        BOOST_TEST(client.send_event(mb::VmExited{.vm_id = vm}));
    }
    BOOST_TEST(hull.stats().dropped_unacked == 2U);
}

// helm-kvm-guests task 2: heartbeats from helm's loop reach hull, numbered,
// and are never acknowledged or taken for anything else.
// kvm: hull names the epoch in its hello (one per promotion), and helm
// takes it from there.
BOOST_AUTO_TEST_CASE(a_hello_sets_the_epoch_when_followed) {
    helm.set_epoch(6);
    helm.follow_hello_epoch();
    BOOST_TEST(client.attach().has_value());
    settle();
    BOOST_TEST(hull.hello_acknowledged());
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_TEST(handler.seen == std::vector<std::uint64_t>{1});
}

BOOST_AUTO_TEST_CASE(heartbeats_reach_hull) {
    BOOST_TEST(!hull.last_heartbeat().has_value());
    helm.enable_heartbeat(5s);
    settle();  // the first is sent at once
    BOOST_TEST(hull.stats().heartbeats == 1U);
    BOOST_TEST(hull.heartbeat_number() == 1U);
    BOOST_TEST((hull.last_heartbeat() == now));
    later();  // 100 ms on: not due
    BOOST_TEST(hull.stats().heartbeats == 1U);
    now += 5s;
    settle();
    BOOST_TEST(hull.stats().heartbeats == 2U);
    BOOST_TEST(hull.heartbeat_number() == 2U);
    BOOST_TEST(helm.stats().heartbeats == 2U);
    BOOST_TEST(hull.stats().unexpected == 0U);
    // A command still goes through between them.
    BOOST_TEST(mailbox.post_command(destroy(1)));
    settle();
    BOOST_TEST(handler.seen == std::vector<std::uint64_t>{1});
}

// hull-init asks for the provisioning frame on the link before the agent
// runs (hull/provision_fetch.hpp); helm answers whatever the epoch.
struct PumpingLink final : ak::helm::FrameLink {
    PumpingLink(Wire& w, EthernetMailbox& h) : wire{w}, helm{h} {}
    auto send(std::span<const std::byte> payload) -> bool override {
        const bool ok = wire.send(payload);
        helm.pump();
        return ok;
    }
    auto receive(std::span<std::byte> buffer) -> std::optional<std::size_t> override {
        return wire.receive(buffer);
    }
    [[nodiscard]] auto fd() const noexcept -> int override { return -1; }
    Wire& wire;
    EthernetMailbox& helm;
};

BOOST_AUTO_TEST_CASE(hull_init_gets_the_provisioning_frame_before_the_epoch) {
    PumpingLink link{hull_wire, helm};
    ak::hull::ProvisionFetchStats stats;
    // None chosen yet: empty answers, then the wait runs out.
    const auto none = ak::hull::fetch_provisioning(link, 40ms, 5ms, &stats);
    BOOST_REQUIRE(!none.has_value());
    BOOST_TEST(none.error().find("no provisioning frame from helm") != std::string::npos);
    BOOST_TEST(stats.empty_answers > 0U);

    const auto frame =
        ak::proto::encode_provisioning({.server_id = this_server,
                                        .boot_epoch = epoch + 1,
                                        .mailbox = ak::proto::MailboxTransport::ethernet});
    BOOST_REQUIRE(frame.has_value());
    helm.set_provisioning(*frame);
    helm.set_epoch(static_cast<std::uint32_t>(epoch + 1));
    const auto got = ak::hull::fetch_provisioning(link, 1s, 5ms);
    BOOST_REQUIRE_MESSAGE(got.has_value(), (got ? std::string{} : got.error()));
    BOOST_TEST((*got == *frame));
    BOOST_TEST(helm.stats().provision_requests > 0U);
    BOOST_TEST(helm.stats().wrong_epoch == 0U);

    // An answer to a request never sent is not taken.
    hull_wire.inbox.clear();
    hull_wire.inbox.push_back(
        mf::encode({.kind = mf::FrameKind::provision, .doorbell = 99, .provisioning = *frame}));
    helm.set_provisioning({});
    ak::hull::ProvisionFetchStats late;
    BOOST_TEST(!ak::hull::fetch_provisioning(link, 20ms, 5ms, &late).has_value());
    BOOST_TEST(late.ignored >= 1U);
}

// host-model-profiles task 7: a frame with its model profile is longer
// than one answer, so it crosses in chunks, each asked for in turn.
BOOST_AUTO_TEST_CASE(hull_init_gets_a_frame_and_profile_in_chunks) {
    PumpingLink link{hull_wire, helm};
    std::vector<std::byte> content(5000);
    for (std::size_t i = 0; i < content.size(); ++i) {
        content[i] = std::byte{static_cast<std::uint8_t>((i * 7) + 1)};
    }
    helm.set_provisioning(content);
    ak::hull::ProvisionFetchStats stats;
    const auto got = ak::hull::fetch_provisioning(link, 2s, 5ms, &stats);
    BOOST_REQUIRE_MESSAGE(got.has_value(), (got ? std::string{} : got.error()));
    BOOST_TEST((*got == content));
    BOOST_TEST(stats.chunks == 79U);  // 78 of 64 bytes and one of 8
    BOOST_TEST(helm.stats().provision_requests >= 79U);
    BOOST_TEST(helm.stats().provision_refused == 0U);

    // A request past the end is not answered.
    hull_wire.inbox.clear();
    BOOST_REQUIRE(hull_wire.send(
        mf::encode({.kind = mf::FrameKind::provision_request, .doorbell = 1, .chunk = 79})));
    helm.pump();
    BOOST_TEST(helm.stats().provision_refused == 1U);
}

// hull-host-agent task 13b/13c: on `kvm` the agent asks for the frame on
// the mailbox itself. The first ask with no content is what makes helm
// begin a host boot; an unenrolled helm says so rather than "not yet".
BOOST_AUTO_TEST_CASE(the_agent_asks_on_the_mailbox_and_helm_notes_it) {
    BOOST_TEST(!helm.take_provision_asked());
    hull.send_provision_request(0, 5);
    settle();
    BOOST_TEST(helm.take_provision_asked());
    BOOST_TEST(!helm.take_provision_asked());  // cleared by the call
    auto answers = hull.take_provision_answers();
    BOOST_REQUIRE(answers.size() == 1U);
    BOOST_TEST(answers[0].doorbell == 5U);
    BOOST_TEST((answers[0].status == mf::ProvisionStatus::not_yet));
    BOOST_TEST(answers[0].provisioning.empty());
    BOOST_TEST(hull.take_provision_answers().empty());

    // Unprovisioned: said so, and no host boot is asked for.
    helm.set_unprovisioned(true);
    hull.send_provision_request(0, 6);
    settle();
    BOOST_TEST(!helm.take_provision_asked());
    BOOST_TEST(helm.stats().provision_unprovisioned == 1U);
    answers = hull.take_provision_answers();
    BOOST_REQUIRE(answers.size() == 1U);
    BOOST_TEST((answers[0].status == mf::ProvisionStatus::unprovisioned));

    // Once there is content it is answered in chunks, unprovisioned or not.
    std::vector<std::byte> content(100, std::byte{0x41});
    helm.set_provisioning(content);
    hull.send_provision_request(1, 7);
    settle();
    answers = hull.take_provision_answers();
    BOOST_REQUIRE(answers.size() == 1U);
    BOOST_TEST((answers[0].status == mf::ProvisionStatus::chunk));
    BOOST_TEST(answers[0].chunk == 1U);
    BOOST_TEST(answers[0].chunks == 2U);
    BOOST_TEST(answers[0].provisioning.size() == 36U);
    BOOST_TEST(!helm.take_provision_asked());
}

// Answers wait for the agent whatever the transport's epoch, but only
// so many: the oldest go first.
BOOST_AUTO_TEST_CASE(provision_answers_are_kept_up_to_a_limit) {
    for (std::uint32_t i = 0; i < EthernetTransport::max_provision_answers + 3; ++i) {
        hull_wire.inbox.push_back(
            mf::encode({.kind = mf::FrameKind::provision, .doorbell = i, .provisioning = {}}));
    }
    (void)client.service();
    const auto answers = hull.take_provision_answers();
    BOOST_REQUIRE(answers.size() == EthernetTransport::max_provision_answers);
    BOOST_TEST(answers.front().doorbell == 3U);
    BOOST_TEST(hull.stats().provision_answers == EthernetTransport::max_provision_answers + 3U);
}

BOOST_AUTO_TEST_SUITE_END()
