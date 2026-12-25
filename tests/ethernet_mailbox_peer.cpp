// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The Ethernet mailbox over a real link (.kiro/specs/dpu-profiles/ task 3,
// the harbor case on a veth pair): helm's Mailbox and EthernetMailbox on
// one end, hull's EthernetTransport and MailboxClient on the other, each
// through an AF_PACKET PacketLink. tests/ethernet_mailbox_netns.sh makes
// the pair in a network namespace and runs this as root.
//
//   ethernet_mailbox_peer HELM_IF HULL_IF
//
// Checks: hull-init's provision_request is answered with helm's frame;
// hull's hello is acknowledged; two signed commands are each taken
// once and answered; an event reaches helm; a frame of another ethertype
// sent to hull's interface never reaches hull's link (Requirement 2.3).
// hull's end is first prepared with prepare_packet_port, as hull-init
// prepares a packet mailbox, which refuses an interface with an address.

#include <arpa/inet.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <thread>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "ed25519_test_support.hpp"
#include "helm/ethernet_mailbox.hpp"
#include "helm/frame_link.hpp"
#include "helm/mailbox.hpp"
#include "helm/mailbox_frame.hpp"
#include "helm/mailbox_transport.hpp"
#include "hull/ethernet_transport.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/provision_fetch.hpp"
#include "proto/provisioning.hpp"
#include "hull/packet_port.hpp"

namespace mb = ak::helm::mailbox;
using namespace std::chrono_literals;

namespace {

constexpr ak::hull::KeyId controller = 1;
constexpr mb::ServerId server = 7;
constexpr std::uint64_t epoch = 3;
constexpr std::uint16_t other_ethertype = 0x88B6;
constexpr int poll_ms = 20;

struct Handler final : ak::hull::CommandHandler {
    auto handle(const mb::Message& msg, const mb::Body& /*body*/)
        -> ak::hull::CommandOutcome override {
        seen.push_back(msg.header.seq);
        return {};
    }
    std::vector<std::uint64_t> seen;
};

auto fail(const std::string& what) -> int {
    std::fprintf(stderr, "FAIL: %s\n", what.c_str());
    return 1;
}

// Sends one frame of another ethertype out of `interface`.
auto send_other(const std::string& interface) -> bool {
    const int fd = ::socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, htons(other_ethertype));
    if (fd < 0) {
        return false;
    }
    sockaddr_ll a{};
    a.sll_family = AF_PACKET;
    a.sll_protocol = htons(other_ethertype);
    a.sll_ifindex = static_cast<int>(::if_nametoindex(interface.c_str()));
    a.sll_halen = 6;
    std::memset(a.sll_addr, 0xFF, 6);
    const std::vector<std::byte> payload(64, std::byte{0x42});
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): the sockets API
    const auto n = ::sendto(fd, payload.data(), payload.size(), 0,
                            reinterpret_cast<const sockaddr*>(&a), sizeof(a));
    ::close(fd);
    return n == static_cast<ssize_t>(payload.size());
}

}  // namespace

auto main(int argc, char** argv) -> int {
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s HELM_IF HULL_IF\n", argv[0]);
        return 2;
    }
    const std::string helm_if = argv[1];
    const std::string hull_if = argv[2];
    // hull's end as hull-init leaves a packet mailbox (the fallback): up,
    // no address, no IPv6, no ARP.
    if (auto prepared = ak::hull::prepare_packet_port(hull_if); !prepared) {
        return fail("prepare " + hull_if + ": " + prepared.error().step + " " +
                    prepared.error().detail);
    }
    auto helm_link = ak::helm::PacketLink::open(helm_if);
    auto hull_link = ak::helm::PacketLink::open(hull_if);
    if (!helm_link || !hull_link) {
        return fail("open: " + to_string(helm_link ? hull_link.error() : helm_link.error()));
    }

    const std::array keys{ak::test::controller_key(controller, ak::test::rfc_test1_public)};
    auto verifier = ak::hull::SignatureVerifier::create(keys);
    if (!verifier) {
        return fail("key table");
    }
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    ak::hull::SequenceTracker sequence;
    Handler handler;

    std::vector<std::pair<ak::helm::HostSlotKind, mb::Slot>> to_helm;
    ak::helm::Mailbox mailbox{[&to_helm](ak::helm::HostSlotKind kind, const mb::Slot& slot) {
        to_helm.emplace_back(kind, slot);
    }};
    ak::helm::EthernetMailbox helm{**helm_link, static_cast<std::uint32_t>(epoch),
                                   [&mailbox](ak::helm::HostSlotKind kind, const mb::Slot& slot) {
                                       mailbox.host_slot(kind, slot);
                                   }};
    mailbox.set_transport(helm);

    // First, as hull-init on an HTTP-booted host: the provisioning frame
    // from helm, asked for before the epoch, while helm runs its loop.
    const auto frame =
        ak::proto::encode_provisioning({.server_id = server,
                                        .boot_epoch = epoch,
                                        .mailbox = ak::proto::MailboxTransport::ethernet});
    if (!frame) {
        return fail("encode provisioning");
    }
    helm.set_provisioning(*frame);
    {
        std::jthread helm_loop{[&helm](const std::stop_token& st) {
            while (!st.stop_requested()) {
                pollfd p{.fd = helm.fd(), .events = POLLIN, .revents = 0};
                (void)::poll(&p, 1, poll_ms);
                helm.pump();
            }
        }};
        const auto got = ak::hull::fetch_provisioning(**hull_link, 5000ms);
        if (!got || *got != *frame) {
            return fail("provisioning over the link: " +
                        (got ? std::string{"wrong frame"} : got.error()));
        }
    }

    ak::hull::EthernetTransport hull{**hull_link, epoch};
    ak::hull::MailboxClient client{hull, server, *verifier, sequence, handler};
    if (!client.attach()) {
        return fail("attach");
    }

    // Runs both ends until `done` or the deadline.
    const auto run = [&](auto done, std::chrono::milliseconds limit = 5000ms) {
        const auto deadline = std::chrono::steady_clock::now() + limit;
        while (!done() && std::chrono::steady_clock::now() < deadline) {
            std::array fds{pollfd{.fd = helm.fd(), .events = POLLIN, .revents = 0},
                           pollfd{.fd = hull.fd(), .events = POLLIN, .revents = 0}};
            (void)::poll(fds.data(), fds.size(), poll_ms);
            helm.pump();
            helm.tick();
            (void)client.service();
        }
        return done();
    };

    if (!run([&] { return hull.hello_acknowledged(); })) {
        return fail("hello was not acknowledged");
    }
    for (std::uint64_t seq = 1; seq <= 2; ++seq) {
        const auto body = mb::encode_body(mb::DestroyVm{.vm_id = 40 + seq});
        const auto slot = signer.signed_slot({.type = mb::Type::destroy_vm,
                                              .seq = seq,
                                              .body_len = static_cast<std::uint16_t>(body.size()),
                                              .key_id = controller,
                                              .server_id = server},
                                             body);
        if (!mailbox.post_command(slot)) {
            return fail("post");
        }
        if (!run([&] { return to_helm.size() == seq; })) {
            return fail("no response to command " + std::to_string(seq));
        }
    }
    if (handler.seen != std::vector<std::uint64_t>{1, 2}) {
        return fail("commands were not each taken once");
    }
    if (!client.send_event(mb::VmExited{.vm_id = 41}) ||
        !run([&] { return to_helm.size() == 3; }) ||
        to_helm.back().first != ak::helm::HostSlotKind::event) {
        return fail("event did not arrive");
    }

    const auto before = hull.stats().frames_in;
    if (!send_other(helm_if)) {
        return fail("send another ethertype");
    }
    (void)run([] { return false; }, 300ms);  // time to arrive, if it could
    if (hull.stats().frames_in != before) {
        return fail("a frame of another ethertype reached hull's link");
    }

    std::printf("ethernet mailbox: %llu frames in at hull, %llu at helm, %llu resends\n",
                static_cast<unsigned long long>(hull.stats().frames_in),
                static_cast<unsigned long long>(helm.stats().frames_in),
                static_cast<unsigned long long>(helm.stats().resends) +
                    static_cast<unsigned long long>(hull.stats().resends));
    return 0;
}
