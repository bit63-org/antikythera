// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 5b: KvmHost, hull-agent's loop on
// `kvm`. The mailbox and the sidebands follow the active helm guest: hull
// listens only on the active guest's vsock ports, says hello on the
// mailbox with the promotion's epoch, takes helm's heartbeats to the
// supervisor, joins each sideband port to its board, and drops all of it
// the moment the active guest is fenced. Tenants wait for a signed
// command.

#define BOOST_TEST_MODULE kvm_host_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "ed25519_test_support.hpp"
#include "helm/mailbox.hpp"
#include "helm/image_stream.hpp"
#include "helm/mailbox_frame.hpp"
#include "helm/vsock_link.hpp"
#include "hull/agent_handler.hpp"
#include "hull/cpu_topology.hpp"
#include "hull/device_inventory.hpp"
#include "hull/helm_supervisor.hpp"
#include "hull/kvm_host.hpp"
#include "hull/measured_boot.hpp"
#include "hull/resource_allocator.hpp"
#include "hull/sequence_tracker.hpp"
#include "hull/signature_verifier.hpp"
#include "hull/vm_supervisor.hpp"
#include "hull/vmm_launcher.hpp"
#include "proto/provisioning.hpp"
#include "proto/report.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace mb = ak::helm::mailbox;
namespace frame = ak::helm::mailbox_frame;
using ak::helm::VsockLink;
using ak::hull::HelmFunction;
using ak::hull::HelmGuestVm;
using ak::hull::HelmSeat;
using ak::hull::HelmSupervisor;
using ak::hull::KvmHost;
using ak::hull::LaunchError;
using ak::hull::LaunchFailure;
using ak::test::unit_timeout_seconds;

namespace {

constexpr mb::ServerId this_server = 7;

struct TempDir {
    fs::path path;
    TempDir() {
        std::string tmpl = (fs::temp_directory_path() / "ak-kvm-host-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() { fs::remove_all(path); }
};

// A helm guest that is only its pidfd and its vsock socket's path.
class FakeGuest final : public HelmGuestVm {
public:
    explicit FakeGuest(fs::path vsock) : _vsock{std::move(vsock)}, _fd{::eventfd(0, EFD_CLOEXEC)} {}
    FakeGuest(const FakeGuest&) = delete;
    auto operator=(const FakeGuest&) -> FakeGuest& = delete;
    FakeGuest(FakeGuest&&) = delete;
    auto operator=(FakeGuest&&) -> FakeGuest& = delete;
    ~FakeGuest() override { ::close(_fd); }
    bool up{false};
    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    [[nodiscard]] auto booted() -> bool override { return up; }
    [[nodiscard]] auto attach(const HelmFunction& /*f*/) -> bool override { return true; }
    auto revoke(const HelmFunction& /*f*/) -> void override {}
    [[nodiscard]] auto vsock_socket() const -> fs::path override { return _vsock; }
    auto kill() -> void override {}
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return 0; }

private:
    fs::path _vsock;
    int _fd;
};

class FakeGuests final : public ak::hull::HelmGuestLauncher {
public:
    explicit FakeGuests(fs::path dir) : _dir{std::move(dir)} {}
    std::map<std::uint8_t, FakeGuest*> live;
    std::optional<LaunchFailure> fail;        // every launch fails so while set
    std::map<std::uint8_t, fs::path> images;  // each seat's latest image (empty: boot)
    auto launch(std::uint8_t guest, const HelmSeat& /*seat*/, const fs::path& image)
        -> std::expected<std::unique_ptr<HelmGuestVm>, LaunchFailure> override {
        images[guest] = image;
        if (fail) {
            return std::unexpected(*fail);
        }
        auto g = std::make_unique<FakeGuest>(_dir / ("vm-" + std::to_string(guest) + ".vsock"));
        live[guest] = g.get();
        return g;
    }

private:
    fs::path _dir;
};

// Tenants are not started here: every launch fails.
class NoVmms final : public ak::hull::VmmLauncher {
public:
    auto launch(const ak::hull::Allocation& /*a*/)
        -> std::expected<std::unique_ptr<ak::hull::VmmHandle>, LaunchFailure> override {
        return std::unexpected(LaunchFailure{.error = LaunchError::exited, .detail = {}});
    }
};

class NoResets final : public ak::hull::FunctionResetter {
public:
    auto reset(const ak::hull::InventoryEntry& /*f*/) -> bool override { return true; }
};

auto make_verifier() -> ak::hull::SignatureVerifier {
    const std::array keys{ak::test::controller_key(1, ak::test::rfc_test1_public)};
    return std::move(ak::hull::SignatureVerifier::create(keys).value());
}

// A board's sideband: a listening SOCK_SEQPACKET socket.
auto listen_seqpacket(const fs::path& path) -> int {
    const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        throw std::runtime_error("socket");
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    BOOST_REQUIRE(::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
    BOOST_REQUIRE(::listen(fd, 4) == 0);
    return fd;
}

// The boot image's digest, when a test wants the group's state reported
// (HelmGroupStatus needs a non-zero one).
auto measured(bool reported) -> ak::proto::ImageDigest {
    ak::proto::ImageDigest d{};
    if (reported) {
        d.fill(std::byte{0x11});
    }
    return d;
}

struct Harness {
    // `image_keys`: the host takes streamed helm guest images (task 5b)
    // into dir/images, verified under them.
    explicit Harness(bool report_group = false,
                     const ak::hull::SignatureVerifier* image_keys = nullptr)
        : guests{dir.path},
          helm{{.seats = {{.cpus = {0}, .memory_mib = 1024}, {.cpus = {1}, .memory_mib = 1024}},
                .functions = {},
                .measured_image = measured(report_group),
                .retry = std::chrono::seconds{1}},
               guests},
          topo{ak::hull::CpuTopology::from_cores({{2, 3}}).value()},
          allocator{topo, std::vector<ak::hull::CpuId>{2, 3}, 2},
          inventory{std::vector<ak::hull::InventoryEntry>{}},
          tenants{allocator,
                  vmms,
                  resets,
                  inventory,
                  {.firmware = "/fw", .kernel = {}, .cmdline = {}, .initramfs = {}}},
          handler{tenants},
          board_socket{dir.path / "oar-net.sock"},
          board_listener{listen_seqpacket(board_socket)},
          host{{.server_id = this_server,
                .board_sidebands = {board_socket},
                .log = [this](const std::string& line) { log.push_back(line); },
                .boot_epoch = {},
                .provisioned = {},
                .image_dir = image_keys != nullptr ? image_dir() : fs::path{},
                .image_keys = image_keys},
               helm,
               tenants,
               handler,
               verifier,
               sequence} {}
    Harness(const Harness&) = delete;
    auto operator=(const Harness&) -> Harness& = delete;
    Harness(Harness&&) = delete;
    auto operator=(Harness&&) -> Harness& = delete;
    ~Harness() { ::close(board_listener); }

    [[nodiscard]] auto image_dir() const -> fs::path {
        fs::create_directories(dir.path / "images");
        return dir.path / "images";
    }
    [[nodiscard]] auto port(std::uint8_t guest, std::uint32_t p) const -> std::string {
        return (dir.path / ("vm-" + std::to_string(guest) + ".vsock")).string() + "_" +
               std::to_string(p);
    }
    // Boots guest 1 and lets the host promote it.
    auto promote_first() -> void {
        host.step();
        guests.live.at(1)->up = true;
        host.step();
        BOOST_REQUIRE(helm.active() == std::optional<std::uint8_t>{1});
    }
    // Every frame waiting on the guest's end of the mailbox.
    static auto frames(VsockLink& link) -> std::vector<frame::Frame> {
        std::vector<frame::Frame> out;
        std::array<std::byte, 1600> buf{};
        while (auto n = link.receive(buf)) {
            auto f = frame::decode(std::span{buf}.first(*n));
            BOOST_REQUIRE(f.has_value());
            out.push_back(*f);
        }
        return out;
    }
    static auto send(VsockLink& link, const frame::Frame& f) -> void {
        BOOST_REQUIRE(link.send(frame::encode(f)));
    }
    // Acknowledges the hello and every event for `rounds` passes of the
    // host (events go one at a time, each once the last is acknowledged)
    // and returns the events in order.
    auto drain_events(VsockLink& guest, std::uint32_t epoch, int rounds = 12)
        -> std::vector<mb::Body> {
        std::vector<mb::Body> events;
        for (int round = 0; round < rounds; ++round) {
            for (const auto& x : frames(guest)) {
                if (x.kind == frame::FrameKind::hello) {
                    send(guest, {.kind = frame::FrameKind::ack,
                                 .epoch = epoch,
                                 .doorbell = x.doorbell,
                                 .acked = frame::FrameKind::hello});
                }
                if (x.kind != frame::FrameKind::event) {
                    continue;
                }
                const auto msg = mb::decode(x.slot);
                BOOST_REQUIRE(msg.has_value());
                events.push_back(mb::decode_body(*msg).value());
                send(guest, {.kind = frame::FrameKind::ack,
                             .epoch = epoch,
                             .doorbell = x.doorbell,
                             .acked = frame::FrameKind::event});
            }
            host.step();
        }
        return events;
    }

    TempDir dir;
    FakeGuests guests;
    HelmSupervisor helm;
    ak::hull::CpuTopology topo;
    ak::hull::ResourceAllocator allocator;
    ak::hull::DeviceInventory inventory;
    NoVmms vmms;
    NoResets resets;
    ak::hull::VmSupervisor tenants;
    ak::hull::AgentHandler handler;
    ak::hull::SignatureVerifier verifier = make_verifier();
    ak::hull::SequenceTracker sequence;
    fs::path board_socket;
    int board_listener;
    std::vector<std::string> log;
    KvmHost host;
};

}  // namespace

BOOST_AUTO_TEST_CASE(the_active_guest_gets_the_mailbox_and_hello,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.host.step();
    // Booting is not active: nothing listens for it.
    BOOST_TEST(!VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port)));
    h.guests.live.at(1)->up = true;
    h.host.step();
    BOOST_TEST(h.host.stats().promotions == 1U);
    BOOST_TEST(h.host.epoch() == 1U);
    BOOST_TEST(h.host.client() == nullptr);

    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    h.host.step();
    BOOST_TEST(h.host.stats().mailbox_connections == 1U);
    BOOST_REQUIRE(h.host.client() != nullptr);
    // hull-agent's console shows both, in order (harbor's kvm mode waits
    // for them).
    BOOST_TEST(h.log == (std::vector<std::string>{"helm guest VMM started (launch 1)",
                                                  "helm guest 1 active, mailbox epoch 1",
                                                  "helm mailbox: connected (connection 1)"}),
               boost::test_tools::per_element());
    auto got = Harness::frames(**guest);
    BOOST_REQUIRE(!got.empty());
    BOOST_TEST((got[0].kind == frame::FrameKind::hello));
    BOOST_TEST(got[0].epoch == 1U);
    // agent_restarted right behind it.
    const auto event = std::ranges::find_if(
        got, [](const frame::Frame& f) { return f.kind == frame::FrameKind::event; });
    BOOST_REQUIRE(event != got.end());
    const auto msg = mb::decode(event->slot);
    BOOST_REQUIRE(msg.has_value());
    const auto body = mb::decode_body(*msg);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST((std::get<mb::HostFault>(*body).code == mb::FaultCode::agent_restarted));

    // helm acknowledges, and its heartbeats reach the supervisor.
    Harness::send(**guest, {.kind = frame::FrameKind::ack,
                            .epoch = 1,
                            .doorbell = 0,
                            .acked = frame::FrameKind::hello});
    Harness::send(**guest, {.kind = frame::FrameKind::heartbeat,
                            .epoch = 1,
                            .doorbell = 1,
                            .acked = frame::FrameKind::command});
    h.host.step();
    BOOST_TEST(h.helm.heartbeat_deadline().has_value());
    BOOST_TEST(h.host.stats().heartbeats == 1U);

    // No tenant before a signed command.
    BOOST_TEST(
        (h.tenants.create({.vm_id = 1, .vcpus = 1, .memory_mib = 1024}) == mb::Status::conflict));
}

// The controller's first signed command is a create-vm: it opens the
// tenant gate itself rather than being refused by it.
BOOST_AUTO_TEST_CASE(the_first_signed_create_vm_passes_the_gate,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.promote_first();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    h.host.step();
    (void)Harness::frames(**guest);
    Harness::send(**guest, {.kind = frame::FrameKind::ack,
                            .epoch = 1,
                            .doorbell = 0,
                            .acked = frame::FrameKind::hello});

    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    const auto body = mb::encode_body(mb::CreateVm{.vm_id = 1, .vcpus = 1, .memory_mib = 1024});
    const auto slot = signer.signed_slot({.type = mb::Type::create_vm,
                                          .seq = 1,
                                          .body_len = static_cast<std::uint16_t>(body.size()),
                                          .key_id = 1,
                                          .server_id = this_server},
                                         body);
    Harness::send(**guest,
                  {.kind = frame::FrameKind::command, .epoch = 1, .doorbell = 1, .slot = slot});
    std::optional<mb::Response> answer;
    for (int i = 0; i < 50 && !answer; ++i) {
        h.host.step();
        for (const auto& f : Harness::frames(**guest)) {
            if (f.kind != frame::FrameKind::response) {
                continue;
            }
            const auto msg = mb::decode(f.slot);
            BOOST_REQUIRE(msg.has_value());
            const auto r = mb::decode_body(*msg);
            BOOST_REQUIRE(r.has_value());
            answer = std::get<mb::Response>(*r);
        }
        if (!answer) {
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
    }
    BOOST_REQUIRE(answer.has_value());
    BOOST_TEST(answer->in_reply_to == 1U);
    // Past the gate: the (failing) launch answers, not the gate.
    BOOST_TEST((answer->status != mb::Status::conflict));
    BOOST_TEST(h.helm.tenants_allowed());
}

BOOST_AUTO_TEST_CASE(sidebands_join_the_board, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.promote_first();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_sideband_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    h.host.step();
    BOOST_TEST(h.host.stats().sideband_connections == 1U);
    BOOST_TEST(h.host.relays() == 1U);
    const int board = ::accept4(h.board_listener, nullptr, nullptr, SOCK_CLOEXEC);
    if (board < 0) {
        BOOST_FAIL("the board saw no connection");
        return;
    }
    const std::array<std::byte, 3> packet{std::byte{1}, std::byte{2}, std::byte{3}};
    BOOST_REQUIRE((*guest)->send(packet));
    h.host.step();
    std::array<std::byte, 16> in{};
    const auto n = ::recv(board, in.data(), in.size(), MSG_DONTWAIT);
    BOOST_TEST(n == 3);
    ::close(board);
}

BOOST_AUTO_TEST_CASE(fencing_the_active_drops_everything,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.promote_first();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    h.host.step();
    BOOST_REQUIRE(h.host.client() != nullptr);
    BOOST_REQUIRE(h.helm.fence(1));
    h.host.step();
    BOOST_TEST(h.host.client() == nullptr);
    BOOST_TEST(h.log.back() == "helm guest 1 fenced (was active)");
    BOOST_TEST(!VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port)));
    // The seat restarts in place; once it boots it is the next active,
    // with the next epoch and its own sockets.
    h.host.step();
    h.guests.live.at(1)->up = true;
    h.host.step();
    BOOST_TEST(h.host.stats().promotions == 2U);
    BOOST_TEST(h.host.epoch() == 2U);
    auto again = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(again.has_value());
    h.host.step();
    const auto got = Harness::frames(**again);
    BOOST_REQUIRE(!got.empty());
    BOOST_TEST(got[0].epoch == 2U);
}

BOOST_AUTO_TEST_CASE(a_closed_mailbox_waits_for_a_reconnect,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.promote_first();
    {
        auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
        BOOST_REQUIRE(guest.has_value());
        h.host.step();
        BOOST_REQUIRE(h.host.client() != nullptr);
    }  // the guest hangs up
    h.host.step();
    BOOST_TEST(h.host.client() == nullptr);
    BOOST_TEST(h.host.stats().mailbox_closes == 1U);
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    h.host.step();
    BOOST_TEST(h.host.client() != nullptr);
    BOOST_TEST(h.host.stats().mailbox_connections == 2U);
}

BOOST_AUTO_TEST_CASE(launch_failures_are_logged_once_per_reason,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    auto now = HelmSupervisor::Clock::now();
    h.helm.set_clock([&now] { return now; });
    h.guests.fail = LaunchFailure{.error = LaunchError::exited, .detail = "vm.create"};
    h.host.step();
    now += std::chrono::seconds{2};
    h.host.step();  // the same failure again: not logged again
    BOOST_TEST(h.helm.stats().launch_failures == 2U);
    BOOST_TEST(
        std::ranges::count(h.log, "helm guest launch failed: exited (vm.create), retrying") == 1);
    h.guests.fail = LaunchFailure{.error = LaunchError::jail, .detail = {}, .sys_errno = EPERM};
    now += std::chrono::seconds{2};
    h.host.step();
    BOOST_TEST(std::ranges::count(
                   h.log, "helm guest launch failed: jail: " + std::string{std::strerror(EPERM)} +
                              ", retrying") == 1);
    h.guests.fail.reset();
    now += std::chrono::seconds{2};
    h.host.step();
    BOOST_TEST(std::ranges::count(h.log, "helm guest VMM started (launch 1)") == 1);
}

// ---- .kiro/specs/hull-host-agent/ task 13c: provisioned from helm --------

namespace {

// A version 3 frame with a layout: 150 bytes, three chunks.
auto helm_frame(std::uint64_t epoch) -> std::vector<std::byte> {
    ak::proto::Provisioning p{.server_id = this_server,
                              .boot_epoch = epoch,
                              .sequence_floor = 40,
                              .mailbox = ak::proto::MailboxTransport::ethernet,
                              .cell_id = {},
                              .layout = std::string(110, 'x') + "\n",
                              .profile_sha256 = {}};
    return ak::proto::encode_provisioning(p).value();
}

// The provision requests in `frames`.
auto requests(const std::vector<frame::Frame>& frames) -> std::vector<frame::Frame> {
    std::vector<frame::Frame> out;
    std::ranges::copy_if(frames, std::back_inserter(out), [](const frame::Frame& f) {
        return f.kind == frame::FrameKind::provision_request;
    });
    return out;
}

// helm's side of a transfer: answers each request in `asked` from
// `content`, as EthernetMailbox does.
auto answer(VsockLink& guest, const std::vector<frame::Frame>& asked,
            std::span<const std::byte> content) -> void {
    for (const auto& r : asked) {
        const auto a = frame::provision_answer(content, r.chunk, r.doorbell);
        BOOST_REQUIRE(a.has_value());
        Harness::send(guest, *a);
    }
}

struct Fetch {
    explicit Fetch(Harness& h)
        : fetch{{.resend = std::chrono::milliseconds{250},
                 .unprovisioned_retry = std::chrono::seconds{5},
                 .log = [&h](const std::string& line) { h.log.push_back(line); }},
                h.helm,
                h.verifier,
                [this] { return now; }} {}
    ak::hull::HelmFrameFetch::Clock::time_point now{ak::hull::HelmFrameFetch::Clock::now()};
    ak::hull::HelmFrameFetch fetch;
};

}  // namespace

BOOST_AUTO_TEST_CASE(the_frame_comes_from_the_active_guest_in_chunks,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    Fetch f{h};
    f.fetch.step();
    h.guests.live.at(1)->up = true;
    f.fetch.step();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    f.fetch.step();
    BOOST_TEST(f.fetch.stats().connections == 1U);
    // hello with epoch 0, then the first ask: chunk 0, before the epoch.
    auto got = Harness::frames(**guest);
    BOOST_REQUIRE(!got.empty());
    BOOST_TEST((got[0].kind == frame::FrameKind::hello));
    BOOST_TEST(got[0].epoch == 0U);
    auto asked = requests(got);
    BOOST_REQUIRE(asked.size() == 1U);
    BOOST_TEST(asked[0].chunk == 0U);

    // "Not yet": asked again only after the resend interval.
    answer(**guest, asked, {});
    f.fetch.step();
    BOOST_TEST(f.fetch.stats().waiting == 1U);
    BOOST_TEST(requests(Harness::frames(**guest)).empty());
    f.now += std::chrono::milliseconds{250};
    f.fetch.step();
    asked = requests(Harness::frames(**guest));
    BOOST_REQUIRE(asked.size() == 1U);

    // Each chunk brings the next ask at once, until the content is whole.
    const auto content = helm_frame(9);
    BOOST_REQUIRE(content.size() > 2 * frame::provision_capacity);
    for (int i = 0; i < 10 && !f.fetch.done(); ++i) {
        answer(**guest, asked, content);
        f.fetch.step();
        asked = requests(Harness::frames(**guest));
    }
    BOOST_REQUIRE(f.fetch.done());
    BOOST_TEST(f.fetch.stats().chunks == 3U);
    BOOST_TEST(!f.fetch.unprovisioned());
    // Heartbeats meanwhile reach the supervisor.
    auto fetched = f.fetch.take();
    BOOST_TEST((fetched.content == content));
    BOOST_TEST(fetched.promotion_epoch == 1U);
    BOOST_TEST((fetched.link != nullptr));
    BOOST_TEST((fetched.listener != nullptr));
}

BOOST_AUTO_TEST_CASE(unprovisioned_waits_with_server_id_zero_then_takes_the_frame,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    Fetch f{h};
    f.fetch.step();
    h.guests.live.at(1)->up = true;
    f.fetch.step();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    f.fetch.step();
    auto asked = requests(Harness::frames(**guest));
    BOOST_REQUIRE(asked.size() == 1U);
    Harness::send(**guest, {.kind = frame::FrameKind::ack,
                            .epoch = 0,
                            .doorbell = 0,
                            .acked = frame::FrameKind::hello});
    Harness::send(**guest, {.kind = frame::FrameKind::provision,
                            .doorbell = asked[0].doorbell,
                            .status = frame::ProvisionStatus::unprovisioned});
    f.fetch.step();
    BOOST_TEST(f.fetch.unprovisioned());
    BOOST_TEST(f.fetch.stats().unprovisioned == 1U);

    // A signed command meanwhile is refused: hull has no server ID.
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    const auto body = mb::encode_body(mb::CreateVm{.vm_id = 1, .vcpus = 1, .memory_mib = 1024});
    const auto slot = signer.signed_slot({.type = mb::Type::create_vm,
                                          .seq = 1,
                                          .body_len = static_cast<std::uint16_t>(body.size()),
                                          .key_id = 1,
                                          .server_id = this_server},
                                         body);
    Harness::send(**guest,
                  {.kind = frame::FrameKind::command, .epoch = 0, .doorbell = 1, .slot = slot});
    f.fetch.step();
    BOOST_REQUIRE(f.fetch.client() != nullptr);
    BOOST_TEST(f.fetch.client()->stats().signed_accepted == 0U);

    // Not asked again for 5 s; then the enrolled helm has a frame.
    f.now += std::chrono::seconds{4};
    f.fetch.step();
    BOOST_TEST(requests(Harness::frames(**guest)).empty());
    f.now += std::chrono::seconds{1};
    f.fetch.step();
    asked = requests(Harness::frames(**guest));
    BOOST_REQUIRE(asked.size() == 1U);
    const auto content = helm_frame(3);
    for (int i = 0; i < 10 && !f.fetch.done(); ++i) {
        answer(**guest, asked, content);
        f.fetch.step();
        asked = requests(Harness::frames(**guest));
    }
    BOOST_TEST(f.fetch.done());
    BOOST_TEST(!f.fetch.unprovisioned());
    BOOST_TEST((f.fetch.take().content == content));
}

// A new connection is a new helm (another guest, or this one restarted):
// its frame may have another epoch, so chunks of the old one are dropped.
BOOST_AUTO_TEST_CASE(a_new_connection_starts_the_transfer_over,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    Fetch f{h};
    f.fetch.step();
    h.guests.live.at(1)->up = true;
    f.fetch.step();
    auto first = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(first.has_value());
    f.fetch.step();
    const auto old_content = helm_frame(5);
    answer(**first, requests(Harness::frames(**first)), old_content);
    f.fetch.step();
    BOOST_TEST(f.fetch.stats().chunks == 1U);

    auto second = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(second.has_value());
    f.fetch.step();
    BOOST_TEST(f.fetch.stats().connections == 2U);
    BOOST_TEST(f.fetch.stats().restarts == 1U);
    auto asked = requests(Harness::frames(**second));
    BOOST_REQUIRE(asked.size() == 1U);
    BOOST_TEST(asked[0].chunk == 0U);
    const auto content = helm_frame(6);
    for (int i = 0; i < 10 && !f.fetch.done(); ++i) {
        answer(**second, asked, content);
        f.fetch.step();
        asked = requests(Harness::frames(**second));
    }
    BOOST_REQUIRE(f.fetch.done());
    BOOST_TEST((f.fetch.take().content == content));
}

// After the fetch, KvmHost takes the connection: hello again with the
// frame's epoch, agent_restarted, then PROVISIONED; a later promotion's
// connection gets the same epoch and PROVISIONED again.
BOOST_AUTO_TEST_CASE(the_host_adopts_the_guest_with_the_frames_epoch,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    Fetch f{h};
    f.fetch.step();
    h.guests.live.at(1)->up = true;
    f.fetch.step();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    f.fetch.step();
    const std::uint64_t boot_epoch = 0x1'0000'0009;
    const auto content = helm_frame(boot_epoch);
    auto asked = requests(Harness::frames(**guest));
    for (int i = 0; i < 10 && !f.fetch.done(); ++i) {
        answer(**guest, asked, content);
        f.fetch.step();
        asked = requests(Harness::frames(**guest));
    }
    BOOST_REQUIRE(f.fetch.done());
    auto fetched = f.fetch.take();

    mb::Provisioned told{.boot_epoch = boot_epoch, .sha256 = {}};
    told.sha256.fill(std::byte{0x5A});
    ak::hull::SequenceTracker sequence{40};
    KvmHost host{{.server_id = this_server,
                  .board_sidebands = {},
                  .log = {},
                  .boot_epoch = boot_epoch,
                  .provisioned = told,
                  .image_dir = {},
                  .image_keys = nullptr},
                 h.helm,
                 h.tenants,
                 h.handler,
                 h.verifier,
                 sequence};
    host.adopt(fetched.promotion_epoch, fetched.vsock, std::move(fetched.listener),
               std::move(fetched.link));
    BOOST_TEST(host.epoch() == 9U);  // the low 32 bits
    BOOST_REQUIRE(host.client() != nullptr);
    auto got = Harness::frames(**guest);
    const auto hello = std::ranges::find_if(
        got, [](const frame::Frame& x) { return x.kind == frame::FrameKind::hello; });
    BOOST_REQUIRE(hello != got.end());
    BOOST_TEST(hello->epoch == 9U);
    Harness::send(**guest, {.kind = frame::FrameKind::ack,
                            .epoch = 9,
                            .doorbell = hello->doorbell,
                            .acked = frame::FrameKind::hello});
    // Events go one at a time, each once the last is acknowledged.
    std::vector<mb::Body> events;
    for (int round = 0; round < 10 && events.size() < 2; ++round) {
        for (const auto& x : got) {
            if (x.kind != frame::FrameKind::event) {
                continue;
            }
            const auto msg = mb::decode(x.slot);
            BOOST_REQUIRE(msg.has_value());
            events.push_back(mb::decode_body(*msg).value());
            Harness::send(**guest, {.kind = frame::FrameKind::ack,
                                    .epoch = 9,
                                    .doorbell = x.doorbell,
                                    .acked = frame::FrameKind::event});
        }
        host.step();
        got = Harness::frames(**guest);
    }
    BOOST_REQUIRE(events.size() == 2U);
    BOOST_TEST((std::get<mb::HostFault>(events[0]).code == mb::FaultCode::agent_restarted));
    BOOST_TEST((std::get<mb::Provisioned>(events[1]) == told));

    // The guest is fenced and the seat's next boot is promoted: its
    // mailbox is numbered with this boot's epoch, not the promotion's.
    BOOST_REQUIRE(h.helm.fence(1));
    host.step();
    host.step();
    h.guests.live.at(1)->up = true;
    host.step();
    BOOST_TEST(host.epoch() == 9U);
    auto again = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(again.has_value());
    host.step();
    const auto second = Harness::frames(**again);
    BOOST_REQUIRE(!second.empty());
    BOOST_TEST(second[0].epoch == 9U);
    BOOST_TEST(std::ranges::count_if(second, [](const frame::Frame& x) {
                   return x.kind == frame::FrameKind::event;
               }) >= 1);
}

// ---- helm_group_status (task 5b, Requirement 10.8) ------------------------

namespace {

// The helm_group_status bodies in `events`, each put together from its
// HELM_GROUP_STATUS pieces as helm does.
auto group_statuses(const std::vector<mb::Body>& events)
    -> std::vector<ak::proto::HelmGroupStatus> {
    std::vector<ak::proto::HelmGroupStatus> out;
    std::vector<std::byte> body;
    for (const auto& e : events) {
        const auto* c = std::get_if<mb::HelmGroupStatusChunk>(&e);
        if (c == nullptr) {
            continue;
        }
        if (c->offset == 0) {
            body.clear();
        }
        BOOST_REQUIRE(c->offset == body.size());
        const auto piece = c->chunk_bytes();
        body.insert(body.end(), piece.begin(), piece.end());
        if (body.size() == c->total) {
            out.push_back(ak::proto::decode_helm_group_status_body(body).value());
        }
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_group_state_goes_to_helm_after_connecting_and_on_change,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h{true};
    h.promote_first();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    h.host.step();
    auto events = h.drain_events(**guest, 1);
    // agent_restarted first, then the group as it is.
    BOOST_REQUIRE(!events.empty());
    BOOST_TEST((std::get<mb::HostFault>(events[0]).code == mb::FaultCode::agent_restarted));
    auto got = group_statuses(events);
    BOOST_REQUIRE(got.size() == 1U);
    BOOST_TEST(got[0].active == 1U);
    BOOST_TEST(got[0].epoch == 1U);
    BOOST_TEST((got[0].change == ak::proto::HelmGroupChange::boot));
    BOOST_TEST((got[0].measured_image == measured(true)));
    BOOST_REQUIRE(got[0].guests.size() == 1U);
    BOOST_TEST((got[0].guests[0].state == ak::proto::HelmGuestState::active));
    BOOST_TEST(h.host.stats().group_statuses == 1U);

    // Nothing changed: nothing more is sent.
    BOOST_TEST(group_statuses(h.drain_events(**guest, 1, 3)).empty());
    BOOST_TEST(h.host.stats().group_statuses == 1U);

    // A standby starting is a change: the group grows to two.
    BOOST_REQUIRE(h.helm.resize(2));
    h.host.step();
    got = group_statuses(h.drain_events(**guest, 1));
    BOOST_REQUIRE(!got.empty());
    BOOST_REQUIRE(got.back().guests.size() == 2U);
    BOOST_TEST((got.back().guests[1].state == ak::proto::HelmGuestState::starting));
    h.guests.live.at(2)->up = true;
    got = group_statuses(h.drain_events(**guest, 1));
    BOOST_REQUIRE(!got.empty());
    BOOST_TEST((got.back().guests[1].state == ak::proto::HelmGuestState::standby));

    // helm reconnecting hears it again, unchanged as it is.
    auto again = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(again.has_value());
    h.host.step();
    got = group_statuses(h.drain_events(**again, 1));
    BOOST_REQUIRE(got.size() == 1U);
    BOOST_TEST(got[0].guests.size() == 2U);
}

// No boot image digest means no reportable state: nothing is sent, and
// nothing else changes (every earlier case runs so).
BOOST_AUTO_TEST_CASE(an_unreportable_group_sends_nothing,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.promote_first();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    h.host.step();
    BOOST_TEST(group_statuses(h.drain_events(**guest, 1)).empty());
    BOOST_TEST(h.host.stats().group_statuses == 0U);
}

// ---- The planned handover (task 5b, design "Planned handover") -----------

namespace {

constexpr ak::hull::KeyId image_key_id = 9;

auto image_keys() -> ak::hull::SignatureVerifier {
    const std::array k{ak::test::controller_key(image_key_id, ak::test::rfc_test1_public)};
    return std::move(ak::hull::SignatureVerifier::create(k).value());
}

struct StreamedImage {
    std::vector<std::byte> descriptor;
    std::vector<std::byte> image;
    ak::proto::ImageDigest digest{};
};

auto streamed_image() -> StreamedImage {
    StreamedImage s;
    for (int i = 0; i < 3000; ++i) {
        s.image.push_back(static_cast<std::byte>(i * 5));
    }
    ak::proto::HostImage h;
    h.key_id = image_key_id;
    h.image_version = 2;
    h.size = s.image.size();
    h.kind = ak::proto::HostImageKind::helm_guest;
    h.digest = ak::hull::sha256(s.image).value();
    s.digest = h.digest;
    s.descriptor = ak::proto::encode_host_image(h).value();
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    ak::proto::set_host_image_signature(
        s.descriptor, signer.sign(ak::proto::host_image_signed_bytes(s.descriptor)));
    return s;
}

auto asks(const std::vector<mb::Body>& events) -> std::vector<mb::HandoverAsked> {
    std::vector<mb::HandoverAsked> out;
    for (const auto& e : events) {
        if (const auto* a = std::get_if<mb::HandoverAsked>(&e)) {
            out.push_back(*a);
        }
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_handover_streams_the_image_then_moves_the_mailbox,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto keys = image_keys();
    Harness h{true, &keys};
    h.promote_first();
    auto guest = VsockLink::connect_unix(h.port(1, ak::hull::helm_mailbox_vsock_port));
    BOOST_REQUIRE(guest.has_value());
    h.host.step();
    (void)h.drain_events(**guest, 1);

    // The controller's group, as MailboxClient would apply it once verified.
    const auto img = streamed_image();
    BOOST_REQUIRE((h.helm.apply_group({.key_id = 1,
                                       .server_id = this_server,
                                       .group_version = 2,
                                       .guests = 2,
                                       .flags = ak::proto::helm_group_handover,
                                       .standby_image = img.digest,
                                       .signature = {}}) == mb::Status::ok));
    h.host.step();
    auto asked = asks(h.drain_events(**guest, 1));
    BOOST_REQUIRE(asked.size() == 1U);
    BOOST_TEST((asked[0].op == mb::HandoverAsk::send_image));
    BOOST_TEST((asked[0].image == img.digest));
    BOOST_TEST(h.host.stats().images_asked == 1U);

    // helm streams it on the image port.
    auto stream = VsockLink::connect_unix(h.port(1, ak::helm::image_stream::vsock_port));
    BOOST_REQUIRE(stream.has_value());
    ak::helm::image_stream::Sender sender{std::move(*stream), img.descriptor, img.image};
    for (int i = 0; i < 200 && h.helm.wanted_image(); ++i) {
        (void)sender.pump();
        h.host.step();
    }
    BOOST_TEST_REQUIRE(!h.helm.wanted_image().has_value());
    BOOST_TEST(h.host.stats().images_staged == 1U);
    // The standby now boots the streamed image.
    h.host.step();
    BOOST_REQUIRE(h.guests.live.contains(2));
    BOOST_TEST(h.guests.images.at(2) ==
               h.image_dir() / (ak::proto::digest_hex(img.digest) + ".raw"));
    h.guests.live.at(2)->up = true;
    h.host.step();
    asked = asks(h.drain_events(**guest, 1));
    BOOST_REQUIRE(asked.size() == 1U);
    BOOST_TEST((asked[0].op == mb::HandoverAsk::hand_over));
    BOOST_TEST(h.host.stats().handovers_asked == 1U);

    // helm's word: HELM_HANDOVER, unsigned, naming the image.
    const auto body = mb::encode_body(mb::HelmHandover{.image = img.digest});
    const std::array<std::byte, mb::signature_size> unsigned_sig{};
    const auto slot = mb::encode({.type = mb::Type::helm_handover,
                                  .seq = 5,
                                  .body_len = static_cast<std::uint16_t>(body.size()),
                                  .key_id = mb::no_key_id,
                                  .server_id = this_server},
                                 body, unsigned_sig);
    BOOST_REQUIRE(slot.has_value());
    Harness::send(**guest,
                  {.kind = frame::FrameKind::command, .epoch = 1, .doorbell = 7, .slot = *slot});
    std::optional<mb::Response> answer;
    for (int i = 0; i < 50 && !answer; ++i) {
        h.host.step();
        for (const auto& f : Harness::frames(**guest)) {
            if (f.kind == frame::FrameKind::response) {
                answer =
                    std::get<mb::Response>(mb::decode_body(mb::decode(f.slot).value()).value());
            }
        }
    }
    BOOST_REQUIRE(answer.has_value());
    BOOST_TEST((answer->status == mb::Status::ok));
    // The next pass fences guest 1 and promotes the standby on the new image.
    h.host.step();
    BOOST_TEST((h.helm.active() == std::optional<std::uint8_t>{2}));
    BOOST_TEST(h.helm.stats().handovers == 1U);
    BOOST_TEST(h.host.epoch() == 2U);
    BOOST_TEST(std::ranges::count(h.log, "helm guest 2 active, mailbox epoch 2") == 1);
}
