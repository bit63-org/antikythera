// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-control-plane/ Requirements 1.5, 2.3, 3, 4, 9: the
// CommandRouter's sequencing, compensation, timeouts, cleaning and status.

#define BOOST_TEST_MODULE command_router_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "helm/audit_log.hpp"
#include "helm/command_router.hpp"
#include "helm/device_pool.hpp"
#include "helm/key_store.hpp"
#include "helm/mailbox.hpp"
#include "helm/secure_element.hpp"
#include "helm/volume_key_seal.hpp"
#include "proto/envelope.hpp"
#include "proto/replica_config.hpp"
#include "proto/standing_set.hpp"
#include "proto/report.hpp"
#include "test_support.hpp"

namespace ak::helm {
// Reads a delivered key (image volumes get a fresh one per attachment).
struct ScopedKeyTestAccess {
    static auto bytes(const ScopedKey& k) -> std::vector<std::byte> {
        const auto b = k.bytes();
        return {b.begin(), b.end()};
    }
};
}  // namespace ak::helm

namespace helm = ak::helm;
namespace mb = ak::helm::mailbox;
namespace oar = ak::helm::oar;
namespace proto = ak::proto;

using ak::test::unit_timeout_seconds;
using helm::FunctionId;
using helm::FunctionState;
using helm::FunctionType;
using helm::LinkErrc;
using helm::LinkError;
using helm::VmId;
using helm::VolumeId;

namespace {

using Clock = std::chrono::steady_clock;

constexpr std::uint64_t server = 1;
constexpr mb::KeyId key_id = 1;
constexpr VmId vm_one = 101;
constexpr VmId vm_two = 102;
constexpr VolumeId vol_one = 201;
constexpr VolumeId vol_two = 202;
constexpr std::uint8_t blk_slot = 2;
constexpr std::uint8_t net_slot = 3;
constexpr std::uint8_t gpu_slot = 4;
constexpr std::uint8_t second_blk_slot = 5;
constexpr std::uint64_t sectors_per_gib = std::uint64_t{1} << 21U;
constexpr std::uint16_t fn_zero = 0;
constexpr std::uint16_t fn_one = 1;
constexpr std::uint16_t vcpus = 4;
constexpr std::uint32_t memory_mib = 4096;
constexpr std::uint32_t size_gib = 20;
constexpr std::uint32_t vni = 0x1234;
constexpr std::uint64_t nic_id = 0xA1;
constexpr std::uint16_t detach_timeout_s = 5;
constexpr std::size_t small_queue = 2;
constexpr auto command_timeout = std::chrono::seconds{30};
constexpr auto release_timeout = std::chrono::seconds{60};
constexpr auto clean_timeout = std::chrono::seconds{90};
constexpr std::uint8_t sig_fill = 0x5A;

// ---- fakes -----------------------------------------------------------------

struct FakeHost final : helm::HostPort {
    std::vector<mb::Slot> posted;
    bool fail{false};
    auto post_command(const mb::Slot& slot) -> bool override {
        if (fail) {
            return false;
        }
        posted.push_back(slot);
        return true;
    }
};

struct FakeRecorder final : helm::SequenceRecorder {
    std::vector<std::uint64_t> recorded;
    // What the host had been posted when each number was recorded.
    std::vector<std::size_t> posted_before;
    const FakeHost* host{nullptr};
    bool fail{false};
    auto record(std::uint64_t seq) -> bool override {
        if (fail) {
            return false;
        }
        recorded.push_back(seq);
        posted_before.push_back(host != nullptr ? host->posted.size() : 0);
        return true;
    }
};

struct FakeOar final : helm::OarPort {
    std::vector<oar::PrepareFunction> prepared;
    std::vector<oar::CleanFunction> cleaned;
    std::vector<std::pair<oar::FunctionNumber, VolumeId>> keys;
    std::vector<oar::DropKey> dropped;
    struct Stored {
        VolumeId volume{0};
        VmId owner{0};
        std::uint64_t capacity_sectors{0};
        std::uint32_t block_size{0};
        std::vector<std::byte> wrapped_key;
        std::uint16_t image_store{0};
        oar::ImageName image_name{};
    };
    std::vector<Stored> created;
    std::vector<std::vector<std::byte>> key_bytes;  // every key delivered, in order
    // The image key delivered with each of those (empty: none).
    std::vector<std::vector<std::byte>> image_key_bytes;
    std::vector<VolumeId> deleted;
    std::vector<Stored> rewrapped;
    std::optional<LinkError> prepare_error;
    std::optional<LinkError> clean_error;
    std::optional<LinkError> deliver_error;
    std::optional<LinkError> create_error;
    std::optional<LinkError> delete_error;
    std::optional<LinkError> rewrap_error;
    std::vector<std::vector<std::byte>> configs;  // replica_config frames
    std::vector<oar::Eject> ejects;
    oar::EjectState eject_state{oar::EjectState::requested};  // answer to request and query
    std::optional<LinkError> eject_error;

    auto prepare_function(const oar::PrepareFunction& r)
        -> std::expected<void, LinkError> override {
        prepared.push_back(r);
        if (prepare_error) {
            return std::unexpected(*prepare_error);
        }
        return {};
    }
    auto clean_function(const oar::CleanFunction& r) -> std::expected<void, LinkError> override {
        cleaned.push_back(r);
        if (clean_error) {
            return std::unexpected(*clean_error);
        }
        return {};
    }
    auto deliver_key(oar::FunctionNumber fn, VolumeId volume, helm::ScopedKey key,
                     std::optional<helm::ScopedKey> image_key)
        -> std::expected<void, LinkError> override {
        keys.emplace_back(fn, volume);
        key_bytes.push_back(helm::ScopedKeyTestAccess::bytes(key));
        image_key_bytes.push_back(image_key ? helm::ScopedKeyTestAccess::bytes(*image_key)
                                            : std::vector<std::byte>{});
        if (deliver_error) {
            return std::unexpected(*deliver_error);
        }
        return {};
    }
    auto drop_key(const oar::DropKey& r) -> std::expected<void, LinkError> override {
        dropped.push_back(r);
        return {};
    }
    auto create_volume(const oar::CreateVolume& r) -> std::expected<void, LinkError> override {
        created.push_back({.volume = r.volume_id,
                           .owner = r.owner_vm,
                           .capacity_sectors = r.capacity_sectors,
                           .block_size = r.block_size,
                           .wrapped_key = {r.wrapped_key.begin(), r.wrapped_key.end()},
                           .image_store = r.image_store,
                           .image_name = r.image_name});
        if (create_error) {
            return std::unexpected(*create_error);
        }
        return {};
    }
    auto delete_volume(const oar::DeleteVolume& r) -> std::expected<void, LinkError> override {
        deleted.push_back(r.volume_id);
        if (delete_error) {
            return std::unexpected(*delete_error);
        }
        return {};
    }
    auto rewrap_volume(const oar::RewrapVolume& r) -> std::expected<void, LinkError> override {
        rewrapped.push_back({.volume = r.volume_id,
                             .owner = r.owner_vm,
                             .capacity_sectors = 0,
                             .block_size = 0,
                             .wrapped_key = {r.wrapped_key.begin(), r.wrapped_key.end()},
                             .image_store = 0,
                             .image_name = {}});
        if (rewrap_error) {
            return std::unexpected(*rewrap_error);
        }
        return {};
    }
    auto replica_config(std::span<const std::byte> frame)
        -> std::expected<void, LinkError> override {
        configs.emplace_back(frame.begin(), frame.end());
        return {};
    }
    // target_access: every request, copied (its views point at helm's).
    struct Access {
        oar::FunctionNumber fn{0};
        proto::GuestBlockInterface interface{proto::GuestBlockInterface::nvme_tcp};
        std::string name, user, secret, peer_user, peer_secret;
    };
    std::vector<Access> accesses;
    std::optional<LinkError> access_error;
    auto target_access(const oar::TargetAccess& a) -> std::expected<void, LinkError> override {
        accesses.push_back({.fn = a.fn,
                            .interface = a.interface,
                            .name = std::string{a.name},
                            .user = std::string{a.user},
                            .secret = std::string{a.secret},
                            .peer_user = std::string{a.peer_user},
                            .peer_secret = std::string{a.peer_secret}});
        if (access_error) {
            return std::unexpected(*access_error);
        }
        return {};
    }
    auto eject(const oar::Eject& r) -> std::expected<oar::EjectState, LinkError> override {
        ejects.push_back(r);
        if (eject_error) {
            return std::unexpected(*eject_error);
        }
        return r.op == oar::EjectOp::cancel ? oar::EjectState::none : eject_state;
    }
    // copy_volume: every request (without its keys), the keys of each
    // start, and the answers to give (the last one repeats).
    struct Copy {
        oar::CopyOp op{oar::CopyOp::query};
        oar::CopyDirection direction{oar::CopyDirection::to_network};
        std::uint32_t mib_per_s{0};
        VolumeId local{0};
        VolumeId network{0};
        std::uint64_t attachment{0};
        std::uint32_t generation{0};
    };
    std::vector<Copy> copies;
    std::vector<std::pair<std::vector<std::byte>, std::vector<std::byte>>> copy_keys;
    std::deque<std::expected<oar::CopyAnswer, LinkError>> copy_answers;
    auto copy_volume(const oar::CopyVolume& r, std::optional<helm::ScopedKey> local_key,
                     std::optional<helm::ScopedKey> network_key)
        -> std::expected<oar::CopyAnswer, LinkError> override {
        copies.push_back({.op = r.op,
                          .direction = r.direction,
                          .mib_per_s = r.mib_per_s,
                          .local = r.local_volume_id,
                          .network = r.network_volume_id,
                          .attachment = r.attachment_id,
                          .generation = r.generation});
        if (local_key && network_key) {
            copy_keys.emplace_back(helm::ScopedKeyTestAccess::bytes(*local_key),
                                   helm::ScopedKeyTestAccess::bytes(*network_key));
        }
        if (r.op == oar::CopyOp::release) {
            return oar::CopyAnswer{};
        }
        if (copy_answers.empty()) {
            return oar::CopyAnswer{.state = oar::CopyVolumeState::copying,
                                   .failure = oar::CopyVolumeFailure::none,
                                   .total_bytes = 0,
                                   .done_bytes = 0,
                                   .written_bytes = 0};
        }
        auto a = copy_answers.front();
        if (copy_answers.size() > 1) {
            copy_answers.pop_front();
        }
        return a;
    }
};

struct FakeReports final : helm::ReportSink {
    std::vector<proto::ReportBody> all;
    auto report(proto::ReportBody body) -> void override { all.push_back(std::move(body)); }

    [[nodiscard]] auto outcomes() const -> std::vector<proto::CommandOutcome> {
        std::vector<proto::CommandOutcome> out;
        for (const auto& b : all) {
            if (const auto* o = std::get_if<proto::CommandOutcome>(&b)) {
                out.push_back(*o);
            }
        }
        return out;
    }
    [[nodiscard]] auto last_outcome() const -> proto::CommandOutcome {
        auto o = outcomes();
        BOOST_REQUIRE(!o.empty());
        return o.back();
    }
    [[nodiscard]] auto attachment_states() const -> std::vector<proto::AttachmentState> {
        std::vector<proto::AttachmentState> out;
        for (const auto& b : all) {
            if (const auto* a = std::get_if<proto::AttachmentStatus>(&b)) {
                out.push_back(a->state);
            }
        }
        return out;
    }
    [[nodiscard]] auto pool_changes() const -> std::vector<proto::PoolStateChange> {
        std::vector<proto::PoolStateChange> out;
        for (const auto& b : all) {
            if (const auto* p = std::get_if<proto::PoolStateChange>(&b)) {
                out.push_back(*p);
            }
        }
        return out;
    }
};

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::string tmpl = (std::filesystem::temp_directory_path() / "ak-router-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() { std::filesystem::remove_all(path); }
};

auto make_se() -> helm::SoftwareSecureElement {
    auto se = helm::SoftwareSecureElement::ephemeral();
    BOOST_REQUIRE(se);
    return std::move(*se);
}

auto make_audit(const TempDir& dir) -> helm::AuditLog {
    auto log = helm::AuditLog::open((dir.path / "audit.log").string(),
                                    {.sync = false, .clock = [] { return std::int64_t{0}; }});
    BOOST_REQUIRE(log);
    return std::move(*log);
}

// ---- wire helpers ----------------------------------------------------------

auto command_slot(std::uint64_t seq, const mb::Body& body) -> mb::Slot {
    const auto bytes = mb::encode_body(body);
    std::array<std::byte, mb::signature_size> sig{};
    sig.fill(std::byte{sig_fill});
    auto slot = mb::encode({.type = mb::type_of(body),
                            .seq = seq,
                            .body_len = static_cast<std::uint16_t>(bytes.size()),
                            .key_id = key_id,
                            .server_id = server},
                           bytes, sig);
    BOOST_REQUIRE(slot);
    return *slot;
}

auto envelope(std::uint64_t seq, const mb::Body& body) -> proto::Envelope {
    proto::Envelope env{.server_id = server, .key_id = key_id, .slot = {}};
    const auto slot = command_slot(seq, body);
    std::ranges::copy(slot, env.slot.begin());
    return env;
}

auto host_slot(const mb::Body& body) -> mb::Slot {
    const auto bytes = mb::encode_body(body);
    const std::array<std::byte, mb::signature_size> sig{};
    auto slot = mb::encode({.type = mb::type_of(body),
                            .seq = 0,
                            .body_len = static_cast<std::uint16_t>(bytes.size()),
                            .key_id = mb::no_key_id},
                           bytes, sig);
    BOOST_REQUIRE(slot);
    return *slot;
}

auto response(std::uint64_t seq, mb::Type command, mb::Status status) -> mb::Slot {
    return host_slot(mb::Response{.in_reply_to = seq, .command = command, .status = status});
}

auto blk(std::uint16_t fn) -> mb::DeviceRef {
    return {.slot = blk_slot, .type = mb::DeviceType::blk_fn, .function = fn};
}
auto nic(std::uint16_t fn) -> mb::DeviceRef {
    return {.slot = net_slot, .type = mb::DeviceType::nic_vf, .function = fn};
}
auto gpu(std::uint16_t fn) -> mb::DeviceRef {
    return {.slot = gpu_slot, .type = mb::DeviceType::gpu_whole, .function = fn};
}

auto inventory(oar::Role role, FunctionType type) -> oar::Inventory {
    oar::Inventory inv{.role = role, .vtep = {}, .functions = {}};
    inv.functions.push_back({.fn = fn_zero, .type = type});
    inv.functions.push_back({.fn = fn_one, .type = type});
    return inv;
}

auto test_nic_config() -> oar::NicConfig {
    oar::NicConfig c{.nic_id = nic_id, .vni = vni, .mac = {}};
    c.mac[0] = std::byte{0x02};
    return c;
}

// A NIC attach naming the VPC, NIC ID and MAC of test_nic_config().
auto nic_attach(VmId vm, std::uint16_t fn) -> mb::AttachDevice {
    const auto c = test_nic_config();
    return {.vm_id = vm, .device = nic(fn), .vni = c.vni, .nic_id = c.nic_id, .mac = c.mac};
}

// One helm, wired to fakes, with a blk, a net and a GPU slot registered
// and their functions cleaned (free).
struct Helm {
    TempDir dir;
    helm::SoftwareSecureElement se = make_se();
    helm::KeyStore keys{se};
    helm::DevicePool pool;
    helm::AuditLog audit = make_audit(dir);
    FakeHost host;
    FakeReports reports;
    FakeOar blk_role;
    FakeOar net_role;
    FakeOar gpu_role;
    Clock::time_point t{};
    std::uint64_t seq{0};
    std::vector<std::uint8_t> roles_lost;                                // on_role_lost calls
    std::vector<std::pair<VmId, std::uint8_t>> storage_ports;            // on_storage_ports calls
    std::vector<std::pair<VmId, std::vector<helm::GuestLogin>>> logins;  // on_storage_logins
    std::vector<mb::DirectDriveEvent> direct_drives;                     // on_direct_drive
    std::vector<mb::HandoverAsked> handover_asks;                        // on_handover_asked
    helm::CommandRouter router;

    explicit Helm(std::size_t max_queued = helm::RouterConfig{}.max_queued, bool with_blk = true,
                  helm::SequenceRecorder* recorder = nullptr)
        : router{helm::RouterConfig{
                     .last_seq = 0,
                     .sequence_recorder = recorder,
                     .command_timeout = command_timeout,
                     .release_timeout = release_timeout,
                     .clean_timeout = clean_timeout,
                     .server_id = server,
                     .max_queued = max_queued,
                     .outcome_history = helm::RouterConfig{}.outcome_history,
                     .clock = [this] { return t; },
                     .on_role_lost = [this](std::uint8_t slot) { roles_lost.push_back(slot); },
                     .on_storage_ports =
                         [this](VmId vm, std::uint8_t ports) {
                             storage_ports.emplace_back(vm, ports);
                         },
                     .on_storage_logins =
                         [this](VmId vm, std::vector<helm::GuestLogin> l) {
                             logins.emplace_back(vm, std::move(l));
                         },
                     .on_direct_drive =
                         [this](const mb::DirectDriveEvent& e) { direct_drives.push_back(e); },
                     .on_handover_asked =
                         [this](const mb::HandoverAsked& a) { handover_asks.push_back(a); }},
                 pool,
                 keys,
                 host,
                 reports,
                 audit} {
        if (with_blk) {
            router.add_slot(blk_slot, blk_role, inventory(oar::Role::blk, FunctionType::blk_fn));
        }
        router.add_slot(net_slot, net_role, inventory(oar::Role::net, FunctionType::nic_vf));
        router.add_slot(gpu_slot, gpu_role, inventory(oar::Role::gpu, FunctionType::gpu_whole));
        for (const auto fn : {fn_zero, fn_one}) {
            router.on_host_slot(
                host_slot(mb::ScrubDone{.device = gpu(fn), .result = mb::ScrubResult::ok}));
        }
        BOOST_REQUIRE(pool.first_free(FunctionType::gpu_whole));
        BOOST_REQUIRE(!with_blk || pool.first_free(FunctionType::blk_fn));
        BOOST_REQUIRE(pool.first_free(FunctionType::nic_vf));
        reports.all.clear();
        blk_role.cleaned.clear();
        net_role.cleaned.clear();
    }

    // Sends a command with the next sequence number; returns that number.
    auto send(const mb::Body& body) -> std::uint64_t {
        router.on_envelope(envelope(++seq, body));
        return seq;
    }
    auto answer(std::uint64_t s, const mb::Body& body, mb::Status status = mb::Status::ok) -> void {
        router.on_host_slot(response(s, mb::type_of(body), status));
    }
    // Sends and answers ok.
    auto run(const mb::Body& body, mb::Status status = mb::Status::ok) -> std::uint64_t {
        const auto s = send(body);
        answer(s, body, status);
        return s;
    }
    [[nodiscard]] auto state(std::uint8_t slot, std::uint16_t fn) const -> FunctionState {
        return pool.find(helm::make_function_id(slot, fn))->state;
    }
    [[nodiscard]] auto host_faults() const -> std::vector<proto::HostFaultReport> {
        std::vector<proto::HostFaultReport> out;
        for (const auto& b : reports.all) {
            if (const auto* f = std::get_if<proto::HostFaultReport>(&b)) {
                out.push_back(*f);
            }
        }
        return out;
    }
    [[nodiscard]] auto audit_text() const -> std::string {
        std::ifstream in{dir.path / "audit.log"};
        return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    }
};

auto status_of(const proto::CommandOutcome& o) -> mb::Status {
    return static_cast<mb::Status>(o.status);
}

}  // namespace

BOOST_AUTO_TEST_CASE(slots_are_relayed_unmodified_and_committed_on_ok,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const mb::CreateVm create{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib};
    const auto s = h.send(create);
    BOOST_REQUIRE(h.host.posted.size() == 1U);
    BOOST_TEST((h.host.posted.at(0) == command_slot(s, create)));
    BOOST_TEST(h.router.busy());
    BOOST_TEST(h.keys.find_vm_key(vm_one).has_value());
    BOOST_TEST(h.router.inventory().vms.empty());  // not committed yet

    h.answer(s, create);
    BOOST_TEST(!h.router.busy());
    const auto o = h.reports.last_outcome();
    BOOST_TEST(o.in_reply_to == s);
    BOOST_TEST(o.command == static_cast<std::uint16_t>(mb::Type::create_vm));
    BOOST_TEST((status_of(o) == mb::Status::ok));
    const auto inv = h.router.inventory();
    BOOST_REQUIRE(inv.vms.size() == 1U);
    BOOST_TEST(inv.vms.at(0).vm_id == vm_one);
    BOOST_TEST(inv.vms.at(0).memory_mib == memory_mib);
    BOOST_TEST(inv.last_command_seq == s);

    const auto text = h.audit_text();
    BOOST_TEST(text.find("ev=command_received seq=1 cmd=0x1") != std::string::npos);
    BOOST_TEST(text.find("ev=vm_key_created seq=1 vm=101") != std::string::npos);
    BOOST_TEST(text.find("ev=command_relayed seq=1 cmd=0x1") != std::string::npos);
    BOOST_TEST(text.find("ev=command_outcome seq=1 cmd=0x1 status=0") != std::string::npos);
    BOOST_TEST(helm::verify_audit_log(text).has_value());
}

BOOST_AUTO_TEST_CASE(one_command_at_a_time_in_the_mailbox,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const mb::CreateNetwork a{.vni = vni};
    const mb::CreateNetwork b{.vni = vni + 1};
    const auto first = h.send(a);
    const auto second = h.send(b);
    BOOST_TEST(h.host.posted.size() == 1U);
    BOOST_TEST(h.router.queued() == 1U);

    // A response to the queued command (not in flight) is ignored.
    h.answer(second, b);
    BOOST_TEST(h.host.posted.size() == 1U);
    BOOST_TEST(h.router.stats().stray_messages == 1U);

    h.answer(first, a);
    BOOST_REQUIRE(h.host.posted.size() == 2U);
    BOOST_TEST((h.host.posted.at(1) == command_slot(second, b)));
    h.answer(second, b);
    BOOST_TEST(h.router.inventory().networks.size() == 2U);
}

BOOST_AUTO_TEST_CASE(stale_sequences_are_dropped_and_retries_are_idempotent,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const mb::CreateVm create{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib};
    const auto s = h.run(create);
    const auto reports_before = h.reports.outcomes().size();

    // The same envelope again: the recorded outcome, no second relay or key.
    h.router.on_envelope(envelope(s, create));
    BOOST_TEST(h.host.posted.size() == 1U);
    BOOST_TEST(h.reports.outcomes().size() == reports_before + 1);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST(h.router.stats().duplicates == 1U);

    // A retry of the command in flight is ignored.
    const mb::CreateNetwork net{.vni = vni};
    const auto n = h.send(net);
    h.router.on_envelope(envelope(n, net));
    BOOST_TEST(h.host.posted.size() == 2U);
    BOOST_TEST(h.router.stats().duplicates == 2U);
    h.answer(n, net);

    // Below the floor and never seen (0 is never a valid sequence number).
    h.router.on_envelope(envelope(0, net));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::stale_sequence));
    BOOST_TEST(h.host.posted.size() == 2U);
}

// cold-start Requirement 6.3: each relayed sequence number is recorded
// before the command reaches the mailbox, and a command whose number
// cannot be recorded is not relayed at all.
BOOST_AUTO_TEST_CASE(sequence_numbers_are_recorded_before_each_relay,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    FakeRecorder recorder;
    Helm h{helm::RouterConfig{}.max_queued, true, &recorder};
    recorder.host = &h.host;
    const mb::CreateNetwork a{.vni = vni};
    const mb::CreateNetwork b{.vni = vni + 1};
    const auto first = h.run(a);
    const auto second = h.run(b);
    BOOST_TEST(recorder.recorded == (std::vector<std::uint64_t>{first, second}));
    BOOST_TEST(recorder.posted_before == (std::vector<std::size_t>{0, 1}));
    BOOST_TEST(h.host.posted.size() == 2U);

    recorder.fail = true;
    const mb::CreateVm create{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib};
    const auto s = h.send(create);
    BOOST_TEST(h.host.posted.size() == 2U);
    BOOST_TEST(!h.router.busy());
    BOOST_TEST(h.reports.last_outcome().in_reply_to == s);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::internal_error));
    BOOST_TEST(h.router.stats().sequence_record_failures == 1U);
    // Its prepare step (the VM key) was undone.
    BOOST_TEST(!h.keys.find_vm_key(vm_one).has_value());

    // Recording works again: the next command is relayed.
    recorder.fail = false;
    const auto next = h.run(create);
    BOOST_TEST(recorder.recorded.back() == next);
    BOOST_TEST(h.host.posted.size() == 3U);
}

BOOST_AUTO_TEST_CASE(the_queue_is_bounded, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h{small_queue};
    const mb::ListVms list{};
    h.send(list);  // in flight
    h.send(list);
    h.send(list);  // queue full now
    const auto refused = h.send(list);
    const auto o = h.reports.last_outcome();
    BOOST_TEST(o.in_reply_to == refused);
    BOOST_TEST((status_of(o) == mb::Status::insufficient_resources));
    // Not accepted, so the controller may resend it once there is room.
    h.answer(1, list);
    h.router.on_envelope(envelope(refused, list));
    BOOST_TEST(h.router.queued() == small_queue);
}

BOOST_AUTO_TEST_CASE(malformed_and_reserved_commands_are_not_relayed,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    auto env = envelope(1, mb::ListVms{});
    env.slot.at(mb::header_reserved_offset) = std::byte{1};
    h.router.on_envelope(env);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::malformed));

    // GPU_VF_CONFIG is reserved in the protocol: no body yet.
    auto gpu_cfg = envelope(2, mb::ListVms{});
    gpu_cfg.slot.at(0x06) = std::byte{0x40};
    h.router.on_envelope(gpu_cfg);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unsupported));
    BOOST_TEST(h.reports.last_outcome().command == 0x40U);

    BOOST_TEST(h.host.posted.empty());
    BOOST_TEST(h.router.stats().refused == 2U);
}

BOOST_AUTO_TEST_CASE(volume_lifecycle_delivers_the_key_and_cleans_on_detach,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    BOOST_TEST((h.keys.owner(vol_one) == vm_one));
    // The storage role keeps the wrapped key with the volume.
    BOOST_REQUIRE(h.blk_role.created.size() == 1U);
    const auto& stored = h.blk_role.created.at(0);
    BOOST_TEST(stored.volume == vol_one);
    BOOST_TEST(stored.owner == vm_one);
    BOOST_TEST(stored.capacity_sectors == size_gib * sectors_per_gib);
    BOOST_TEST(stored.block_size == oar::sector_size);
    const auto wrapped = h.keys.find_volume_key(vol_one);
    BOOST_REQUIRE(wrapped.has_value());
    BOOST_TEST(std::ranges::equal(stored.wrapped_key, wrapped->key.bytes()));

    const mb::AttachVolume attach{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_one)};
    const auto a = h.send(attach);
    BOOST_REQUIRE(h.blk_role.prepared.size() == 1U);
    BOOST_TEST((h.blk_role.prepared.at(0).config ==
                oar::FunctionConfig{oar::BlkConfig{.volume_id = vol_one}}));
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::assigned));
    // The key waits for hull's answer: the VMM's open resets the function.
    BOOST_TEST(h.blk_role.keys.empty());
    h.answer(a, attach);
    BOOST_REQUIRE(h.blk_role.keys.size() == 1U);
    BOOST_TEST(h.blk_role.keys.at(0).first == fn_one);
    BOOST_TEST(h.blk_role.keys.at(0).second == vol_one);
    BOOST_TEST(h.host_faults().empty());

    // Deleting an attached volume is refused before hull sees it.
    const auto posted = h.host.posted.size();
    h.send(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(h.host.posted.size() == posted);

    const mb::DetachVolume detach{.volume_id = vol_one,
                                  .vm_id = vm_one,
                                  .device = blk(fn_one),
                                  .timeout_s = detach_timeout_s,
                                  .policy = mb::DetachPolicy::force};
    h.run(detach);
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::releasing));
    BOOST_TEST(h.blk_role.cleaned.empty());  // not before hull's reset

    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_one, .device = blk(fn_one), .reset = mb::ResetResult::ok}));
    BOOST_REQUIRE(h.blk_role.cleaned.size() == 1U);
    BOOST_TEST((h.blk_role.cleaned.at(0).action == helm::CleaningAction::drop_volume_key));
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::free));

    // assigned -> releasing -> cleaning -> free, each reported once.
    const auto changes = h.reports.pool_changes();
    std::vector<proto::FunctionState> path;
    for (const auto& c : changes) {
        if (c.slot == blk_slot && c.function == fn_one) {
            path.push_back(c.to);
        }
    }
    BOOST_TEST((path == std::vector{proto::FunctionState::assigned, proto::FunctionState::releasing,
                                    proto::FunctionState::cleaning, proto::FunctionState::free}));

    // The controller names the guest interface (storage-vm-nvme
    // Requirement 6.2): it reaches the storage role with the prepare.
    const mb::AttachVolume nvme{.volume_id = vol_one,
                                .vm_id = vm_one,
                                .device = blk(fn_one),
                                .interface = mb::volume_interface_nvme};
    h.answer(h.send(nvme), nvme);
    BOOST_REQUIRE(h.blk_role.prepared.size() == 2U);
    BOOST_TEST((h.blk_role.prepared.at(1).config ==
                oar::FunctionConfig{oar::BlkConfig{
                    .volume_id = vol_one, .interface = proto::GuestBlockInterface::nvme}}));
    h.run(detach);
    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_one, .device = blk(fn_one), .reset = mb::ResetResult::ok}));
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::free));

    BOOST_TEST(h.blk_role.deleted.empty());
    h.run(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
    BOOST_TEST(h.router.inventory().volumes.empty());
    BOOST_TEST((h.blk_role.deleted == std::vector<VolumeId>{vol_one}));
    BOOST_TEST(h.router.stats().storage_failures == 0U);
    const auto text = h.audit_text();
    BOOST_TEST(text.find("ev=volume_key_delivered seq=3 vm=101 vol=201 fn=2.1") !=
               std::string::npos);
    BOOST_TEST(text.find("ev=volume_key_destroyed seq=") != std::string::npos);
}

auto image_volume(VolumeId volume, VmId owner) -> mb::CreateVolume {
    mb::CreateVolume c{
        .volume_id = volume, .owner_vm = owner, .size_gib = size_gib, .image_store = 2};
    for (std::size_t i = 0; i < c.image_name.size(); ++i) {
        c.image_name[i] = static_cast<std::byte>(0x40 + i);
    }
    return c;
}

BOOST_AUTO_TEST_CASE(image_volumes_get_a_fresh_key_per_attachment,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    const auto create = image_volume(vol_one, vm_one);
    h.run(create);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    // No volume key: the storage role gets the image source instead.
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
    BOOST_TEST(h.keys.volume_count() == 0U);
    BOOST_REQUIRE(h.blk_role.created.size() == 1U);
    const auto& stored = h.blk_role.created.at(0);
    BOOST_TEST(stored.owner == vm_one);
    BOOST_TEST(stored.capacity_sectors == size_gib * sectors_per_gib);
    BOOST_TEST(stored.wrapped_key.empty());
    BOOST_TEST(stored.image_store == 2);
    BOOST_TEST((stored.image_name == create.image_name));
    BOOST_REQUIRE(h.router.inventory().volumes.size() == 1U);
    BOOST_TEST(h.router.inventory().volumes.at(0).owner_vm == vm_one);

    // A second create of the same ID, or for a VM helm does not know.
    h.send(image_volume(vol_one, vm_one));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    h.send(image_volume(vol_two, 0x999));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_vm));

    // Only the owner attaches it; the key comes after hull's answer.
    h.send(mb::AttachVolume{.volume_id = vol_one, .vm_id = vm_two, .device = blk(fn_one)});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    const mb::AttachVolume attach{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_one)};
    const auto a = h.send(attach);
    BOOST_TEST(h.blk_role.keys.empty());
    h.answer(a, attach);
    BOOST_REQUIRE(h.blk_role.key_bytes.size() == 1U);
    BOOST_TEST(h.blk_role.key_bytes.at(0).size() == helm::volume_key_size);
    BOOST_TEST(h.host_faults().empty());
    BOOST_TEST(h.audit_text().find("ev=volume_key_delivered") != std::string::npos);
    // A plain image has no key: no K_img goes with the ephemeral key.
    BOOST_REQUIRE(h.blk_role.image_key_bytes.size() == 1U);
    BOOST_TEST(h.blk_role.image_key_bytes.at(0).empty());
    // A plain image volume cannot be rewrapped, nor deleted while attached.
    h.send(mb::RewrapVolume{.volume_id = vol_one, .from_vm = vm_one, .to_vm = vm_two});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unsupported));
    h.send(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));

    const mb::DetachVolume detach{.volume_id = vol_one,
                                  .vm_id = vm_one,
                                  .device = blk(fn_one),
                                  .timeout_s = detach_timeout_s,
                                  .policy = mb::DetachPolicy::force};
    h.run(detach);
    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_one, .device = blk(fn_one), .reset = mb::ResetResult::ok}));
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::free));

    // The next attachment gets a different key: the last overlay stays unreadable.
    h.run(attach);
    BOOST_REQUIRE(h.blk_role.key_bytes.size() == 2U);
    BOOST_TEST((h.blk_role.key_bytes.at(0) != h.blk_role.key_bytes.at(1)));
    h.run(detach);
    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_one, .device = blk(fn_one), .reset = mb::ResetResult::ok}));

    // Delete: nothing to crypto-erase, the descriptor goes.
    h.run(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.blk_role.deleted == std::vector<VolumeId>{vol_one}));
    BOOST_TEST(h.router.inventory().volumes.empty());
    BOOST_TEST(h.router.stats().inconsistencies == 0U);
    BOOST_TEST(h.audit_text().find("ev=volume_key_destroyed") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(a_restarted_storage_role_gets_its_attachments_again,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    // storage-vm-nvme task 11: hull replaced the storage VM, whose role
    // starts with nothing prepared.
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    h.run(image_volume(vol_two, vm_one));
    h.run(mb::AttachVolume{.volume_id = vol_one,
                           .vm_id = vm_one,
                           .device = blk(fn_one),
                           .interface = mb::volume_interface_nvme});
    h.run(mb::AttachVolume{.volume_id = vol_two, .vm_id = vm_one, .device = blk(fn_zero)});
    BOOST_REQUIRE(h.blk_role.keys.size() == 2U);
    const auto first_key = h.blk_role.key_bytes.at(0);
    h.blk_role.prepared.clear();
    h.blk_role.keys.clear();
    h.blk_role.key_bytes.clear();
    h.reports.all.clear();

    // A loss on a slot helm has no role on is only reported.
    h.router.on_host_slot(
        host_slot(mb::HostFault{.code = mb::FaultCode::device_lost, .slot = 9, .detail = 0}));
    BOOST_TEST(h.roles_lost.empty());
    h.router.on_host_slot(host_slot(mb::HostFault{
        .code = mb::FaultCode::device_lost, .slot = blk_slot, .detail = 2ULL << 32U}));
    BOOST_REQUIRE(h.roles_lost.size() == 1U);
    BOOST_TEST(h.roles_lost.at(0) == blk_slot);
    BOOST_TEST(h.host_faults().size() == 2U);
    h.reports.all.clear();

    h.router.replay_attachments(blk_slot);
    // The disk volume comes back as it was attached, with the same key.
    BOOST_REQUIRE(h.blk_role.prepared.size() == 1U);
    BOOST_TEST(h.blk_role.prepared.at(0).fn == fn_one);
    BOOST_TEST((h.blk_role.prepared.at(0).config ==
                oar::FunctionConfig{oar::BlkConfig{
                    .volume_id = vol_one, .interface = proto::GuestBlockInterface::nvme}}));
    BOOST_REQUIRE(h.blk_role.keys.size() == 1U);
    BOOST_TEST(h.blk_role.keys.at(0).second == vol_one);
    BOOST_TEST((h.blk_role.key_bytes.at(0) == first_key));
    // The image volume's key lived only for its attachment: it is lost.
    const auto faults = h.host_faults();
    BOOST_REQUIRE(faults.size() == 1U);
    BOOST_TEST(faults.at(0).slot == blk_slot);
    BOOST_TEST(faults.at(0).detail == vol_two);
    BOOST_TEST(h.router.stats().attachments_replayed == 1U);
    BOOST_TEST(h.router.stats().attachments_lost == 1U);
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::assigned));

    // A role that refuses the prepare loses the attachment too.
    h.blk_role.prepare_error = LinkError{};
    h.reports.all.clear();
    h.router.replay_attachments(blk_slot);
    BOOST_TEST(h.host_faults().size() == 2U);
    BOOST_TEST(h.router.stats().attachments_lost == 3U);
}

BOOST_AUTO_TEST_CASE(network_interfaces_attach_at_target_functions,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    // storage-vm-nvme task 17: the storage role lists target functions
    // after its emulated ones; NVMe/TCP and iSCSI attach there, with
    // logins helm draws, and open the storage port to the VM's NICs.
    Helm h;
    constexpr auto t0 = static_cast<std::uint16_t>(oar::target_function_bit | 0U);
    constexpr auto t1 = static_cast<std::uint16_t>(oar::target_function_bit | 1U);
    auto inv = inventory(oar::Role::blk, FunctionType::blk_fn);
    inv.functions.push_back({.fn = t0, .type = FunctionType::blk_fn});
    inv.functions.push_back({.fn = t1, .type = FunctionType::blk_fn});
    h.router.add_slot(blk_slot, h.blk_role, inv);
    BOOST_TEST((h.state(blk_slot, t0) == FunctionState::free));
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    h.run(mb::CreateVolume{.volume_id = vol_two, .owner_vm = vm_one, .size_gib = size_gib});
    h.blk_role.prepared.clear();

    // Network interfaces only at target functions, and the reverse.
    const auto refused = [&](mb::AttachVolume a) {
        h.send(a);
        return status_of(h.reports.last_outcome());
    };
    BOOST_TEST((refused({.volume_id = vol_one,
                         .vm_id = vm_one,
                         .device = blk(fn_one),
                         .interface = mb::volume_interface_nvme_tcp}) == mb::Status::unsupported));
    BOOST_TEST((refused({.volume_id = vol_one, .vm_id = vm_one, .device = blk(t0)}) ==
                mb::Status::unsupported));
    BOOST_TEST((refused({.volume_id = vol_one,
                         .vm_id = vm_one,
                         .device = blk(t0),
                         .interface = mb::volume_interface_nvme}) == mb::Status::unsupported));
    BOOST_TEST(h.blk_role.prepared.empty());
    BOOST_TEST(h.blk_role.accesses.empty());

    // NVMe/TCP: the host NQN and DH-HMAC-CHAP secrets reach the role
    // after the prepare and before the key.
    const mb::AttachVolume tcp{.volume_id = vol_one,
                               .vm_id = vm_one,
                               .device = blk(t0),
                               .interface = mb::volume_interface_nvme_tcp};
    const auto tcp_seq = h.send(tcp);
    BOOST_REQUIRE(h.blk_role.prepared.size() == 1U);
    BOOST_TEST((h.blk_role.prepared.at(0).config ==
                oar::FunctionConfig{oar::BlkConfig{
                    .volume_id = vol_one, .interface = proto::GuestBlockInterface::nvme_tcp}}));
    BOOST_REQUIRE(h.blk_role.accesses.size() == 1U);
    BOOST_TEST(h.blk_role.keys.empty());
    const auto a = h.blk_role.accesses.at(0);
    BOOST_TEST(a.fn == t0);
    BOOST_TEST((a.interface == proto::GuestBlockInterface::nvme_tcp));
    BOOST_TEST(a.name == helm::host_nqn(vm_one));
    BOOST_TEST(a.user.empty());
    BOOST_TEST(a.secret.starts_with("DHHC-1:00:"));
    BOOST_TEST(a.peer_secret.starts_with("DHHC-1:00:"));
    BOOST_TEST(a.secret != a.peer_secret);
    BOOST_TEST(h.storage_ports.empty());  // not before the commit
    BOOST_TEST(h.router.target_credentials(vol_one) == nullptr);
    h.answer(tcp_seq, tcp);
    BOOST_REQUIRE(h.blk_role.keys.size() == 1U);
    BOOST_TEST(h.blk_role.keys.at(0).first == t0);
    BOOST_TEST((h.storage_ports == std::vector<std::pair<VmId, std::uint8_t>>{
                                       {vm_one, std::to_underlying(oar::StoragePort::nvme_tcp)}}));
    // The guest's copy is the role's.
    const auto* creds = h.router.target_credentials(vol_one);
    BOOST_REQUIRE(creds != nullptr);
    BOOST_TEST(creds->secret() == a.secret);
    BOOST_TEST(creds->peer_secret() == a.peer_secret);

    // iSCSI on the second: mutual CHAP, and both ports open.
    h.run(mb::AttachVolume{.volume_id = vol_two,
                           .vm_id = vm_one,
                           .device = blk(t1),
                           .interface = mb::volume_interface_iscsi});
    BOOST_REQUIRE(h.blk_role.accesses.size() == 2U);
    const auto b = h.blk_role.accesses.at(1);
    BOOST_TEST((b.interface == proto::GuestBlockInterface::iscsi));
    BOOST_TEST(b.name == helm::initiator_name(vm_one));
    BOOST_TEST(b.user == b.name);
    BOOST_TEST(b.secret.size() == 16U);
    BOOST_TEST(b.peer_user == std::string{helm::target_chap_name});
    BOOST_TEST(b.peer_secret.size() == 16U);
    BOOST_TEST(b.secret != b.peer_secret);
    BOOST_TEST(h.storage_ports.back().second == 0x03U);
    // The guest's half: both attachments' logins, the role's own.
    BOOST_REQUIRE(h.logins.size() == h.storage_ports.size());
    BOOST_TEST(h.logins.back().first == vm_one);
    BOOST_REQUIRE(h.logins.back().second.size() == 2U);
    BOOST_TEST(h.logins.back().second.at(0).volume == vol_one);
    BOOST_TEST(h.logins.back().second.at(0).target_fn == t0);
    BOOST_TEST(h.logins.back().second.at(1).credentials->secret() == b.secret);
    // helm offers hull the iSCSI volume as the VM's boot volume, with the
    // logins its firmware needs (storage-vm-nvme task 17d); hull says this
    // one is not (the VM boots from elsewhere), and the queue goes on.
    {
        const auto msg = mb::decode(h.host.posted.back());
        BOOST_REQUIRE(msg);
        const auto body = mb::decode_body(*msg);
        BOOST_REQUIRE(body);
        const auto* boot = std::get_if<mb::IScsiBoot>(&*body);
        BOOST_REQUIRE(boot != nullptr);
        BOOST_TEST(boot->vm_id == vm_one);
        BOOST_TEST(boot->volume_id == vol_two);
        BOOST_TEST((std::string_view{boot->secret.data(), boot->secret.size()} == b.secret));
        BOOST_TEST((std::string_view{boot->peer_secret.data(), boot->peer_secret.size()} ==
                    b.peer_secret));
        BOOST_TEST(h.router.busy());
        h.answer(msg->header.seq, *body, mb::Status::conflict);
        BOOST_TEST(h.router.stats().iscsi_not_boot == 1U);
        BOOST_TEST(h.router.stats().iscsi_boots == 0U);
    }

    // A role restart: the guest logs in again with the logins it has.
    h.blk_role.accesses.clear();
    h.router.replay_attachments(blk_slot);
    BOOST_REQUIRE(h.blk_role.accesses.size() == 2U);
    BOOST_TEST(h.blk_role.accesses.at(0).secret == a.secret);
    BOOST_TEST(h.router.stats().attachments_replayed == 2U);

    // Detaching the NVMe/TCP volume leaves iSCSI's port alone.
    // hull plugged nothing, so no DEVICE_RELEASED comes: the function is
    // cleaned (the target taken down) at once.
    h.blk_role.cleaned.clear();
    h.run(mb::DetachVolume{.volume_id = vol_one,
                           .vm_id = vm_one,
                           .device = blk(t0),
                           .timeout_s = detach_timeout_s,
                           .policy = mb::DetachPolicy::force});
    BOOST_TEST(h.router.target_credentials(vol_one) == nullptr);
    BOOST_TEST(h.storage_ports.back().second == std::to_underlying(oar::StoragePort::iscsi));
    BOOST_REQUIRE(h.logins.back().second.size() == 1U);
    BOOST_TEST(h.logins.back().second.at(0).volume == vol_two);
    BOOST_REQUIRE(h.blk_role.cleaned.size() == 1U);
    BOOST_TEST(h.blk_role.cleaned.at(0).fn == t0);
    BOOST_TEST((h.state(blk_slot, t0) == FunctionState::free));

    // A role that refuses the logins fails the attach and cleans the function.
    h.blk_role.access_error = LinkError{};
    h.blk_role.cleaned.clear();
    BOOST_TEST((refused(tcp) != mb::Status::ok));
    BOOST_TEST(!h.blk_role.cleaned.empty());
    BOOST_TEST((h.state(blk_slot, t0) == FunctionState::free));
    h.blk_role.access_error.reset();

    // Destroying the VM closes the target to its NICs and cleans the
    // target function.
    h.run(mb::DestroyVm{.vm_id = vm_one, .persist_volumes = true});
    BOOST_TEST((h.storage_ports.back() == std::pair<VmId, std::uint8_t>{vm_one, 0}));
    BOOST_TEST(h.logins.back().second.empty());
    BOOST_TEST(h.router.target_credentials(vol_two) == nullptr);
    BOOST_TEST((h.state(blk_slot, t1) == FunctionState::free));
}

BOOST_AUTO_TEST_CASE(virtio_blk_on_a_restarted_storage_vm_is_lost,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    // storage-vm-nvme task 11c: the relay keeps the guest's device, but a
    // virtio driver cannot recover lost ring state, so it is reported.
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    h.run(mb::AttachVolume{.volume_id = vol_one,
                           .vm_id = vm_one,
                           .device = blk(fn_one),
                           .interface = mb::volume_interface_virtio_blk});
    h.blk_role.prepared.clear();

    // A software board's loss (a bare wait status): replayed, since hull
    // re-plugs the board's functions and the guest starts the device afresh.
    h.router.on_host_slot(host_slot(
        mb::HostFault{.code = mb::FaultCode::device_lost, .slot = blk_slot, .detail = 9}));
    h.router.replay_attachments(blk_slot);
    BOOST_TEST(h.blk_role.prepared.size() == 1U);
    BOOST_TEST(h.router.stats().attachments_replayed == 1U);

    // A storage VM's (reason 1, exited, in the high word): reported.
    h.reports.all.clear();
    h.router.on_host_slot(host_slot(mb::HostFault{
        .code = mb::FaultCode::device_lost, .slot = blk_slot, .detail = (1ULL << 32U) | 9U}));
    h.reports.all.clear();
    h.router.replay_attachments(blk_slot);
    BOOST_TEST(h.blk_role.prepared.size() == 1U);
    const auto faults = h.host_faults();
    BOOST_REQUIRE(faults.size() == 1U);
    BOOST_TEST(faults.at(0).detail == vol_one);
    BOOST_TEST(h.router.stats().attachments_lost == 1U);
}

BOOST_AUTO_TEST_CASE(destroy_vm_deletes_its_image_volumes_unless_persisted,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(image_volume(vol_one, vm_one));
    h.run(image_volume(vol_two, vm_two));
    h.run(mb::DestroyVm{.vm_id = vm_two, .persist_volumes = true});
    BOOST_TEST(h.blk_role.deleted.empty());
    BOOST_TEST(h.router.inventory().volumes.size() == 2U);
    h.run(mb::DestroyVm{.vm_id = vm_one});
    BOOST_TEST((h.blk_role.deleted == std::vector<VolumeId>{vol_one}));
    BOOST_REQUIRE(h.router.inventory().volumes.size() == 1U);
    BOOST_TEST(h.router.inventory().volumes.at(0).volume_id == vol_two);
}

// oar-blk task 15: the controller's K_img becomes the volume's key, kept
// wrapped on the media and delivered with each attachment's ephemeral key.
auto image_key_frame(helm::SoftwareSecureElement& se, VolumeId volume, VmId owner,
                     std::span<const std::byte, 64> key) -> std::vector<std::byte> {
    auto f = helm::seal_image_key(
        se.transport_public_key().value(),
        {.server_id = 3, .volume_id = volume, .owner_vm = owner, .hpke_enc = {}, .wrapped_key = {}},
        key);
    BOOST_REQUIRE(f.has_value());
    return *f;
}

BOOST_AUTO_TEST_CASE(encrypted_image_volumes_get_their_image_key_with_each_attachment,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    std::array<std::byte, helm::volume_key_size> k_img{};
    k_img.fill(std::byte{0x5A});
    const std::vector<std::byte> k_img_bytes{k_img.begin(), k_img.end()};

    // K_img sent for another owner: the create is a conflict, and nothing
    // reaches the role.
    BOOST_REQUIRE(h.keys.put_image_key(image_key_frame(h.se, vol_one, vm_two, k_img)).has_value());
    h.send(image_volume(vol_one, vm_one));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(h.blk_role.created.empty());
    BOOST_TEST(!h.keys.owner(vol_one).has_value());

    BOOST_REQUIRE(h.keys.put_image_key(image_key_frame(h.se, vol_one, vm_one, k_img)).has_value());
    h.run(image_volume(vol_one, vm_one));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.keys.owner(vol_one) == vm_one));
    BOOST_TEST(h.keys.image_key_count() == 0U);
    // The role keeps the wrapped K_img with the image source.
    BOOST_REQUIRE(h.blk_role.created.size() == 1U);
    const auto& stored = h.blk_role.created.at(0);
    BOOST_TEST(stored.image_store == 2);
    const auto wrapped = h.keys.find_volume_key(vol_one);
    BOOST_REQUIRE(wrapped.has_value());
    BOOST_TEST(std::ranges::equal(stored.wrapped_key, wrapped->key.bytes()));
    BOOST_TEST(h.audit_text().find("ev=volume_key_created") != std::string::npos);

    // Each attachment: a fresh ephemeral key, and K_img with it.
    const mb::AttachVolume attach{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_one)};
    const mb::DetachVolume detach{.volume_id = vol_one,
                                  .vm_id = vm_one,
                                  .device = blk(fn_one),
                                  .timeout_s = detach_timeout_s,
                                  .policy = mb::DetachPolicy::force};
    for (int i = 0; i < 2; ++i) {
        h.run(attach);
        h.run(detach);
        h.router.on_host_slot(host_slot(mb::DeviceReleased{
            .vm_id = vm_one, .device = blk(fn_one), .reset = mb::ResetResult::ok}));
    }
    BOOST_REQUIRE(h.blk_role.key_bytes.size() == 2U);
    BOOST_REQUIRE(h.blk_role.image_key_bytes.size() == 2U);
    BOOST_TEST((h.blk_role.key_bytes.at(0) != h.blk_role.key_bytes.at(1)));
    BOOST_TEST((h.blk_role.key_bytes.at(0) != k_img_bytes));
    BOOST_TEST((h.blk_role.image_key_bytes.at(0) == k_img_bytes));
    BOOST_TEST((h.blk_role.image_key_bytes.at(1) == k_img_bytes));
    BOOST_TEST(h.host_faults().empty());

    // Rewrap moves K_img to the new owner, on the media too.
    h.run(mb::RewrapVolume{.volume_id = vol_one, .from_vm = vm_one, .to_vm = vm_two});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.keys.owner(vol_one) == vm_two));
    BOOST_REQUIRE(h.blk_role.rewrapped.size() == 1U);
    BOOST_TEST(h.blk_role.rewrapped.at(0).owner == vm_two);
    BOOST_TEST(std::ranges::equal(h.blk_role.rewrapped.at(0).wrapped_key,
                                  h.keys.find_volume_key(vol_one)->key.bytes()));
    BOOST_REQUIRE(h.router.inventory().volumes.size() == 1U);
    BOOST_TEST(h.router.inventory().volumes.at(0).owner_vm == vm_two);
    h.send(attach);  // vm_one no longer owns it
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    const mb::AttachVolume attach_two{.volume_id = vol_one, .vm_id = vm_two, .device = blk(fn_one)};
    h.run(attach_two);
    BOOST_REQUIRE(h.blk_role.image_key_bytes.size() == 3U);
    BOOST_TEST((h.blk_role.image_key_bytes.at(2) == k_img_bytes));
    h.run(mb::DetachVolume{.volume_id = vol_one,
                           .vm_id = vm_two,
                           .device = blk(fn_one),
                           .timeout_s = detach_timeout_s,
                           .policy = mb::DetachPolicy::force});
    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_two, .device = blk(fn_one), .reset = mb::ResetResult::ok}));

    // Delete crypto-erases this volume's copy of K_img.
    h.run(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
    BOOST_TEST((h.blk_role.deleted == std::vector<VolumeId>{vol_one}));
    BOOST_TEST(h.router.inventory().volumes.empty());
    BOOST_TEST(h.router.stats().inconsistencies == 0U);
    BOOST_TEST(h.audit_text().find("ev=volume_key_destroyed") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(destroy_vm_erases_encrypted_image_volumes_once,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    std::array<std::byte, helm::volume_key_size> k_img{};
    k_img.fill(std::byte{0x5A});
    BOOST_REQUIRE(h.keys.put_image_key(image_key_frame(h.se, vol_one, vm_one, k_img)).has_value());
    h.run(image_volume(vol_one, vm_one));  // encrypted
    h.run(image_volume(vol_two, vm_one));  // plain
    BOOST_REQUIRE(h.keys.owner(vol_one).has_value());
    h.run(mb::DestroyVm{.vm_id = vm_one});
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
    auto deleted = h.blk_role.deleted;
    std::ranges::sort(deleted);
    BOOST_TEST((deleted == std::vector<VolumeId>{vol_one, vol_two}));
    BOOST_TEST(h.router.inventory().volumes.empty());
    BOOST_TEST(h.router.stats().inconsistencies == 0U);
    BOOST_TEST(h.router.stats().storage_failures == 0U);
}

BOOST_AUTO_TEST_CASE(a_failed_encrypted_image_create_destroys_its_key,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    std::array<std::byte, helm::volume_key_size> k_img{};
    k_img.fill(std::byte{0x5A});
    BOOST_REQUIRE(h.keys.put_image_key(image_key_frame(h.se, vol_one, vm_one, k_img)).has_value());
    h.blk_role.create_error =
        LinkError{.code = LinkErrc::refused, .status = oar::Status::unsupported};
    h.send(image_volume(vol_one, vm_one));
    BOOST_TEST((status_of(h.reports.last_outcome()) != mb::Status::ok));
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
    BOOST_TEST(h.keys.volume_count() == 0U);
    BOOST_TEST(h.router.inventory().volumes.empty());
}

BOOST_AUTO_TEST_CASE(a_refused_image_volume_is_not_relayed,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.blk_role.create_error =
        LinkError{.code = LinkErrc::refused, .status = oar::Status::unsupported};
    const auto posted = h.host.posted.size();
    h.send(image_volume(vol_one, vm_one));
    BOOST_TEST((status_of(h.reports.last_outcome()) != mb::Status::ok));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(h.blk_role.deleted.empty());  // a refused create erases nothing
    BOOST_TEST(h.router.inventory().volumes.empty());
    Helm none{helm::RouterConfig{}.max_queued, false};
    none.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    none.send(image_volume(vol_one, vm_one));
    BOOST_TEST((status_of(none.reports.last_outcome()) == mb::Status::insufficient_resources));
}

BOOST_AUTO_TEST_CASE(a_failed_attach_is_compensated_and_the_function_cleaned,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    const mb::AttachVolume attach{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_zero)};
    h.run(attach, mb::Status::insufficient_resources);

    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::insufficient_resources));
    // No key was sent; cleaning closes the volume the prepare opened.
    BOOST_TEST(h.blk_role.keys.empty());
    BOOST_REQUIRE(h.blk_role.cleaned.size() == 1U);
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::free));
    // Not attached: the volume can be deleted.
    h.run(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
}

BOOST_AUTO_TEST_CASE(a_role_refusal_fails_the_command_before_hull,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.net_role.prepare_error = LinkError{.code = LinkErrc::refused, .status = oar::Status::busy};
    h.send(nic_attach(vm_one, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(h.host.posted.empty());
    BOOST_TEST((h.state(net_slot, fn_zero) == FunctionState::free));
    BOOST_TEST(h.net_role.cleaned.size() == 1U);

    h.net_role.prepare_error = LinkError{.code = LinkErrc::timed_out};
    h.send(nic_attach(vm_one, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::timed_out));
}

BOOST_AUTO_TEST_CASE(nic_attach_configures_oar_net_from_the_command,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    // A NIC attach without its VPC, NIC ID and MAC does not decode: it is
    // refused as malformed and never reaches oar-net or hull.
    h.send(mb::AttachDevice{.vm_id = vm_one, .device = nic(fn_zero)});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::malformed));
    BOOST_TEST(h.net_role.prepared.empty());
    BOOST_TEST(h.host.posted.empty());
    BOOST_TEST((h.state(net_slot, fn_zero) == FunctionState::free));

    const auto attach = nic_attach(vm_one, fn_zero);
    h.run(attach);
    BOOST_REQUIRE(h.net_role.prepared.size() == 1U);
    BOOST_TEST((h.net_role.prepared.at(0).config == oar::FunctionConfig{test_nic_config()}));
    BOOST_TEST((h.state(net_slot, fn_zero) == FunctionState::assigned));

    // Already assigned: a second attach (to any VM) conflicts.
    h.send(nic_attach(vm_two, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    // Unknown function or a type that does not match the pool.
    h.send(nic_attach(vm_two, 9));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_device));
    auto wrong_slot = nic_attach(vm_two, fn_zero);
    wrong_slot.device.slot = blk_slot;
    h.send(wrong_slot);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_device));
}

BOOST_AUTO_TEST_CASE(timeouts_report_and_keep_reservations,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const auto attach = nic_attach(vm_one, fn_one);
    const auto a = h.send(attach);
    const mb::ListVms list{};
    const auto l = h.send(list);

    h.t += command_timeout - std::chrono::seconds{1};
    h.router.poll();
    BOOST_TEST(h.router.busy());
    h.t += std::chrono::seconds{1};
    h.router.poll();

    BOOST_TEST(h.router.stats().timed_out == 1U);
    const auto outcomes = h.reports.outcomes();
    BOOST_TEST(outcomes.back().in_reply_to == a);
    BOOST_TEST((status_of(outcomes.back()) == mb::Status::timed_out));
    // hull may have attached it: still held by the VM, not cleaned.
    BOOST_TEST((h.state(net_slot, fn_one) == FunctionState::assigned));
    BOOST_TEST(h.net_role.cleaned.empty());
    // The next command went out.
    BOOST_REQUIRE(h.host.posted.size() == 2U);
    BOOST_TEST((h.host.posted.at(1) == command_slot(l, list)));

    // hull's late answer is audited and changes nothing.
    h.answer(a, attach, mb::Status::conflict);
    BOOST_TEST((h.state(net_slot, fn_one) == FunctionState::assigned));
    BOOST_TEST(h.audit_text().find("ev=late_response seq=1") != std::string::npos);
    BOOST_TEST(h.router.busy());  // still waiting for LIST_VMS
}

BOOST_AUTO_TEST_CASE(destructive_steps_wait_for_hulls_ok,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});

    // hull rejects the signature: nothing destroyed or moved.
    h.run(mb::DeleteVolume{.volume_id = vol_one}, mb::Status::bad_signature);
    BOOST_TEST((h.keys.owner(vol_one) == vm_one));
    h.run(mb::RewrapVolume{.volume_id = vol_one, .from_vm = vm_one, .to_vm = vm_two},
          mb::Status::bad_signature);
    BOOST_TEST((h.keys.owner(vol_one) == vm_one));
    h.run(mb::DestroyVm{.vm_id = vm_one, .persist_volumes = false}, mb::Status::bad_signature);
    BOOST_TEST(h.keys.find_vm_key(vm_one).has_value());
    BOOST_TEST(h.blk_role.deleted.empty());
    BOOST_TEST(h.blk_role.rewrapped.empty());

    // A rewrap that names the wrong current owner never reaches hull.
    const auto posted = h.host.posted.size();
    h.send(mb::RewrapVolume{.volume_id = vol_one, .from_vm = vm_two, .to_vm = vm_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(h.host.posted.size() == posted);

    h.run(mb::RewrapVolume{.volume_id = vol_one, .from_vm = vm_one, .to_vm = vm_two});
    BOOST_TEST((h.keys.owner(vol_one) == vm_two));
    BOOST_TEST(h.router.inventory().volumes.at(0).owner_vm == vm_two);
    // The media gets the new owner and the re-wrapped key.
    BOOST_REQUIRE(h.blk_role.rewrapped.size() == 1U);
    BOOST_TEST(h.blk_role.rewrapped.at(0).volume == vol_one);
    BOOST_TEST(h.blk_role.rewrapped.at(0).owner == vm_two);
    const auto wrapped = h.keys.find_volume_key(vol_one);
    BOOST_REQUIRE(wrapped.has_value());
    BOOST_TEST(std::ranges::equal(h.blk_role.rewrapped.at(0).wrapped_key, wrapped->key.bytes()));
    BOOST_TEST(!std::ranges::equal(h.blk_role.created.at(0).wrapped_key, wrapped->key.bytes()));
}

BOOST_AUTO_TEST_CASE(a_failed_create_undoes_its_key,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib},
          mb::Status::insufficient_resources);
    BOOST_TEST(!h.keys.find_vm_key(vm_one).has_value());
    BOOST_TEST(h.router.inventory().vms.empty());

    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib},
          mb::Status::bad_signature);
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
    // The volume stored for it is removed again.
    BOOST_TEST(h.blk_role.created.size() == 1U);
    BOOST_TEST((h.blk_role.deleted == std::vector<VolumeId>{vol_one}));

    // A volume for a VM helm has no key for is refused before hull.
    h.send(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_two, .size_gib = size_gib});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_vm));
}

BOOST_AUTO_TEST_CASE(destroy_vm_releases_functions_and_crypto_erases,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    h.run(mb::AttachVolume{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_zero)});
    h.run(nic_attach(vm_one, fn_zero));

    // hull resets the NIC before helm has seen DESTROY_VM's response.
    const mb::DestroyVm destroy{.vm_id = vm_one, .persist_volumes = false};
    const auto d = h.send(destroy);
    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_one, .device = nic(fn_zero), .reset = mb::ResetResult::ok}));
    BOOST_TEST((h.state(net_slot, fn_zero) == FunctionState::free));
    h.answer(d, destroy);

    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::releasing));
    BOOST_TEST(!h.keys.find_vm_key(vm_one).has_value());
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
    const auto inv = h.router.inventory();
    BOOST_TEST(inv.vms.empty());
    BOOST_TEST(inv.volumes.empty());
    // Crypto-erased, then released on the media.
    BOOST_TEST((h.blk_role.deleted == std::vector<VolumeId>{vol_one}));
    BOOST_TEST(h.audit_text().find("ev=vm_key_destroyed seq=5 vm=101 count=1") !=
               std::string::npos);
}

BOOST_AUTO_TEST_CASE(create_volume_needs_a_storage_role,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h{helm::RouterConfig{}.max_queued, false};
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    const auto posted = h.host.posted.size();
    h.send(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::insufficient_resources));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
}

BOOST_AUTO_TEST_CASE(a_refused_store_undoes_the_key_and_erases_nothing,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    // The role already has a file for this volume, say.
    h.blk_role.create_error = LinkError{.code = LinkErrc::refused, .status = oar::Status::failed};
    const auto posted = h.host.posted.size();
    h.send(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::internal_error));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(!h.keys.owner(vol_one).has_value());
    BOOST_TEST(h.blk_role.deleted.empty());
}

BOOST_AUTO_TEST_CASE(a_volume_attaches_only_on_its_storage_slot,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    FakeOar other;
    h.router.add_slot(second_blk_slot, other, inventory(oar::Role::blk, FunctionType::blk_fn));
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    BOOST_TEST(h.blk_role.created.size() == 1U);  // the lowest blk slot
    BOOST_TEST(other.created.empty());

    const auto posted = h.host.posted.size();
    h.send(mb::AttachVolume{
        .volume_id = vol_one,
        .vm_id = vm_one,
        .device = {.slot = second_blk_slot, .type = mb::DeviceType::blk_fn, .function = fn_zero}});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(other.prepared.empty());
}

BOOST_AUTO_TEST_CASE(a_lost_key_delivery_is_reported_as_a_host_fault,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    h.blk_role.deliver_error = LinkError{.code = LinkErrc::timed_out, .status = oar::Status::ok};
    const auto a =
        h.run(mb::AttachVolume{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_one)});

    // hull attached it, so the outcome is hull's; the fault tells the
    // controller the disk has no key.
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::assigned));
    const auto faults = h.host_faults();
    BOOST_REQUIRE(faults.size() == 1U);
    BOOST_TEST((faults.at(0).code == proto::FaultCode::device_lost));
    BOOST_TEST(faults.at(0).slot == blk_slot);
    BOOST_TEST(faults.at(0).detail == vol_one);
    BOOST_TEST(h.router.stats().key_delivery_failures == 1U);
    BOOST_TEST(h.audit_text().find("ev=volume_key_delivery_failed seq=" + std::to_string(a) +
                                   " vm=101 vol=201 fn=2.1") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(media_failures_after_commit_are_counted,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});

    h.blk_role.rewrap_error = LinkError{.code = LinkErrc::refused, .status = oar::Status::failed};
    h.run(mb::RewrapVolume{.volume_id = vol_one, .from_vm = vm_one, .to_vm = vm_two});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.keys.owner(vol_one) == vm_two));
    BOOST_TEST(h.router.stats().storage_failures == 1U);

    h.blk_role.delete_error = LinkError{.code = LinkErrc::disconnected, .status = oar::Status::ok};
    h.run(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST(!h.keys.owner(vol_one).has_value());  // crypto-erased all the same
    BOOST_TEST(h.router.stats().storage_failures == 2U);
}

BOOST_AUTO_TEST_CASE(destroy_vm_with_persist_keeps_the_keys,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    h.run(mb::AttachVolume{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_zero)});
    h.run(mb::DestroyVm{.vm_id = vm_one, .persist_volumes = true});
    BOOST_TEST((h.keys.owner(vol_one) == vm_one));
    // The attachment ended with the VM.
    h.run(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
}

BOOST_AUTO_TEST_CASE(stuck_releases_fault_until_a_power_cycle,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const mb::DetachDevice detach{.vm_id = vm_one,
                                  .device = nic(fn_one),
                                  .timeout_s = detach_timeout_s,
                                  .policy = mb::DetachPolicy::force};
    h.run(nic_attach(vm_one, fn_one));
    h.run(detach);
    BOOST_TEST((h.state(net_slot, fn_one) == FunctionState::releasing));

    // hull may spend the detach's own timeout waiting for the guest's
    // eject before it releases the function: that time is not a fault.
    h.t += release_timeout;
    h.router.poll();
    BOOST_TEST((h.state(net_slot, fn_one) == FunctionState::releasing));
    h.t += std::chrono::seconds{detach_timeout_s};
    h.router.poll();
    BOOST_TEST((h.state(net_slot, fn_one) == FunctionState::faulted));
    BOOST_TEST((h.router.inventory().health == proto::Health::degraded));

    // A failed clean after the power cycle leaves it faulted ...
    h.net_role.clean_error = LinkError{.code = LinkErrc::refused, .status = oar::Status::failed};
    h.router.slot_power_cycled(net_slot);
    BOOST_TEST((h.state(net_slot, fn_one) == FunctionState::faulted));
    // ... a good one frees it.
    h.net_role.clean_error.reset();
    h.router.slot_power_cycled(net_slot);
    BOOST_TEST((h.state(net_slot, fn_one) == FunctionState::free));
    BOOST_TEST((h.router.inventory().health == proto::Health::ok));
}

BOOST_AUTO_TEST_CASE(gpu_cleaning_waits_for_scrub_done,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const mb::DetachDevice detach{.vm_id = vm_one,
                                  .device = gpu(fn_zero),
                                  .timeout_s = detach_timeout_s,
                                  .policy = mb::DetachPolicy::force};
    h.run(mb::AttachDevice{.vm_id = vm_one, .device = gpu(fn_zero)});
    h.run(detach);
    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_one, .device = gpu(fn_zero), .reset = mb::ResetResult::ok}));
    BOOST_TEST((h.state(gpu_slot, fn_zero) == FunctionState::cleaning));
    BOOST_TEST(h.gpu_role.cleaned.empty());
    h.router.on_host_slot(
        host_slot(mb::ScrubDone{.device = gpu(fn_zero), .result = mb::ScrubResult::ok}));
    BOOST_TEST((h.state(gpu_slot, fn_zero) == FunctionState::free));

    // And a scrub that never comes faults the function.
    h.run(mb::AttachDevice{.vm_id = vm_one, .device = gpu(fn_one)});
    h.run(mb::DetachDevice{.vm_id = vm_one,
                           .device = gpu(fn_one),
                           .timeout_s = detach_timeout_s,
                           .policy = mb::DetachPolicy::force});
    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_one, .device = gpu(fn_one), .reset = mb::ResetResult::ok}));
    h.t += clean_timeout;
    h.router.poll();
    BOOST_TEST((h.state(gpu_slot, fn_one) == FunctionState::faulted));
}

BOOST_AUTO_TEST_CASE(failed_resets_fault_and_events_are_reported,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(nic_attach(vm_one, fn_zero));
    h.run(mb::DetachDevice{.vm_id = vm_one,
                           .device = nic(fn_zero),
                           .timeout_s = detach_timeout_s,
                           .policy = mb::DetachPolicy::force});
    h.router.on_host_slot(host_slot(mb::DeviceReleased{
        .vm_id = vm_one, .device = nic(fn_zero), .reset = mb::ResetResult::failed}));
    BOOST_TEST((h.state(net_slot, fn_zero) == FunctionState::faulted));

    // A DEVICE_RELEASED naming the wrong VM changes nothing.
    h.run(nic_attach(vm_one, fn_one));
    h.router.on_host_slot(host_slot(
        mb::DeviceReleased{.vm_id = vm_two, .device = nic(fn_one), .reset = mb::ResetResult::ok}));
    BOOST_TEST((h.state(net_slot, fn_one) == FunctionState::assigned));
    BOOST_TEST(h.router.stats().inconsistencies == 1U);

    h.reports.all.clear();
    h.router.on_host_slot(host_slot(
        mb::VmExited{.vm_id = vm_one, .exit_status = 1, .reason = mb::ExitReason::guest_fault}));
    h.router.on_host_slot(host_slot(
        mb::HostFault{.code = mb::FaultCode::device_lost, .slot = net_slot, .detail = 0}));
    h.router.on_map_applied(vni, 3);
    BOOST_REQUIRE(h.reports.all.size() == 3U);
    BOOST_TEST(std::get<proto::VmExitedReport>(h.reports.all.at(0)).vm_id == vm_one);
    BOOST_TEST(std::get<proto::HostFaultReport>(h.reports.all.at(1)).slot == net_slot);
    BOOST_TEST(std::get<proto::MapApplied>(h.reports.all.at(2)).map_version == 3U);
    BOOST_TEST(h.router.inventory().networks.at(0).map_version == 3U);

    // Garbage from hull is counted, never acted on.
    mb::Slot junk{};
    h.router.on_host_slot(junk);
    BOOST_TEST(h.router.stats().stray_messages == 1U);
}

BOOST_AUTO_TEST_CASE(a_mailbox_write_failure_is_compensated,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.host.fail = true;
    h.send(nic_attach(vm_one, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::internal_error));
    BOOST_TEST((h.state(net_slot, fn_zero) == FunctionState::free));
    BOOST_TEST(!h.router.busy());
}

BOOST_AUTO_TEST_CASE(inventory_lists_every_function,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(nic_attach(vm_one, fn_one));
    const auto inv = h.router.inventory();
    BOOST_TEST(inv.functions.size() == 6U);
    const auto it = std::ranges::find_if(inv.functions, [](const proto::InventoryFunction& f) {
        return f.slot == net_slot && f.function == fn_one;
    });
    BOOST_REQUIRE(it != inv.functions.end());
    BOOST_TEST((it->state == proto::FunctionState::assigned));
    BOOST_TEST(it->owner_vm == vm_one);
    BOOST_TEST((it->type == proto::FunctionType::nic_vf));
    // A complete inventory encodes (the session sets boot_id).
    auto with_boot = inv;
    with_boot.boot_id = 1;
    BOOST_TEST(proto::encode_report({.server_id = server, .report_seq = 1, .body = with_boot})
                   .has_value());
}

// ---- network volumes (block-volume-service task 12) ----------------------------

namespace {

constexpr std::uint64_t net_attachment = 77;
constexpr std::uint64_t other_server = 9;

auto net_config(std::uint64_t epoch, std::uint64_t attached_server = server)
    -> std::vector<std::byte> {
    proto::ReplicaConfig c;
    c.key_id = 1;
    c.server_id = server;
    c.volume_id = vol_two;
    c.epoch = epoch;
    c.lineage_id = 9;
    c.capacity_blocks = 1024;
    c.block_size = proto::block_size_4096;
    c.qos = {.iops = 100, .mib_per_s = 10, .burst_iops = 100, .burst_mib = 10};
    c.lease_ms = 4000;
    proto::ReplicaMember m;
    m.server_id = 5;
    m.endpoint[15] = std::byte{1};
    m.port = 7300;
    m.role = proto::ReplicaRole::primary;
    m.replica_gen = 1;
    c.members = {m};
    c.attachments = {{.attachment_id = net_attachment,
                      .server_id = attached_server,
                      .generation = 1,
                      .mode = proto::AttachMode::rw}};
    auto f = proto::encode_replica_config(c);
    BOOST_REQUIRE(f.has_value());
    return *f;
}

auto net_key(helm::SoftwareSecureElement& se, std::span<const std::byte, 64> key,
             std::uint32_t generation = 1) -> std::vector<std::byte> {
    auto f = helm::seal_volume_key(se.transport_public_key().value(),
                                   {.server_id = server,
                                    .volume_id = vol_two,
                                    .attachment_id = net_attachment,
                                    .generation = generation,
                                    .hpke_enc = {},
                                    .wrapped_key = {}},
                                   key);
    BOOST_REQUIRE(f.has_value());
    return *f;
}

}  // namespace

BOOST_AUTO_TEST_CASE(network_volumes_attach_with_the_controllers_key,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    // Only configs that attach the volume here are kept.
    BOOST_TEST(!h.router.on_replica_config(net_config(1, other_server)));
    const mb::AttachVolume attach{.volume_id = vol_two, .vm_id = vm_one, .device = blk(fn_one)};
    h.send(attach);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_volume));

    BOOST_TEST(h.router.on_replica_config(net_config(2)));
    BOOST_TEST(!h.router.on_replica_config(net_config(1)));  // older
    BOOST_TEST(h.router.network_configs().size() == 1U);
    // Without the attachment's key, helm refuses before hull sees it.
    const auto posted = h.host.posted.size();
    h.send(attach);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_volume));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::free));

    std::array<std::byte, 64> data_key{};
    data_key.fill(std::byte{0x3C});
    BOOST_REQUIRE(h.keys.put_attachment_key(net_key(h.se, data_key)).has_value());
    const auto a = h.send(attach);
    // The config goes to the storage role first, then the attachment.
    BOOST_REQUIRE(h.blk_role.configs.size() == 1U);
    BOOST_TEST((h.blk_role.configs.at(0) == net_config(2)));
    BOOST_REQUIRE(h.blk_role.prepared.size() == 1U);
    BOOST_TEST((h.blk_role.prepared.at(0).config ==
                oar::FunctionConfig{oar::BlkConfig{
                    .volume_id = vol_two, .attachment_id = net_attachment, .generation = 1}}));
    BOOST_TEST(h.blk_role.keys.empty());
    h.answer(a, attach);
    BOOST_REQUIRE(h.blk_role.keys.size() == 1U);
    BOOST_TEST(
        (h.blk_role.key_bytes.at(0) == std::vector<std::byte>(data_key.begin(), data_key.end())));
    BOOST_TEST(h.host_faults().empty());

    // Only the VM that attached can detach; then the key is forgotten.
    mb::DetachVolume detach{.volume_id = vol_two,
                            .vm_id = vm_two,
                            .device = blk(fn_one),
                            .timeout_s = detach_timeout_s,
                            .policy = mb::DetachPolicy::force};
    h.send(detach);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(h.keys.attachment_key(net_attachment).has_value());
    detach.vm_id = vm_one;
    // A forced detach needs the attachment fenced first (Requirement 3.5).
    BOOST_TEST(h.router.on_replica_config(net_config(3, other_server)));
    h.run(detach);
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::releasing));
    BOOST_TEST(!h.keys.attachment_key(net_attachment).has_value());
    // The volume itself is the controller's: no delete through the mailbox.
    h.send(mb::DeleteVolume{.volume_id = vol_two});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_volume));
}

BOOST_AUTO_TEST_CASE(a_network_volume_detached_here_is_forgotten,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    BOOST_REQUIRE(h.router.on_replica_config(net_config(1)));
    std::array<std::byte, 64> data_key{};
    BOOST_REQUIRE(h.keys.put_attachment_key(net_key(h.se, data_key)).has_value());
    const mb::AttachVolume attach{.volume_id = vol_two, .vm_id = vm_one, .device = blk(fn_one)};
    h.run(attach);
    // The controller moves the attachment away (forced detach fences
    // first): the role must still see that config while attached.
    BOOST_TEST(h.router.on_replica_config(net_config(2, other_server)));
    BOOST_TEST(h.router.network_configs().size() == 1U);
    h.run(mb::DestroyVm{.vm_id = vm_one, .persist_volumes = true});
    BOOST_TEST(h.router.network_configs().empty());
    BOOST_TEST(!h.keys.attachment_key(net_attachment).has_value());
}

// ---- cooperative detach (block-volume-service task 13) ----------------------

namespace {

const auto eject_poll = helm::RouterConfig{}.eject_poll_interval;

auto wait_detach(VolumeId volume, VmId vm, std::uint16_t fn) -> mb::DetachVolume {
    return {.volume_id = volume,
            .vm_id = vm,
            .device = blk(fn),
            .timeout_s = detach_timeout_s,
            .policy = mb::DetachPolicy::wait};
}

// A VM with a local volume attached on blk function 0.
auto attached_local(Helm& h) -> void {
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    h.run(mb::AttachVolume{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_zero)});
    h.reports.all.clear();
}

// A VM with the network volume of net_config() attached on blk function 1.
auto attached_network(Helm& h) -> void {
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    BOOST_REQUIRE(h.router.on_replica_config(net_config(1)));
    std::array<std::byte, 64> data_key{};
    BOOST_REQUIRE(h.keys.put_attachment_key(net_key(h.se, data_key)).has_value());
    h.run(mb::AttachVolume{.volume_id = vol_two, .vm_id = vm_one, .device = blk(fn_one)});
    h.reports.all.clear();
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_wait_detach_reaches_hull_only_after_the_guest_lets_go,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_local(h);
    const auto posted = h.host.posted.size();
    const auto detach = wait_detach(vol_one, vm_one, fn_zero);
    const auto s = h.send(detach);
    // The guest was asked; hull was not.
    BOOST_REQUIRE(h.blk_role.ejects.size() == 1U);
    BOOST_TEST((h.blk_role.ejects.at(0) == oar::Eject{.fn = fn_zero, .op = oar::EjectOp::request}));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(h.router.busy());
    BOOST_TEST(h.reports.outcomes().empty());
    BOOST_TEST(h.audit_text().find("eject_requested") != std::string::npos);

    // The mailbox stays held: a later command waits behind it, since hull
    // would refuse the detach's sequence number after a higher one.
    const auto later =
        h.send(mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    BOOST_TEST(h.router.queued() == 1U);

    // Polls ask, no more often than the interval.
    h.router.poll();
    BOOST_TEST(h.blk_role.ejects.size() == 1U);
    h.t += eject_poll;
    h.router.poll();
    BOOST_REQUIRE(h.blk_role.ejects.size() == 2U);
    BOOST_TEST((h.blk_role.ejects.at(1).op == oar::EjectOp::query));
    BOOST_TEST(h.host.posted.size() == posted);

    // Released: the slot goes to hull unmodified, and on its ok the
    // function is released as for any detach.
    h.blk_role.eject_state = oar::EjectState::released;
    h.t += eject_poll;
    h.router.poll();
    BOOST_REQUIRE(h.host.posted.size() == posted + 1);
    BOOST_TEST((h.host.posted.back() == command_slot(s, detach)));
    BOOST_TEST(h.router.stats().detaches_released == 1U);
    h.answer(s, detach);
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::releasing));
    BOOST_TEST((status_of(h.reports.outcomes().at(0)) == mb::Status::ok));
    BOOST_TEST(h.router.ejecting() == 0U);
    // Then the queued command.
    BOOST_REQUIRE(h.host.posted.size() == posted + 2);
    h.answer(later, mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    BOOST_TEST(!h.router.busy());
}

BOOST_AUTO_TEST_CASE(a_guest_that_holds_the_disk_leaves_it_attached_and_busy,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_local(h);
    const auto posted = h.host.posted.size();
    const auto detach = wait_detach(vol_one, vm_one, fn_zero);
    const auto s = h.send(detach);
    h.t += std::chrono::seconds{detach_timeout_s};
    h.router.poll();
    // busy, from helm; hull never saw it, and the disk keeps serving.
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::busy));
    BOOST_TEST(h.reports.last_outcome().in_reply_to == s);
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::assigned));
    BOOST_TEST(h.blk_role.cleaned.empty());
    BOOST_TEST(!h.router.busy());
    BOOST_TEST(h.router.stats().detaches_busy == 1U);
    BOOST_TEST(h.router.ejecting() == 1U);
    BOOST_TEST(h.audit_text().find("detach_busy") != std::string::npos);
    // The request was not withdrawn.
    BOOST_TEST(std::ranges::none_of(
        h.blk_role.ejects, [](const oar::Eject& e) { return e.op == oar::EjectOp::cancel; }));
    // A retry of the same command gets the same answer.
    h.router.on_envelope(envelope(s, detach));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::busy));
    BOOST_TEST(h.host.posted.size() == posted);

    // Other commands pass again.
    h.run(mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    BOOST_TEST(h.host.posted.size() == posted + 1);

    // The guest lets go later; helm keeps looking and sees it.
    h.blk_role.eject_state = oar::EjectState::released;
    const auto asked = h.blk_role.ejects.size();
    h.t += eject_poll;
    h.router.poll();
    BOOST_TEST(h.blk_role.ejects.size() == asked + 1);
    h.t += eject_poll;
    h.router.poll();
    BOOST_TEST(h.blk_role.ejects.size() == asked + 1);  // seen once is enough
    // The controller detaches again: relayed at once.
    const auto again = h.send(detach);
    BOOST_TEST(h.host.posted.size() == posted + 2);
    h.answer(again, detach);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::releasing));
    BOOST_TEST(h.router.ejecting() == 0U);
}

BOOST_AUTO_TEST_CASE(a_forced_detach_replaces_a_busy_one,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_local(h);
    h.send(wait_detach(vol_one, vm_one, fn_zero));
    h.t += std::chrono::seconds{detach_timeout_s};
    h.router.poll();
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::busy));
    auto force = wait_detach(vol_one, vm_one, fn_zero);
    force.policy = mb::DetachPolicy::force;
    const auto posted = h.host.posted.size();
    h.run(force);
    BOOST_TEST(h.host.posted.size() == posted + 1);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::releasing));
    BOOST_TEST(h.router.ejecting() == 0U);
}

namespace {

auto withdraw_of(VolumeId volume, VmId vm, std::uint16_t fn) -> mb::WithdrawDetach {
    return {.volume_id = volume, .vm_id = vm, .device = blk(fn)};
}

auto cancels(const std::vector<oar::Eject>& ejects) -> std::size_t {
    return static_cast<std::size_t>(std::ranges::count_if(
        ejects, [](const oar::Eject& e) { return e.op == oar::EjectOp::cancel; }));
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_busy_detach_can_be_withdrawn,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_local(h);
    h.send(wait_detach(vol_one, vm_one, fn_zero));
    h.t += std::chrono::seconds{detach_timeout_s};
    h.router.poll();
    BOOST_REQUIRE((status_of(h.reports.last_outcome()) == mb::Status::busy));
    const auto posted = h.host.posted.size();

    // helm answers it alone: the role clears the request, hull never sees it.
    const auto withdraw = withdraw_of(vol_one, vm_one, fn_zero);
    const auto s = h.send(withdraw);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST(h.reports.last_outcome().in_reply_to == s);
    BOOST_TEST((h.blk_role.ejects.back() == oar::Eject{.fn = fn_zero, .op = oar::EjectOp::cancel}));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(h.router.ejecting() == 0U);
    BOOST_TEST(h.router.stats().detaches_withdrawn == 1U);
    BOOST_TEST(!h.router.busy());
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::assigned));
    BOOST_TEST(h.audit_text().find("detach_withdrawn") != std::string::npos);

    // helm stops watching the function.
    const auto asked = h.blk_role.ejects.size();
    h.t += eject_poll;
    h.router.poll();
    BOOST_TEST(h.blk_role.ejects.size() == asked);

    // A retry is answered from history, without asking the role again.
    h.router.on_envelope(envelope(s, withdraw));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST(h.blk_role.ejects.size() == asked);

    // With nothing pending the role is still told (it may hold a request
    // helm has forgotten), and the answer is ok; nothing is counted.
    h.send(withdraw);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST(cancels(h.blk_role.ejects) == 2U);
    BOOST_TEST(h.router.stats().detaches_withdrawn == 1U);

    // A later detach asks the guest afresh and runs as any other.
    h.blk_role.eject_state = oar::EjectState::released;
    const auto detach = wait_detach(vol_one, vm_one, fn_zero);
    const auto again = h.send(detach);
    BOOST_TEST(h.host.posted.size() == posted + 1);
    h.answer(again, detach);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::releasing));
}

BOOST_AUTO_TEST_CASE(a_withdraw_must_name_the_attachment,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_local(h);
    h.send(wait_detach(vol_one, vm_one, fn_zero));
    h.t += std::chrono::seconds{detach_timeout_s};
    h.router.poll();
    // Another VM, another function or an unknown volume: refused before
    // the role is asked, and the request stays.
    h.send(withdraw_of(vol_one, vm_two, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    h.send(withdraw_of(vol_one, vm_one, fn_one));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    h.send(withdraw_of(vol_two, vm_one, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_volume));
    BOOST_TEST(cancels(h.blk_role.ejects) == 0U);
    BOOST_TEST(h.router.ejecting() == 1U);

    // A role that cannot cancel fails it; helm keeps watching.
    h.blk_role.eject_error = LinkError{.code = LinkErrc::timed_out};
    h.send(withdraw_of(vol_one, vm_one, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::timed_out));
    BOOST_TEST(h.router.ejecting() == 1U);
    BOOST_TEST(h.router.stats().detaches_withdrawn == 0U);
}

BOOST_AUTO_TEST_CASE(a_withdraw_waits_behind_a_held_detach,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_local(h);
    h.send(wait_detach(vol_one, vm_one, fn_zero));
    // The detach holds the mailbox; the withdraw queues behind it and
    // runs once the detach has gone busy.
    h.send(withdraw_of(vol_one, vm_one, fn_zero));
    BOOST_TEST(h.router.queued() == 1U);
    BOOST_TEST(cancels(h.blk_role.ejects) == 0U);
    h.t += std::chrono::seconds{detach_timeout_s};
    h.router.poll();
    BOOST_TEST(h.router.queued() == 0U);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST(cancels(h.blk_role.ejects) == 1U);
    BOOST_TEST(h.router.ejecting() == 0U);
}

BOOST_AUTO_TEST_CASE(a_withdrawn_network_detach_reports_the_attachment_attached,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_network(h);
    h.send(wait_detach(vol_two, vm_one, fn_one));
    h.t += std::chrono::seconds{detach_timeout_s};
    h.router.poll();
    h.send(withdraw_of(vol_two, vm_one, fn_one));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.reports.attachment_states() ==
                std::vector{proto::AttachmentState::eject_requested, proto::AttachmentState::busy,
                            proto::AttachmentState::attached}));
    // Still attached here, with its key: a forced detach needs fencing yet.
    BOOST_TEST(h.keys.attachment_key(net_attachment).has_value());
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::assigned));
}

BOOST_AUTO_TEST_CASE(a_released_function_detaches_without_waiting,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_local(h);
    h.blk_role.eject_state = oar::EjectState::released;
    const auto posted = h.host.posted.size();
    const auto detach = wait_detach(vol_one, vm_one, fn_zero);
    const auto s = h.send(detach);
    BOOST_TEST(h.host.posted.size() == posted + 1);
    BOOST_TEST(h.blk_role.ejects.size() == 1U);
    h.answer(s, detach);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
}

BOOST_AUTO_TEST_CASE(a_role_that_cannot_eject_fails_the_detach,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_local(h);
    h.blk_role.eject_error =
        LinkError{.code = LinkErrc::refused, .status = oar::Status::unsupported};
    const auto posted = h.host.posted.size();
    h.send(wait_detach(vol_one, vm_one, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unsupported));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(!h.router.busy());
    BOOST_TEST(h.router.ejecting() == 0U);
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::assigned));

    // A detach that does not belong to the VM is refused before the guest
    // is asked.
    h.blk_role.eject_error.reset();
    h.send(wait_detach(vol_one, vm_two, fn_zero));
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(h.blk_role.ejects.size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_network_volume_reports_its_attachment_through_the_detach,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_network(h);
    const auto detach = wait_detach(vol_two, vm_one, fn_one);
    h.send(detach);
    h.t += std::chrono::seconds{detach_timeout_s};
    h.router.poll();
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::busy));
    BOOST_TEST(
        (h.reports.attachment_states() ==
         std::vector{proto::AttachmentState::eject_requested, proto::AttachmentState::busy}));
    const auto it = std::ranges::find_if(h.reports.all, [](const proto::ReportBody& b) {
        return std::holds_alternative<proto::AttachmentStatus>(b);
    });
    BOOST_REQUIRE(it != h.reports.all.end());
    const auto& a = std::get<proto::AttachmentStatus>(*it);
    BOOST_TEST(a.attachment_id == net_attachment);
    BOOST_TEST(a.volume_id == vol_two);
    BOOST_TEST(a.generation == 1U);
    BOOST_TEST(a.slot == blk_slot);
    // Every report the router makes must encode.
    BOOST_TEST(proto::encode_report({.server_id = server, .report_seq = 1, .body = a}).has_value());

    // A later release is reported, so the controller can detach again.
    h.blk_role.eject_state = oar::EjectState::released;
    h.t += eject_poll;
    h.router.poll();
    BOOST_TEST((h.reports.attachment_states().back() == proto::AttachmentState::released));
    h.run(detach);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST(!h.keys.attachment_key(net_attachment).has_value());
}

BOOST_AUTO_TEST_CASE(a_forced_network_detach_needs_the_attachment_fenced,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    attached_network(h);
    auto force = wait_detach(vol_two, vm_one, fn_one);
    force.policy = mb::DetachPolicy::force;
    const auto posted = h.host.posted.size();
    // The config still lists the attachment's generation: its requests
    // could still reach the volume (Requirement 3.5).
    h.send(force);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    force.policy = mb::DetachPolicy::destroy_vm;
    h.send(force);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(h.keys.attachment_key(net_attachment).has_value());

    // The controller fences (a config without it), then forces.
    BOOST_TEST(h.router.on_replica_config(net_config(2, other_server)));
    force.policy = mb::DetachPolicy::force;
    h.run(force);
    BOOST_TEST(h.host.posted.size() == posted + 1);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((h.state(blk_slot, fn_one) == FunctionState::releasing));
    BOOST_TEST(!h.keys.attachment_key(net_attachment).has_value());
    BOOST_TEST(h.router.network_configs().empty());
}

// ---- local <-> network conversion (block-volume-service task 23.2) ----------

namespace {

constexpr VolumeId vol_image = 203;
constexpr std::uint64_t total_bytes = std::uint64_t{size_gib} << 30U;
const auto conversion_poll = helm::RouterConfig{}.conversion_poll_interval;

auto convert(mb::ConvertDirection direction = mb::ConvertDirection::to_network)
    -> mb::ConvertVolume {
    return {.local_volume_id = vol_one,
            .owner_vm = vm_one,
            .network_volume_id = vol_two,
            .direction = direction,
            .mib_per_s = 50};
}

auto copy_answer(oar::CopyVolumeState state, std::uint64_t done,
                 oar::CopyVolumeFailure failure = oar::CopyVolumeFailure::none)
    -> std::expected<oar::CopyAnswer, LinkError> {
    return oar::CopyAnswer{.state = state,
                           .failure = failure,
                           .total_bytes = total_bytes,
                           .done_bytes = done,
                           .written_bytes = done / 2};
}

// A VM with a detached local volume (vol_one), and the network volume of
// net_config() configured with a utility attachment here and its key.
auto conversion_ready(Helm& h, std::span<const std::byte, 64> data_key) -> void {
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    BOOST_REQUIRE(h.router.on_replica_config(net_config(1)));
    BOOST_REQUIRE(h.keys.put_attachment_key(net_key(h.se, data_key)).has_value());
    h.reports.all.clear();
}

auto conversions(const FakeReports& r) -> std::vector<proto::ConversionProgress> {
    std::vector<proto::ConversionProgress> out;
    for (const auto& b : r.all) {
        if (const auto* c = std::get_if<proto::ConversionProgress>(&b)) {
            out.push_back(*c);
        }
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(converts_a_local_volume_to_network_storage,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    std::array<std::byte, 64> data_key{};
    data_key.fill(std::byte{0x4D});
    conversion_ready(h, data_key);

    const auto s = h.send(convert());
    // Prepare hands the role the network volume's config; nothing is
    // copied, and no key leaves the KeyStore, until hull checks the
    // signature.
    BOOST_REQUIRE(h.blk_role.configs.size() == 1U);
    BOOST_TEST((h.blk_role.configs.at(0) == net_config(1)));
    BOOST_TEST(h.blk_role.copies.empty());
    BOOST_TEST(h.router.busy());

    h.blk_role.copy_answers = {copy_answer(oar::CopyVolumeState::copying, 0)};
    h.answer(s, convert());
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_REQUIRE(h.blk_role.copies.size() == 1U);
    const auto& start = h.blk_role.copies.at(0);
    BOOST_TEST((start.op == oar::CopyOp::start));
    BOOST_TEST((start.direction == oar::CopyDirection::to_network));
    BOOST_TEST(start.mib_per_s == 50U);
    BOOST_TEST(start.local == vol_one);
    BOOST_TEST(start.network == vol_two);
    BOOST_TEST(start.attachment == net_attachment);
    BOOST_TEST(start.generation == 1U);
    BOOST_REQUIRE(h.blk_role.copy_keys.size() == 1U);
    auto local_key = h.keys.unwrap_volume_key(vol_one, vm_one);
    BOOST_REQUIRE(local_key.has_value());
    BOOST_TEST((h.blk_role.copy_keys.at(0).first == helm::ScopedKeyTestAccess::bytes(*local_key)));
    BOOST_TEST((h.blk_role.copy_keys.at(0).second ==
                std::vector<std::byte>(data_key.begin(), data_key.end())));
    BOOST_TEST(h.router.converting() == 1U);
    auto progress = conversions(h.reports);
    BOOST_REQUIRE(progress.size() == 1U);
    BOOST_TEST(progress.at(0).local_volume_id == vol_one);
    BOOST_TEST(progress.at(0).network_volume_id == vol_two);
    BOOST_TEST((progress.at(0).state == proto::ConversionState::copying));
    BOOST_TEST((progress.at(0).direction == proto::ConversionDirection::to_network));
    BOOST_TEST(progress.at(0).slot == blk_slot);
    BOOST_TEST(h.audit_text().find("ev=conversion_started seq=" + std::to_string(s)) !=
               std::string::npos);

    // Neither volume can be deleted, attached, rewrapped or converted again
    // while the copy runs.
    const auto posted = h.host.posted.size();
    for (const mb::Body& body :
         {mb::Body{mb::DeleteVolume{.volume_id = vol_one}},
          mb::Body{mb::AttachVolume{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_zero)}},
          mb::Body{mb::AttachVolume{.volume_id = vol_two, .vm_id = vm_one, .device = blk(fn_zero)}},
          mb::Body{mb::RewrapVolume{.volume_id = vol_one, .from_vm = vm_one, .to_vm = vm_two}},
          mb::Body{convert()}}) {
        h.send(body);
        BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    }
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST((h.state(blk_slot, fn_zero) == FunctionState::free));
    // A config that moves the attachment away keeps the volume while it
    // converts: the role must see it (the copy then fails there).
    BOOST_TEST(h.router.on_replica_config(net_config(2, other_server)));
    BOOST_TEST(h.router.network_configs().size() == 1U);
    BOOST_TEST(h.router.on_replica_config(net_config(3)));

    // Queried every interval, and reported.
    h.reports.all.clear();
    h.blk_role.copy_answers = {copy_answer(oar::CopyVolumeState::copying, total_bytes / 2)};
    h.t += conversion_poll / 2;
    h.router.poll();
    BOOST_TEST(conversions(h.reports).empty());
    h.t += conversion_poll;
    h.router.poll();
    progress = conversions(h.reports);
    BOOST_REQUIRE(progress.size() == 1U);
    BOOST_TEST(progress.at(0).total_bytes == total_bytes);
    BOOST_TEST(progress.at(0).done_bytes == total_bytes / 2);
    BOOST_TEST(progress.at(0).written_bytes == total_bytes / 4);
    BOOST_TEST((h.blk_role.copies.back().op == oar::CopyOp::query));

    // Completed: reported, released on the role, the key forgotten.
    h.blk_role.copy_answers = {copy_answer(oar::CopyVolumeState::completed, total_bytes)};
    h.t += conversion_poll;
    h.router.poll();
    progress = conversions(h.reports);
    BOOST_REQUIRE(progress.size() == 2U);
    BOOST_TEST((progress.at(1).state == proto::ConversionState::completed));
    BOOST_TEST((progress.at(1).failure == proto::ConversionFailure::none));
    BOOST_TEST(progress.at(1).done_bytes == total_bytes);
    BOOST_TEST((h.blk_role.copies.back().op == oar::CopyOp::release));
    BOOST_TEST(h.router.converting() == 0U);
    BOOST_TEST(!h.keys.attachment_key(net_attachment).has_value());
    BOOST_TEST(h.router.stats().conversions_completed == 1U);
    BOOST_TEST(h.audit_text().find("ev=conversion_completed") != std::string::npos);
    BOOST_TEST(helm::verify_audit_log(h.audit_text()).has_value());
    // Nothing more is asked of the role, and the local volume is free again.
    const auto asked = h.blk_role.copies.size();
    h.t += conversion_poll * 3;
    h.router.poll();
    BOOST_TEST(h.blk_role.copies.size() == asked);
    h.run(mb::DeleteVolume{.volume_id = vol_one});
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
}

BOOST_AUTO_TEST_CASE(converts_a_network_volume_back_to_local_storage,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    std::array<std::byte, 64> data_key{};
    conversion_ready(h, data_key);
    h.run(convert(mb::ConvertDirection::to_local));
    BOOST_REQUIRE(!h.blk_role.copies.empty());
    BOOST_TEST((h.blk_role.copies.at(0).direction == oar::CopyDirection::to_local));
    const auto progress = conversions(h.reports);
    BOOST_REQUIRE(!progress.empty());
    BOOST_TEST((progress.at(0).direction == proto::ConversionDirection::to_local));
}

BOOST_AUTO_TEST_CASE(conversion_refuses_what_helm_cannot_copy,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.run(mb::CreateVm{.vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib});
    h.run(mb::CreateVm{.vm_id = vm_two, .vcpus = vcpus, .memory_mib = memory_mib});
    const auto refused = [&](const mb::ConvertVolume& c, mb::Status want) {
        const auto posted = h.host.posted.size();
        h.send(c);
        BOOST_TEST((status_of(h.reports.last_outcome()) == want));
        BOOST_TEST(h.host.posted.size() == posted);
    };
    refused(convert(), mb::Status::unknown_volume);  // no local volume
    h.run(mb::CreateVolume{.volume_id = vol_one, .owner_vm = vm_one, .size_gib = size_gib});
    refused(convert(), mb::Status::unknown_volume);  // no network volume
    BOOST_REQUIRE(h.router.on_replica_config(net_config(1)));
    refused(convert(), mb::Status::unknown_volume);  // no attachment key
    std::array<std::byte, 64> data_key{};
    BOOST_REQUIRE(h.keys.put_attachment_key(net_key(h.se, data_key)).has_value());

    auto other_owner = convert();
    other_owner.owner_vm = vm_two;
    refused(other_owner, mb::Status::conflict);
    h.run(image_volume(vol_image, vm_one));
    auto image = convert();
    image.local_volume_id = vol_image;
    refused(image, mb::Status::unsupported);
    // A key for another generation than the config's attachment.
    BOOST_REQUIRE(h.keys.put_attachment_key(net_key(h.se, data_key, 2)).has_value());
    refused(convert(), mb::Status::unknown_volume);
    // An attached local volume is in use.
    h.run(mb::AttachVolume{.volume_id = vol_one, .vm_id = vm_one, .device = blk(fn_zero)});
    refused(convert(), mb::Status::conflict);
    BOOST_TEST(h.blk_role.copies.empty());
    BOOST_TEST(h.router.converting() == 0U);
}

BOOST_AUTO_TEST_CASE(a_conversion_that_fails_or_is_lost_is_reported,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    std::array<std::byte, 64> data_key{};
    conversion_ready(h, data_key);
    const auto last = [&] {
        const auto p = conversions(h.reports);
        BOOST_REQUIRE(!p.empty());
        return p.back();
    };
    const auto rearm = [&] {
        BOOST_REQUIRE(h.keys.put_attachment_key(net_key(h.se, data_key)).has_value());
        h.blk_role.copy_answers.clear();
    };

    // A copy that does not start: the command is still hull's ok.
    h.blk_role.copy_answers.clear();
    h.blk_role.copy_answers.emplace_back(
        std::unexpected(LinkError{.code = LinkErrc::refused, .status = oar::Status::failed}));
    h.run(convert());
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::ok));
    BOOST_TEST((last().state == proto::ConversionState::failed));
    BOOST_TEST((last().failure == proto::ConversionFailure::start));
    BOOST_TEST(h.router.converting() == 0U);
    BOOST_TEST(!h.keys.attachment_key(net_attachment).has_value());
    BOOST_TEST(h.audit_text().find("ev=conversion_failed") != std::string::npos);

    // The role fails it: its reason is reported.
    rearm();
    h.run(convert());
    BOOST_TEST(h.router.converting() == 1U);
    h.blk_role.copy_answers = {copy_answer(oar::CopyVolumeState::failed, total_bytes / 8,
                                           oar::CopyVolumeFailure::target_io)};
    h.t += conversion_poll;
    h.router.poll();
    BOOST_TEST((last().state == proto::ConversionState::failed));
    BOOST_TEST((last().failure == proto::ConversionFailure::target_io));
    BOOST_TEST(last().done_bytes == total_bytes / 8);
    BOOST_TEST((h.blk_role.copies.back().op == oar::CopyOp::release));
    BOOST_TEST(h.router.converting() == 0U);

    // The role no longer knows the copy (it restarted): lost.
    rearm();
    h.run(convert());
    h.blk_role.copy_answers = {copy_answer(oar::CopyVolumeState::none, 0)};
    h.t += conversion_poll;
    h.router.poll();
    BOOST_TEST((last().failure == proto::ConversionFailure::lost));
    BOOST_TEST(h.router.converting() == 0U);

    // The role cannot be asked: lost after max_conversion_query_failures.
    rearm();
    h.run(convert());
    h.reports.all.clear();
    h.blk_role.copy_answers.clear();
    h.blk_role.copy_answers.emplace_back(std::unexpected(LinkError{.code = LinkErrc::timed_out}));
    const auto tries = helm::RouterConfig{}.max_conversion_query_failures;
    for (unsigned i = 1; i < tries; ++i) {
        h.t += conversion_poll;
        h.router.poll();
        BOOST_TEST(h.router.converting() == 1U);
    }
    BOOST_TEST(conversions(h.reports).empty());
    h.t += conversion_poll;
    h.router.poll();
    BOOST_TEST((last().failure == proto::ConversionFailure::lost));
    BOOST_TEST(h.router.converting() == 0U);
    BOOST_TEST(h.router.stats().conversions_failed == 4U);
    // Every report it sent is one the controller accepts.
    for (const auto& b : h.reports.all) {
        BOOST_TEST(
            proto::encode_report({.server_id = server, .report_seq = 1, .body = b}).has_value());
    }
}

// ---- standing starts (.kiro/specs/cold-start/ Requirement 4.4-4.7) ----------

namespace {

constexpr VmId vm_three = 103;
constexpr std::uint64_t standing_generation = 5;
constexpr auto ready_timeout = std::chrono::seconds{120};

auto standing_command(const mb::Body& body) -> proto::StandingCommand {
    return {.type = static_cast<proto::StandingCommandType>(mb::type_of(body)),
            .body = mb::encode_body(body)};
}

auto create(VmId vm) -> mb::CreateVm {
    return {.vm_id = vm, .vcpus = vcpus, .memory_mib = memory_mib};
}

// A standing set whose first instance has a NIC and whose second does not.
// The router never checks the signature (hull does), so it is a filler.
struct StandingFixture {
    proto::StandingSet set;
    std::vector<std::byte> frame;

    explicit StandingFixture(std::vector<proto::StandingInstance> instances) {
        set = {.server_id = server,
               .key_id = key_id,
               .generation = standing_generation,
               .time_floor = 0,
               .instances = std::move(instances),
               .signature = {}};
        set.signature.fill(std::byte{sig_fill});
        auto f = proto::encode_standing_set(set);
        BOOST_REQUIRE(f);
        frame = *f;
    }
};

auto standing_instance(VmId vm, std::vector<mb::Body> bodies) -> proto::StandingInstance {
    proto::StandingInstance in;
    in.vm_id = vm;
    in.manifest_digest.fill(std::byte{0xAB});
    for (const auto& b : bodies) {
        in.commands.push_back(standing_command(b));
    }
    return in;
}

auto two_instances() -> StandingFixture {
    return StandingFixture{
        {standing_instance(vm_one, {create(vm_one), nic_attach(vm_one, fn_zero)}),
         standing_instance(vm_two, {create(vm_two)})}};
}

// The newest slot helm posted, decoded.
auto last_posted(const Helm& h) -> std::pair<mb::Header, mb::Body> {
    BOOST_REQUIRE(!h.host.posted.empty());
    const auto msg = mb::decode(h.host.posted.back());
    BOOST_REQUIRE(msg);
    const auto body = mb::decode_body(*msg);
    BOOST_REQUIRE(body);
    return {msg->header, *body};
}

auto hull_is_up(Helm& h) -> void {
    h.router.on_host_slot(host_slot(
        mb::HostFault{.code = mb::FaultCode::agent_restarted, .slot = mb::no_slot, .detail = 0}));
}

// Answers every STANDING_CHUNK ok until something else is posted; returns
// the set as hull received it.
auto take_chunks(Helm& h) -> std::vector<std::byte> {
    std::vector<std::byte> got;
    for (;;) {
        const auto [header, body] = last_posted(h);
        const auto* chunk = std::get_if<mb::StandingChunk>(&body);
        if (chunk == nullptr) {
            return got;
        }
        BOOST_TEST(header.key_id == mb::no_key_id);  // helm's own: unsigned
        BOOST_TEST(header.server_id == server);
        BOOST_TEST(chunk->offset == got.size());
        got.insert(got.end(), chunk->chunk_bytes().begin(), chunk->chunk_bytes().end());
        h.router.on_host_slot(response(header.seq, mb::Type::standing_chunk, mb::Status::ok));
    }
}

// Answers the STANDING_START in flight; returns its index.
auto answer_start(Helm& h, mb::Status status) -> std::uint16_t {
    const auto [header, body] = last_posted(h);
    const auto start = std::get<mb::StandingStart>(body);
    BOOST_TEST(start.generation == standing_generation);
    h.router.on_host_slot(response(header.seq, mb::Type::standing_start, status));
    return start.index;
}

struct Round {
    std::vector<helm::StandingAttempt> results;
    int calls{0};
    auto callback() -> helm::StandingRoundDone {
        return [this](const std::vector<helm::StandingAttempt>& r) {
            results = r;
            ++calls;
        };
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(standing_starts_go_before_any_envelope,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const auto standing = two_instances();
    Round round;
    h.router.expect_standing(standing.frame, standing.set, round.callback());
    BOOST_TEST(h.router.standing());

    // The controller is quick, but its command waits.
    const auto live = h.send(create(vm_three));
    BOOST_TEST(h.host.posted.empty());  // hull is not up yet either

    hull_is_up(h);
    BOOST_TEST((take_chunks(h) == standing.frame));
    // The first instance was prepared like a live command: its VM key and
    // its NIC, reserved and prepared on the network role.
    BOOST_TEST(h.keys.find_vm_key(vm_one).has_value());
    BOOST_REQUIRE(h.net_role.prepared.size() == 1U);
    BOOST_TEST(h.net_role.prepared[0].vm_id == vm_one);
    BOOST_TEST(answer_start(h, mb::Status::ok) == 0U);
    BOOST_TEST((h.state(net_slot, fn_zero) == FunctionState::assigned));
    BOOST_TEST(round.calls == 0);
    BOOST_TEST(answer_start(h, mb::Status::ok) == 1U);

    BOOST_REQUIRE(round.calls == 1);
    BOOST_TEST((round.results == std::vector<helm::StandingAttempt>{
                                     {.vm_id = vm_one, .status = mb::Status::ok, .attempts = 1},
                                     {.vm_id = vm_two, .status = mb::Status::ok, .attempts = 1}}));
    BOOST_TEST(h.router.stats().standing_started == 2U);
    BOOST_TEST(h.router.inventory().vms.size() == 2U);
    // Standing starts report no command outcome; the held command goes now.
    BOOST_TEST(h.reports.outcomes().empty());
    BOOST_TEST((h.host.posted.back() == command_slot(live, create(vm_three))));
    BOOST_TEST(!h.router.standing());
    const auto text = h.audit_text();
    BOOST_TEST(text.find("ev=command_relayed seq=") != std::string::npos);
    BOOST_TEST(text.find("cmd=0x51 vm=101") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(a_failed_standing_start_is_undone_and_retried,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const StandingFixture standing{
        {standing_instance(vm_one, {create(vm_one), nic_attach(vm_one, fn_zero)})}};
    Round round;
    h.router.expect_standing(standing.frame, standing.set, round.callback());
    hull_is_up(h);
    (void)take_chunks(h);
    BOOST_TEST(answer_start(h, mb::Status::unknown_device) == 0U);
    // Undone: the VM key is gone and the NIC is cleaned for the pool.
    BOOST_TEST(!h.keys.find_vm_key(vm_one).has_value());
    BOOST_TEST((h.state(net_slot, fn_zero) != FunctionState::assigned));
    BOOST_REQUIRE(round.calls == 1);
    BOOST_TEST((round.results.at(0).status == mb::Status::unknown_device));
    BOOST_TEST(round.results.at(0).attempts == 1U);
    BOOST_TEST(h.router.standing());  // retries pending

    // Retried after 1 s, without uploading the set again.
    const auto posted = h.host.posted.size();
    h.t += std::chrono::milliseconds{999};
    h.router.poll();
    BOOST_TEST(h.host.posted.size() == posted);
    h.t += std::chrono::milliseconds{1};
    h.router.poll();
    BOOST_REQUIRE(h.host.posted.size() == posted + 1);
    BOOST_TEST(std::holds_alternative<mb::StandingStart>(last_posted(h).second));
    (void)answer_start(h, mb::Status::conflict);

    // The next waits 2 s; an envelope meanwhile ends standing starts.
    h.t += std::chrono::seconds{1};
    h.router.poll();
    BOOST_TEST(h.host.posted.size() == posted + 1);
    const auto live = h.send(create(vm_three));
    BOOST_TEST((h.host.posted.back() == command_slot(live, create(vm_three))));
    BOOST_TEST(!h.router.standing());
    BOOST_TEST(h.router.stats().standing_failed == 2U);
    BOOST_TEST(h.router.stats().standing_abandoned == 1U);
    BOOST_TEST(round.calls == 1);  // the round is reported once
}

BOOST_AUTO_TEST_CASE(standing_retries_back_off_to_the_cap,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const StandingFixture standing{{standing_instance(vm_two, {create(vm_two)})}};
    Round round;
    h.router.expect_standing(standing.frame, standing.set, round.callback());
    hull_is_up(h);
    (void)take_chunks(h);
    (void)answer_start(h, mb::Status::internal_error);
    // 1, 2, 4, 8, 16, 30, 30 s.
    for (const int wait_s : {1, 2, 4, 8, 16, 30, 30}) {
        const auto posted = h.host.posted.size();
        h.t += std::chrono::seconds{wait_s} - std::chrono::milliseconds{1};
        h.router.poll();
        BOOST_TEST(h.host.posted.size() == posted);
        h.t += std::chrono::milliseconds{1};
        h.router.poll();
        BOOST_REQUIRE(h.host.posted.size() == posted + 1);
        (void)answer_start(h, mb::Status::internal_error);
    }
    // Success ends it.
    h.t += std::chrono::seconds{30};
    h.router.poll();
    (void)answer_start(h, mb::Status::ok);
    BOOST_TEST(!h.router.standing());
    BOOST_TEST(h.router.inventory().vms.size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_prepare_that_fails_never_reaches_hull,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    // A NIC on a slot helm does not have, then an instance that is fine.
    const mb::AttachDevice missing{
        .vm_id = vm_one,
        .device = {.slot = 9, .type = mb::DeviceType::nic_vf, .function = 0},
        .vni = vni,
        .nic_id = nic_id,
        .mac = test_nic_config().mac};
    const StandingFixture standing{{standing_instance(vm_one, {create(vm_one), missing}),
                                    standing_instance(vm_two, {create(vm_two)})}};
    Round round;
    h.router.expect_standing(standing.frame, standing.set, round.callback());
    hull_is_up(h);
    (void)take_chunks(h);
    // The first never went: its VM key was undone. The second is in flight.
    BOOST_TEST(!h.keys.find_vm_key(vm_one).has_value());
    BOOST_TEST(answer_start(h, mb::Status::ok) == 1U);
    BOOST_REQUIRE(round.calls == 1);
    BOOST_TEST((round.results.at(0).status == mb::Status::unknown_device));
    BOOST_TEST((round.results.at(1).status == mb::Status::ok));
}

BOOST_AUTO_TEST_CASE(a_refused_set_ends_the_round,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const auto standing = two_instances();
    Round round;
    h.router.expect_standing(standing.frame, standing.set, round.callback());
    const auto live = h.send(create(vm_three));
    hull_is_up(h);
    const auto [header, body] = last_posted(h);
    BOOST_REQUIRE(std::holds_alternative<mb::StandingChunk>(body));
    h.router.on_host_slot(
        response(header.seq, mb::Type::standing_chunk, mb::Status::bad_signature));
    BOOST_REQUIRE(round.calls == 1);
    for (const auto& r : round.results) {
        BOOST_TEST((r.status == mb::Status::bad_signature));
        BOOST_TEST(r.attempts == 0U);
    }
    BOOST_TEST(!h.router.standing());
    BOOST_TEST((h.host.posted.back() == command_slot(live, create(vm_three))));
}

BOOST_AUTO_TEST_CASE(hull_that_never_comes_up_releases_envelopes,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const auto standing = two_instances();
    Round round;
    h.router.expect_standing(standing.frame, standing.set, round.callback());
    const auto live = h.send(create(vm_three));
    h.t += ready_timeout - std::chrono::milliseconds{1};
    h.router.poll();
    BOOST_TEST(h.host.posted.empty());
    h.t += std::chrono::milliseconds{1};
    h.router.poll();
    BOOST_REQUIRE(round.calls == 1);
    BOOST_TEST((round.results.at(0).status == mb::Status::timed_out));
    BOOST_TEST((h.host.posted.back() == command_slot(live, create(vm_three))));
    // A late hull changes nothing.
    hull_is_up(h);
    BOOST_TEST(h.host.posted.size() == 1U);
}

BOOST_AUTO_TEST_CASE(a_standing_start_that_times_out_is_not_retried,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const StandingFixture standing{
        {standing_instance(vm_one, {create(vm_one), nic_attach(vm_one, fn_zero)})}};
    Round round;
    h.router.expect_standing(standing.frame, standing.set, round.callback());
    hull_is_up(h);
    (void)take_chunks(h);
    const auto posted = h.host.posted.size();
    h.t += command_timeout;
    h.router.poll();
    BOOST_REQUIRE(round.calls == 1);
    BOOST_TEST((round.results.at(0).status == mb::Status::timed_out));
    // hull may have started it: what was reserved stays, and it is never sent twice.
    BOOST_TEST(h.keys.find_vm_key(vm_one).has_value());
    BOOST_TEST((h.state(net_slot, fn_zero) == FunctionState::assigned));
    h.t += std::chrono::minutes{5};
    h.router.poll();
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(!h.router.standing());
}

// ---- cell keys (kythira fleet-cells task 3c) ---------------------------------

namespace {

auto key_frame(std::size_t size, std::uint8_t fill) -> std::vector<std::byte> {
    std::vector<std::byte> f(size, std::byte{fill});
    f.front() = std::byte{static_cast<std::uint8_t>(size & 0xFFU)};
    return f;
}

// Answers each CELL_KEY_CHUNK helm posts with `status` (ok for all but a
// frame's last chunk) until it posts something else or nothing more;
// returns the frames hull was given whole.
auto take_cell_keys(Helm& h, mb::Status status = mb::Status::ok)
    -> std::vector<std::vector<std::byte>> {
    std::vector<std::vector<std::byte>> frames;
    std::vector<std::byte> current;
    std::size_t seen = 0;
    while (h.host.posted.size() > seen) {
        seen = h.host.posted.size();
        const auto [header, body] = last_posted(h);
        const auto* chunk = std::get_if<mb::CellKeyChunk>(&body);
        if (chunk == nullptr) {
            break;
        }
        BOOST_TEST(header.key_id == mb::no_key_id);  // helm's own: unsigned
        BOOST_TEST(chunk->offset == current.size());
        current.insert(current.end(), chunk->chunk_bytes().begin(), chunk->chunk_bytes().end());
        const bool last = chunk->offset + chunk->len == chunk->total;
        if (last) {
            frames.push_back(std::exchange(current, {}));
        }
        h.router.on_host_slot(
            response(header.seq, mb::Type::cell_key_chunk, last ? status : mb::Status::ok));
    }
    return frames;
}

}  // namespace

BOOST_AUTO_TEST_CASE(cell_keys_go_to_hull_first_and_again_after_a_restart,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const auto list = key_frame(400, 0xA1);  // three chunks
    const auto cert = key_frame(140, 0xC1);
    h.router.set_cell_keys({list, cert});
    const auto live = h.send(create(vm_three));  // waits behind them
    BOOST_TEST((take_cell_keys(h) == std::vector<std::vector<std::byte>>{list, cert}));
    BOOST_TEST((h.host.posted.back() == command_slot(live, create(vm_three))));
    h.answer(live, create(vm_three));
    BOOST_TEST(h.router.stats().cell_keys_installed == 2U);

    // The same set again sends nothing; a rotated certificate goes alone.
    const auto posted = h.host.posted.size();
    h.router.set_cell_keys({list, cert});
    BOOST_TEST(h.host.posted.size() == posted);
    const auto rotated = key_frame(140, 0xC2);
    h.router.set_cell_keys({list, rotated});
    BOOST_TEST((take_cell_keys(h) == std::vector<std::vector<std::byte>>{rotated}));

    // A new agent holds nothing: everything again, the list first, and a
    // transfer cut short by the restart starts over.
    const auto cert_b = key_frame(150, 0xB1);
    h.router.set_cell_keys({list, rotated, cert_b});
    BOOST_REQUIRE(std::holds_alternative<mb::CellKeyChunk>(last_posted(h).second));
    hull_is_up(h);
    h.t += command_timeout;  // the cut-short chunk is never answered
    h.router.poll();
    BOOST_TEST((take_cell_keys(h) == std::vector<std::vector<std::byte>>{list, rotated, cert_b}));
    BOOST_TEST(h.router.stats().cell_keys_installed == 6U);
    BOOST_TEST(h.router.stats().agent_restarts == 1U);
}

BOOST_AUTO_TEST_CASE(a_refused_cell_key_is_dropped_until_the_set_changes,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const auto bad = key_frame(140, 0xEE);
    const auto good = key_frame(140, 0xC1);
    h.router.set_cell_keys({bad});
    BOOST_TEST(take_cell_keys(h, mb::Status::conflict).size() == 1U);
    BOOST_TEST(h.router.stats().cell_keys_refused == 1U);
    // Not retried on its own; a changed set sends what hull lacks, the
    // refused frame included.
    const auto posted = h.host.posted.size();
    h.router.poll();
    BOOST_TEST(h.host.posted.size() == posted);
    h.router.set_cell_keys({bad, good});
    BOOST_TEST((take_cell_keys(h) == std::vector<std::vector<std::byte>>{bad, good}));

    // One hull never answers is dropped at the command timeout, and the
    // next one goes.
    const auto slow = key_frame(140, 0x51);
    const auto next = key_frame(140, 0x52);
    h.router.set_cell_keys({good, slow, next});
    BOOST_TEST(
        (std::get<mb::CellKeyChunk>(last_posted(h).second).chunk_bytes()[1] == std::byte{0x51}));
    h.t += command_timeout;
    h.router.poll();
    BOOST_TEST((take_cell_keys(h) == std::vector<std::vector<std::byte>>{next}));
    BOOST_TEST(h.router.stats().cell_keys_refused == 2U);

    // A mailbox helm cannot post to drops the frame too.
    h.host.fail = true;
    h.router.set_cell_keys({good, next, key_frame(140, 0x53)});
    BOOST_TEST(h.router.stats().cell_keys_refused == 3U);
}

BOOST_AUTO_TEST_CASE(an_empty_standing_set_holds_nothing,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const StandingFixture standing{{}};
    Round round;
    h.router.expect_standing(standing.frame, standing.set, round.callback());
    BOOST_TEST(!h.router.standing());
    const auto live = h.send(create(vm_three));
    BOOST_TEST((h.host.posted.back() == command_slot(live, create(vm_three))));
    BOOST_TEST(round.calls == 0);
}

// ---- a helm restarted in place (bluefield2-control-card task 12) -----------

namespace {

constexpr std::uint8_t restarted_slot = 6;

// hull's answer to the census helm posted last: `vms` as one page.
auto answer_census(Helm& h, std::vector<mb::CensusVm> vms, bool more = false) -> void {
    const auto [header, body] = last_posted(h);
    BOOST_REQUIRE(std::holds_alternative<mb::VmCensus>(body));
    BOOST_TEST(header.key_id == mb::no_key_id);  // helm's own question: unsigned
    const auto payload = mb::encode_vm_census_page({.vms = std::move(vms), .more = more});
    mb::Response rsp{
        .in_reply_to = header.seq, .command = mb::Type::vm_census, .status = mb::Status::ok};
    rsp.payload_len = static_cast<std::uint8_t>(payload.size());
    std::ranges::copy(payload, rsp.payload.begin());
    h.router.on_host_slot(host_slot(rsp));
}

// The net role on restarted_slot says function 0 still serves vm_one.
auto restart_under(Helm& h, FakeOar& role) -> void {
    const std::vector<oar::HeldFunction> held{
        {.fn = fn_zero, .type = FunctionType::nic_vf, .vm_id = vm_one}};
    h.router.add_slot(restarted_slot, role, inventory(oar::Role::net, FunctionType::nic_vf), held);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_function_a_role_still_holds_is_adopted_and_hull_confirms_its_vm,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    FakeOar role;
    restart_under(h, role);
    // Function 0 kept for its guest; function 1, which serves nobody, cleaned.
    const auto id = helm::make_function_id(restarted_slot, fn_zero);
    BOOST_TEST((h.pool.find(id)->state == FunctionState::assigned));
    BOOST_TEST((h.pool.find(id)->owner == vm_one));
    BOOST_REQUIRE(role.cleaned.size() == 1U);
    BOOST_TEST(role.cleaned.at(0).fn == fn_one);
    BOOST_TEST(h.router.stats().functions_adopted == 1U);
    BOOST_TEST(h.router.unconfirmed_vms() == 1U);
    BOOST_TEST(h.router.vm_count() == 1U);  // a drain sees it before hull answers

    // Commands wait behind the census.
    const auto s = h.send(mb::CreateNetwork{.vni = vni});
    BOOST_TEST(std::holds_alternative<mb::VmCensus>(last_posted(h).second));
    answer_census(h, {{.vm_id = vm_one, .vcpus = vcpus, .hugepages = 4}});
    BOOST_TEST(h.router.unconfirmed_vms() == 0U);
    BOOST_TEST(h.router.stats().vms_adopted == 1U);
    BOOST_TEST(h.router.stats().censuses == 1U);
    const auto inv = h.router.inventory();
    BOOST_REQUIRE(inv.vms.size() == 1U);
    BOOST_TEST(inv.vms.at(0).vm_id == vm_one);
    BOOST_TEST(inv.vms.at(0).vcpus == vcpus);
    BOOST_TEST(inv.vms.at(0).memory_mib == 4096U);
    BOOST_TEST((h.host.posted.back() == command_slot(s, mb::CreateNetwork{.vni = vni})));
    h.answer(s, mb::CreateNetwork{.vni = vni});

    // The adopted VM goes as any other: destroyed, its function reset by
    // hull and then cleaned by the role.
    const mb::DestroyVm destroy{.vm_id = vm_one, .persist_volumes = false};
    h.run(destroy);
    h.router.on_host_slot(host_slot(mb::DeviceReleased{
        .vm_id = vm_one,
        .device = {.slot = restarted_slot, .type = mb::DeviceType::nic_vf, .function = fn_zero},
        .reset = mb::ResetResult::ok}));
    BOOST_REQUIRE(role.cleaned.size() == 2U);
    BOOST_TEST(role.cleaned.at(1).fn == fn_zero);
    BOOST_TEST(h.router.vm_count() == 0U);
}

BOOST_AUTO_TEST_CASE(a_vm_hull_no_longer_runs_is_forgotten_and_its_function_cleaned,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    FakeOar role;
    restart_under(h, role);
    answer_census(h, {{.vm_id = vm_two, .vcpus = 1, .hugepages = 1}});
    BOOST_TEST(h.router.stats().vms_gone == 1U);
    BOOST_TEST(h.router.vm_count() == 0U);  // vm_two holds nothing helm knows of
    BOOST_REQUIRE(role.cleaned.size() == 2U);
    BOOST_TEST(role.cleaned.at(1).fn == fn_zero);
    bool exited = false;
    for (const auto& b : h.reports.all) {
        if (const auto* e = std::get_if<proto::VmExitedReport>(&b)) {
            exited = e->vm_id == vm_one && e->reason == proto::ExitReason::vmm_failure;
        }
    }
    BOOST_TEST(exited);
}

BOOST_AUTO_TEST_CASE(a_census_hull_does_not_answer_keeps_the_guest_and_is_asked_again,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    FakeOar role;
    restart_under(h, role);
    const auto posted = h.host.posted.size();
    h.t += command_timeout + std::chrono::seconds{1};
    h.router.poll();
    BOOST_TEST(h.router.stats().census_failures == 1U);
    BOOST_TEST(h.router.unconfirmed_vms() == 1U);  // kept: nothing is cleaned on a guess
    BOOST_TEST(role.cleaned.size() == 1U);
    BOOST_TEST(h.host.posted.size() == posted);  // not asked again in a loop

    // hull's agent comes up: asked again, and the census pages.
    hull_is_up(h);
    BOOST_TEST(h.host.posted.size() > posted);
    std::vector<mb::CensusVm> page;
    for (std::uint64_t vm = 1; vm <= mb::max_census_vms; ++vm) {
        page.push_back({.vm_id = vm, .vcpus = 1, .hugepages = 1});
    }
    answer_census(h, page, true);
    const auto [header, body] = last_posted(h);
    BOOST_TEST(std::get<mb::VmCensus>(body).from_vm == mb::max_census_vms + 1);
    answer_census(h, {{.vm_id = vm_one, .vcpus = vcpus, .hugepages = 2}});
    BOOST_TEST(h.router.unconfirmed_vms() == 0U);
    BOOST_TEST(h.router.vm_count() == 1U);  // only the VM a role served is helm's
    BOOST_TEST(h.router.stats().censuses == 1U);
}

BOOST_AUTO_TEST_CASE(a_role_that_holds_nothing_starts_no_census,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    FakeOar role;
    const auto posted = h.host.posted.size();
    h.router.add_slot(restarted_slot, role, inventory(oar::Role::net, FunctionType::nic_vf), {});
    BOOST_TEST(h.host.posted.size() == posted);
    BOOST_TEST(role.cleaned.size() == 2U);
    // A held entry of the wrong type is not adopted: it is cleaned.
    FakeOar other;
    const std::vector<oar::HeldFunction> wrong{
        {.fn = fn_zero, .type = FunctionType::blk_fn, .vm_id = vm_one}};
    h.router.add_slot(restarted_slot + 1, other, inventory(oar::Role::net, FunctionType::nic_vf),
                      wrong);
    BOOST_TEST(other.cleaned.size() == 2U);
    BOOST_TEST(h.router.stats().functions_adopted == 0U);
}

// hull-host-agent task 12e: SERVICE_VM goes to hull as any controller
// command does, its state answer back in the outcome; hull's service VM
// events become reports.
BOOST_AUTO_TEST_CASE(service_vms_are_relayed_and_reported,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    const mb::ServiceVmCommand sanitize{.op = mb::ServiceVmOp::sanitize, .service = 1};
    const auto s = h.send(sanitize);
    BOOST_TEST((h.host.posted.back() == command_slot(s, sanitize)));
    const auto state = mb::encode_service_vm_state(
        {.service = 1, .state = mb::ServiceVmRunState::sanitizing, .restarts = 0, .drives = 2});
    mb::Response rsp{.in_reply_to = s, .command = mb::Type::service_vm, .status = mb::Status::ok};
    rsp.payload_len = static_cast<std::uint8_t>(state.size());
    std::ranges::copy(state, rsp.payload.begin());
    h.router.on_host_slot(host_slot(rsp));
    const auto o = h.reports.last_outcome();
    BOOST_TEST(o.in_reply_to == s);
    BOOST_TEST((status_of(o) == mb::Status::ok));
    BOOST_TEST((o.payload == std::vector<std::byte>{state.begin(), state.end()}));

    h.router.on_host_slot(host_slot(
        mb::ServiceVmStateEvent{.service = 2,
                                .state = mb::ServiceVmRunState::running,
                                .restarts = 1,
                                .drives = 3,
                                .split = 0x81,
                                .cpus = 4,
                                .memory_mib = 8192,
                                .network = mb::service_vm_network_field("0000:43:00.2")}));
    h.router.on_host_slot(host_slot(mb::DriveSanitized{.service = 1,
                                                       .result = mb::SanitizeResult::ok,
                                                       .action = 4,
                                                       .serial = mb::drive_serial_field("SN-7")}));
    const auto* vm =
        std::get_if<proto::ServiceVmStateReport>(&h.reports.all.at(h.reports.all.size() - 2));
    BOOST_REQUIRE(vm != nullptr);
    BOOST_TEST((vm->service == proto::ServiceKind::s3_storage));
    BOOST_TEST((vm->state == proto::ServiceVmState::running));
    BOOST_TEST(vm->split == 0x81U);
    BOOST_TEST(vm->memory_mib == 8192U);
    BOOST_TEST(std::string_view(vm->network.data(), 12) == "0000:43:00.2");
    BOOST_TEST(vm->network.at(12) == '\0');
    const auto* d = std::get_if<proto::DriveSanitizedReport>(&h.reports.all.back());
    BOOST_REQUIRE(d != nullptr);
    BOOST_TEST((d->result == proto::ServiceVmSanitize::ok));
    BOOST_TEST(d->action == 4U);
    BOOST_TEST(proto::identity_text_view(d->serial) == "SN-7");  // padding gone
    // Both encode as reports the controller accepts.
    for (const auto& b : {h.reports.all.at(h.reports.all.size() - 2), h.reports.all.back()}) {
        BOOST_TEST(
            proto::encode_report({.server_id = server, .report_seq = 1, .body = b}).has_value());
    }
}

// hull-host-agent task 13c: hull's PROVISIONED is audited and counted.
BOOST_AUTO_TEST_CASE(provisioned_is_audited, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    hull_is_up(h);
    mb::Provisioned p{.boot_epoch = 0x1'0000'0002, .sha256 = {}};
    p.sha256.fill(std::byte{0x11});
    h.router.on_host_slot(host_slot(p));
    BOOST_TEST(h.router.stats().provisioned == 1U);
    BOOST_TEST(h.audit_text().find("ev=provisioned") != std::string::npos);
}

// storage-vm-nvme task 20b (Requirement 20.2-20.4): hull's direct drives
// in helm's pool. hull says each drive's state; CREATE_VM takes ready
// ones; after the VM, hull's sanitize stands for the role's cleaning.
namespace {

constexpr std::uint8_t drive_slot = 9;

auto drive_ref(std::uint16_t fn) -> mb::DeviceRef {
    return {.slot = drive_slot, .type = mb::DeviceType::nvme_drive, .function = fn};
}

auto drive_event(std::uint16_t fn, mb::DirectDriveState state, std::uint8_t slot = drive_slot)
    -> mb::DirectDriveEvent {
    return {
        .slot = slot,
        .state = state,
        .function = fn,
        .size_bytes = 4ULL << 40U,
        .serial = mb::drive_text_field<mb::drive_serial_size>("S64DNE0R10000" + std::to_string(fn)),
        .firmware = mb::drive_text_field<mb::drive_firmware_size>("GDC5602Q"),
        .model = mb::drive_text_field<mb::drive_model_size>("PM9A3")};
}

auto capacities(const FakeReports& r) -> std::vector<proto::Capacity> {
    std::vector<proto::Capacity> out;
    for (const auto& b : r.all) {
        if (const auto* c = std::get_if<proto::Capacity>(&b)) {
            out.push_back(*c);
        }
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(direct_drives_join_the_pool_as_hull_says,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.router.on_host_slot(host_slot(drive_event(0, mb::DirectDriveState::sanitizing)));
    h.router.on_host_slot(host_slot(drive_event(1, mb::DirectDriveState::held)));
    BOOST_TEST(h.pool.find(helm::make_function_id(drive_slot, 0)).has_value());
    BOOST_TEST(h.direct_drives.size() == 2U);
    auto caps = capacities(h.reports);
    BOOST_TEST_REQUIRE(caps.size() == 2U);
    BOOST_TEST(caps.back().slot == drive_slot);
    BOOST_TEST_REQUIRE(caps.back().drives.size() == 2U);
    BOOST_TEST((caps.back().drives[0].state == proto::DriveState::ok));
    BOOST_TEST(caps.back().drives[0].capacity_bytes == 4ULL << 40U);
    BOOST_TEST((caps.back().drives[1].state == proto::DriveState::failed));

    // The periodic resend changes nothing, so it reports nothing.
    h.router.on_host_slot(host_slot(drive_event(1, mb::DirectDriveState::held)));
    BOOST_TEST(capacities(h.reports).size() == 2U);
    BOOST_TEST(h.direct_drives.size() == 2U);

    // A slot with a role is the role's: no drive there.
    const auto before = h.router.stats().inconsistencies;
    h.router.on_host_slot(host_slot(drive_event(0, mb::DirectDriveState::ready, blk_slot)));
    BOOST_TEST(h.router.stats().inconsistencies == before + 1);
    BOOST_TEST(capacities(h.reports).size() == 2U);
}

BOOST_AUTO_TEST_CASE(create_vm_takes_only_ready_drives,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    h.router.on_host_slot(host_slot(drive_event(0, mb::DirectDriveState::sanitizing)));
    mb::CreateVm create{
        .vm_id = vm_one, .vcpus = vcpus, .memory_mib = memory_mib, .drives = {drive_ref(0)}};
    (void)h.send(create);
    BOOST_TEST(h.host.posted.empty());
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
    BOOST_TEST(!h.keys.find_vm_key(vm_one).has_value());  // undone
    // Not one hull named.
    create.drives = {drive_ref(5)};
    (void)h.send(create);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::unknown_device));

    h.router.on_host_slot(host_slot(drive_event(0, mb::DirectDriveState::ready)));
    BOOST_TEST((h.state(drive_slot, 0) == FunctionState::free));
    create.drives = {drive_ref(0)};
    // hull refuses: the drive is free again, with no cleaning between.
    (void)h.run(create, mb::Status::internal_error);
    BOOST_TEST((h.state(drive_slot, 0) == FunctionState::free));
    (void)h.run(create);
    BOOST_TEST((h.state(drive_slot, 0) == FunctionState::assigned));
    // Another VM cannot have it.
    create.vm_id = vm_two;
    (void)h.send(create);
    BOOST_TEST((status_of(h.reports.last_outcome()) == mb::Status::conflict));
}

BOOST_AUTO_TEST_CASE(a_drive_is_free_again_once_hull_sanitized_it,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    for (const bool ok : {true, false}) {
        BOOST_TEST_CONTEXT((ok ? "sanitized" : "held")) {
            Helm h;
            h.router.on_host_slot(host_slot(drive_event(0, mb::DirectDriveState::ready)));
            (void)h.run(mb::CreateVm{.vm_id = vm_one,
                                     .vcpus = vcpus,
                                     .memory_mib = memory_mib,
                                     .drives = {drive_ref(0)}});
            h.router.on_host_slot(host_slot(drive_event(0, mb::DirectDriveState::in_use)));
            BOOST_TEST(capacities(h.reports).back().drives.at(0).allocated_bytes == 4ULL << 40U);
            (void)h.run(mb::DestroyVm{.vm_id = vm_one, .persist_volumes = false});
            BOOST_TEST((h.state(drive_slot, 0) == FunctionState::releasing));

            // hull's order: the sanitize's result, the drive's state, then
            // DEVICE_RELEASED.
            h.router.on_host_slot(host_slot(mb::DriveSanitized{
                .service = mb::sanitized_direct_drive,
                .slot = drive_slot,
                .result = ok ? mb::SanitizeResult::ok : mb::SanitizeResult::failed,
                .action = 4,
                .serial = mb::drive_serial_field("S64DNE0R100000")}));
            const auto* d = std::get_if<proto::DriveSanitizedReport>(&h.reports.all.back());
            BOOST_TEST_REQUIRE(d != nullptr);
            BOOST_TEST(d->direct);
            BOOST_TEST(d->slot == drive_slot);
            BOOST_TEST(proto::encode_report({.server_id = server, .report_seq = 1, .body = *d})
                           .has_value());
            h.router.on_host_slot(host_slot(
                drive_event(0, ok ? mb::DirectDriveState::ready : mb::DirectDriveState::held)));
            h.router.on_host_slot(host_slot(
                mb::DeviceReleased{.vm_id = vm_one,
                                   .device = drive_ref(0),
                                   .reset = ok ? mb::ResetResult::ok : mb::ResetResult::failed}));
            BOOST_TEST(
                (h.state(drive_slot, 0) == (ok ? FunctionState::free : FunctionState::faulted)));
        }
    }
}

// helm-kvm-guests task 5b (Requirement 10.8): hull's HELM_GROUP_STATUS
// pieces become one helm_group_status report, hull's body as it sent it;
// pieces out of order are dropped, not reported.
namespace {

auto group_status_body() -> std::vector<std::byte> {
    proto::HelmGroupStatus g;
    g.group_version = 3;
    g.epoch = 2;
    g.failovers = 1;
    g.active = 2;
    g.change = proto::HelmGroupChange::failover;
    g.measured_image.fill(std::byte{0x22});
    for (std::uint8_t id = 1; id <= 3; ++id) {
        proto::HelmGuest guest{
            .id = id,
            .state = id == 2 ? proto::HelmGuestState::active : proto::HelmGuestState::standby,
            .restarts = id,
            .image = {}};
        guest.image.fill(std::byte{0x22});
        g.guests.push_back(guest);
    }
    g.boards = {{.board = proto::SoftwareBoard::oar_net, .restarts = 4}};
    return proto::encode_helm_group_status_body(g).value();
}

}  // namespace

BOOST_AUTO_TEST_CASE(helm_group_status_pieces_become_one_report,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    hull_is_up(h);
    const auto body = group_status_body();
    const auto pieces = mb::helm_group_status_chunks(body);
    BOOST_REQUIRE(pieces.size() == 2U);
    const auto before = h.reports.all.size();
    h.router.on_host_slot(host_slot(pieces[0]));
    BOOST_TEST(h.reports.all.size() == before);  // not whole yet
    h.router.on_host_slot(host_slot(pieces[1]));
    BOOST_REQUIRE(h.reports.all.size() == before + 1);
    const auto* got = std::get_if<proto::HelmGroupStatus>(&h.reports.all.back());
    BOOST_REQUIRE(got != nullptr);
    BOOST_TEST((*got == proto::decode_helm_group_status_body(body).value()));
    BOOST_TEST(h.router.stats().helm_group_statuses == 1U);

    // The second piece alone follows nothing: dropped.
    h.router.on_host_slot(host_slot(pieces[1]));
    BOOST_TEST(h.reports.all.size() == before + 1);
    BOOST_TEST(h.router.stats().helm_group_status_dropped == 1U);
    // A new body starts again at offset 0 and is reported.
    h.router.on_host_slot(host_slot(pieces[0]));
    h.router.on_host_slot(host_slot(pieces[1]));
    BOOST_TEST(h.reports.all.size() == before + 2);
    BOOST_TEST(h.router.stats().helm_group_statuses == 2U);
}

// helm-kvm-guests task 5b, design "Planned handover": hull's asks reach
// the daemon, and HELM_HANDOVER goes to hull as a helm command whose
// answer (or its absence) reaches the caller.
BOOST_AUTO_TEST_CASE(handover_asks_and_the_handover_word,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Helm h;
    hull_is_up(h);
    mb::HandoverAsked ask{.op = mb::HandoverAsk::send_image, .image = {}};
    ask.image.fill(std::byte{0x3C});
    h.router.on_host_slot(host_slot(ask));
    BOOST_REQUIRE(h.handover_asks.size() == 1U);
    BOOST_TEST((h.handover_asks[0] == ask));
    BOOST_TEST(h.router.stats().handovers_asked == 1U);

    std::vector<mb::Status> answers;
    h.router.relay_helm_handover(mb::HelmHandover{.image = ask.image},
                                 [&answers](mb::Status s) { answers.push_back(s); });
    const auto [header, body] = last_posted(h);
    BOOST_TEST((header.type == mb::Type::helm_handover));
    BOOST_TEST(header.key_id == mb::no_key_id);  // unsigned: helm's own
    BOOST_TEST((std::get<mb::HelmHandover>(body).image == ask.image));
    h.router.on_host_slot(response(header.seq, mb::Type::helm_handover, mb::Status::ok));
    BOOST_TEST((answers == std::vector<mb::Status>{mb::Status::ok}));

    // No answer: timed out, and the next helm command is not held up.
    h.router.relay_helm_handover(mb::HelmHandover{.image = ask.image},
                                 [&answers](mb::Status s) { answers.push_back(s); });
    h.t += command_timeout + std::chrono::seconds{1};
    h.router.poll();
    BOOST_REQUIRE(answers.size() == 2U);
    BOOST_TEST((answers[1] == mb::Status::timed_out));
}
