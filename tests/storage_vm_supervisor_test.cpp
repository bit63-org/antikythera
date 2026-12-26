// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 5: the storage VM image check, the
// numbers hull gives a storage VM, the ivshmem call, and the storage VM
// supervisor's state machine (launch, boot, windows counted per tenant,
// exit, restart with windows re-added) with a fake launcher.

#define BOOST_TEST_MODULE storage_vm_supervisor_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/measured_boot.hpp"
#include "hull/storage_vm_supervisor.hpp"
#include "proto/host_image.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace proto = ak::proto;
using ak::hull::HelmFunction;
using ak::hull::HelmImageError;
using ak::hull::LaunchError;
using ak::hull::LaunchFailure;
using ak::hull::StorageVmLost;
using ak::hull::StorageVmRule;
using ak::hull::StorageVmSupervisor;
using ak::hull::StorageVmUp;
using ak::hull::WindowError;
using ak::test::unit_timeout_seconds;
using State = proto::StorageVmState;

BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<State>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<HelmImageError>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(HelmImageError)
BOOST_TEST_DONT_PRINT_LOG_VALUE(WindowError)

namespace {

constexpr ak::hull::KeyId image_key_id = 7;

struct Signed {
    std::vector<std::byte> descriptor;
    std::vector<std::byte> image;
};

auto make_image(proto::HostImageKind kind) -> Signed {
    Signed s;
    for (int i = 0; i < 1000; ++i) {
        s.image.push_back(static_cast<std::byte>(i * 5));
    }
    proto::HostImage h;
    h.key_id = image_key_id;
    h.image_version = 4;
    h.size = s.image.size();
    h.kind = kind;
    h.digest = ak::hull::sha256(s.image).value();
    s.descriptor = proto::encode_host_image(h).value();
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    proto::set_host_image_signature(s.descriptor,
                                    signer.sign(proto::host_image_signed_bytes(s.descriptor)));
    return s;
}

auto keys() -> ak::hull::SignatureVerifier {
    const std::array k{ak::test::controller_key(image_key_id, ak::test::rfc_test1_public)};
    return ak::hull::SignatureVerifier::create(k).value();
}

auto error_of(const Signed& s) -> std::optional<HelmImageError> {
    const auto r = ak::hull::verify_storage_vm_image(s.descriptor, s.image, keys());
    return r ? std::nullopt : std::optional{r.error()};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(image)

BOOST_AUTO_TEST_CASE(only_a_signed_storage_vm_image_verifies,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto s = make_image(proto::HostImageKind::storage_vm);
    BOOST_TEST(!error_of(s).has_value());
    // A helm guest image is the wrong kind, however well signed.
    BOOST_TEST(error_of(make_image(proto::HostImageKind::helm_guest)) ==
               HelmImageError::wrong_kind);
    BOOST_TEST(!ak::hull::verify_helm_guest_image(s.descriptor, s.image, keys()).has_value());
    auto t = s;
    t.image[3] ^= std::byte{1};
    BOOST_TEST(error_of(t) == HelmImageError::wrong_digest);
}

BOOST_AUTO_TEST_CASE(numbers, *boost::unit_test::timeout(unit_timeout_seconds)) {
    // Tenants cannot name a storage VM's VMM, and it is no helm guest's.
    for (std::uint8_t n = 1; n <= ak::hull::max_storage_vms; ++n) {
        const auto id = ak::hull::storage_vm_vm_id(n);
        BOOST_TEST(ak::hull::is_helm_guest_vm_id(id));
        for (std::uint8_t g = 1; g <= 3; ++g) {
            BOOST_TEST(id != ak::hull::helm_guest_vm_id(g));
        }
    }
    BOOST_TEST(ak::hull::window_device_id(0x1234) == "ak-win-0000000000001234");
    const StorageVmRule rule{.number = 2, .cpus = {6, 7, 8}, .memory_mib = 3000};
    const auto a = ak::hull::storage_vm_allocation(rule);
    BOOST_TEST(a.vm_id == ak::hull::storage_vm_vm_id(2));
    BOOST_TEST(a.vcpus == 3U);
    BOOST_TEST(a.hugepages == 3U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(supervisor)

namespace {

struct VmLog {
    std::vector<std::string> calls;
};

class FakeVm final : public ak::hull::StorageVm {
public:
    FakeVm(std::uint8_t n, VmLog& log)
        : _n{n}, _log{&log}, _fd{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)} {}
    FakeVm(const FakeVm&) = delete;
    auto operator=(const FakeVm&) -> FakeVm& = delete;
    FakeVm(FakeVm&&) = delete;
    auto operator=(FakeVm&&) -> FakeVm& = delete;
    ~FakeVm() override {
        _log->calls.emplace_back("gone");
        ::close(_fd);
    }

    bool up{false};
    bool refuse_windows{false};

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    [[nodiscard]] auto booted() -> bool override { return up; }
    [[nodiscard]] auto add_window(const std::string& id, const fs::path& file, std::uint64_t size)
        -> bool override {
        _log->calls.push_back("add " + id + " " + file.string() + " " + std::to_string(size));
        return !refuse_windows;
    }
    [[nodiscard]] auto remove_window(const std::string& id) -> bool override {
        _log->calls.push_back("remove " + id);
        return !refuse_windows;
    }
    [[nodiscard]] auto vsock_socket() const -> fs::path override {
        return "/run/hull/storage-" + std::to_string(_n) + "/vsock";
    }
    auto revoke_all() -> void override { _log->calls.emplace_back("revoke"); }
    auto kill() -> void override { _log->calls.emplace_back("kill"); }
    [[nodiscard]] auto wait() -> std::expected<int, int> override {
        _log->calls.emplace_back("wait");
        return 0;
    }
    auto exit_now() -> void { static_cast<void>(::eventfd_write(_fd, 1)); }

private:
    std::uint8_t _n;
    VmLog* _log;
    int _fd;
};

class FakeLauncher final : public ak::hull::StorageVmLauncher {
public:
    std::deque<VmLog> history;
    std::map<std::uint8_t, VmLog*> logs;
    std::map<std::uint8_t, FakeVm*> live;
    std::vector<std::pair<std::uint8_t, std::size_t>> launches;  // number, functions
    int fail{0};

    auto launch(const StorageVmRule& rule, std::span<const HelmFunction> functions)
        -> std::expected<std::unique_ptr<ak::hull::StorageVm>, LaunchFailure> override {
        launches.emplace_back(rule.number, functions.size());
        if (fail > 0) {
            --fail;
            return std::unexpected(LaunchFailure{.error = LaunchError::jail, .detail = {}});
        }
        auto& log = history.emplace_back();
        logs[rule.number] = &log;
        auto v = std::make_unique<FakeVm>(rule.number, log);
        live[rule.number] = v.get();
        return v;
    }
};

constexpr std::uint64_t gib = 1ULL << 30U;
constexpr ak::hull::VmId tenant_a = 0x10;
constexpr ak::hull::VmId tenant_b = 0x11;

struct Harness {
    Harness()
        : supervisor{{.vms = {{.rule = {.number = 1, .cpus = {6, 7, 8}},
                               .functions = {{.device_id = "ak-sv1-drive-0",
                                              .bdf = "0000:00:05.0",
                                              .iommu_group = 40},
                                             {.device_id = "ak-sv1-drive-1",
                                              .bdf = "0000:00:06.0",
                                              .iommu_group = 41}}},
                              {.rule = {.number = 2, .cpus = {9, 10, 11}}, .functions = {}}},
                      .retry = std::chrono::seconds{1}},
                     launcher} {
        supervisor.set_clock([this] { return now; });
    }

    auto boot(std::uint8_t n) -> void {
        launcher.live.at(n)->up = true;
        static_cast<void>(supervisor.poll());
    }

    StorageVmSupervisor::Clock::time_point now{};
    FakeLauncher launcher;
    StorageVmSupervisor supervisor;
};

}  // namespace

BOOST_AUTO_TEST_CASE(both_start_and_come_up, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(h.supervisor.poll());
    BOOST_TEST_REQUIRE(h.launcher.launches.size() == 2U);
    BOOST_TEST(h.launcher.launches[0].second == 2U);  // its drives
    BOOST_TEST(!h.supervisor.state(1).has_value());   // booting
    BOOST_TEST(h.supervisor.exit_fds().size() == 2U);
    h.boot(1);
    BOOST_TEST((h.supervisor.state(1) == std::optional{State::running}));
    BOOST_TEST(!h.supervisor.state(2).has_value());
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    const auto& up = std::get<StorageVmUp>(events[0]);
    BOOST_TEST(up.number == 1);
    BOOST_TEST(!up.restarted);
    BOOST_TEST(up.vsock_socket == fs::path{"/run/hull/storage-1/vsock"});
    BOOST_TEST(!h.supervisor.state(3).has_value());
}

BOOST_AUTO_TEST_CASE(a_window_lives_from_the_first_controller_to_the_last,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    auto& calls = h.launcher.logs.at(1)->calls;
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, "/run/hull/mem/16/ram", 4 * gib).has_value());
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, "/run/hull/mem/16/ram", 4 * gib).has_value());
    BOOST_TEST(h.supervisor.window_holders(1, tenant_a) == 2U);
    BOOST_TEST((calls == std::vector<std::string>{
                             "add ak-win-0000000000000010 /run/hull/mem/16/ram 4294967296"}));
    BOOST_TEST(h.supervisor.close_window(1, tenant_a).has_value());
    BOOST_TEST(calls.size() == 1U);  // one controller still holds it
    BOOST_TEST(h.supervisor.close_window(1, tenant_a).has_value());
    BOOST_TEST(calls.back() == "remove ak-win-0000000000000010");
    BOOST_TEST(h.supervisor.window_holders(1, tenant_a) == 0U);
    BOOST_TEST((h.supervisor.close_window(1, tenant_a).error() == WindowError::not_open));
}

BOOST_AUTO_TEST_CASE(windows_are_checked, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    BOOST_TEST((h.supervisor.open_window(9, tenant_a, "/f", gib).error() ==
                WindowError::unknown_storage_vm));
    BOOST_TEST(
        (h.supervisor.open_window(1, tenant_a, "/f", 3 * gib).error() == WindowError::bad_size));
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, "/f", 0).error() == WindowError::bad_size));
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, "/f", gib).has_value());
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, "/g", gib).error() == WindowError::mismatch));
    BOOST_TEST(
        (h.supervisor.open_window(1, tenant_a, "/f", 2 * gib).error() == WindowError::mismatch));
    // A VMM that refuses: nothing is counted.
    h.launcher.live.at(1)->refuse_windows = true;
    BOOST_TEST((h.supervisor.open_window(1, tenant_b, "/b", gib).error() == WindowError::vmm));
    BOOST_TEST(h.supervisor.window_holders(1, tenant_b) == 0U);
    BOOST_TEST(h.supervisor.stats().window_failures == 1U);
    // One it will not remove stays, unheld, and is reused.
    BOOST_TEST((h.supervisor.close_window(1, tenant_a).error() == WindowError::vmm));
    h.launcher.live.at(1)->refuse_windows = false;
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, "/f", gib).has_value());
    BOOST_TEST(h.supervisor.window_holders(1, tenant_a) == 1U);
    BOOST_TEST(std::ranges::count(h.launcher.logs.at(1)->calls,
                                  "add ak-win-0000000000000010 /f 1073741824") == 1);
}

BOOST_AUTO_TEST_CASE(a_window_opened_while_booting_is_added_once_up,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, "/f", gib).has_value());
    BOOST_TEST(h.launcher.logs.at(1)->calls.empty());
    h.boot(1);
    BOOST_TEST((h.launcher.logs.at(1)->calls ==
                std::vector<std::string>{"add ak-win-0000000000000010 /f 1073741824"}));
}

BOOST_AUTO_TEST_CASE(an_exit_is_reaped_and_restarted_with_its_windows,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, "/f", gib).has_value());
    static_cast<void>(h.supervisor.take_events());
    auto* first = h.launcher.logs.at(1);

    h.launcher.live.at(1)->exit_now();
    BOOST_TEST(h.supervisor.poll());
    // Killed, reaped, and only then the drives' groups back.
    BOOST_TEST(
        (first->calls == std::vector<std::string>{"add ak-win-0000000000000010 /f 1073741824",
                                                  "kill", "wait", "revoke", "gone"}));
    BOOST_TEST(!h.supervisor.state(1).has_value());
    auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(std::get<StorageVmLost>(events[0]).number == 1);
    BOOST_TEST(h.supervisor.stats().exits == 1U);
    // Not before the retry time.
    const auto launches = h.launcher.launches.size();
    static_cast<void>(h.supervisor.poll());
    BOOST_TEST(h.launcher.launches.size() == launches);
    BOOST_TEST(h.supervisor.retry_deadline().has_value());
    // A launch that fails waits again.
    h.now += std::chrono::seconds{1};
    h.launcher.fail = 1;
    static_cast<void>(h.supervisor.poll());
    BOOST_TEST(h.launcher.launches.size() == launches + 1);
    BOOST_TEST(h.supervisor.stats().launch_failures == 1U);
    h.now += std::chrono::seconds{1};
    BOOST_TEST(h.supervisor.poll());
    BOOST_TEST(!h.supervisor.retry_deadline().has_value());
    h.boot(1);
    // Back, recovering, with the tenant's window there again.
    BOOST_TEST((h.supervisor.state(1) == std::optional{State::recovering}));
    BOOST_TEST((h.launcher.logs.at(1)->calls ==
                std::vector<std::string>{"add ak-win-0000000000000010 /f 1073741824"}));
    events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(std::get<StorageVmUp>(events[0]).restarted);
    BOOST_TEST(h.supervisor.window_holders(1, tenant_a) == 1U);
    h.supervisor.note_recovered(1);
    BOOST_TEST((h.supervisor.state(1) == std::optional{State::running}));
}

BOOST_AUTO_TEST_SUITE_END()
