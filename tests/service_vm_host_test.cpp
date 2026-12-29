// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/hull-host-agent/ task 12b-2: ServiceVmHost turns service VM
// losses into host faults and joins helm's khold sideband only while the
// khold VM is up, with a fake launcher.

#define BOOST_TEST_MODULE service_vm_host_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "helm/vsock_link.hpp"
#include "hull/service_vm_host.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace proto = ak::proto;
namespace mb = ak::helm::mailbox;
using ak::hull::LaunchFailure;
using ak::hull::ServiceVmLost;
using ak::hull::ServiceVmLostReason;
using ak::hull::ServiceVmPlan;
using ak::test::unit_timeout_seconds;
using Kind = proto::ServiceKind;

BOOST_TEST_DONT_PRINT_LOG_VALUE(mb::FaultCode)

namespace {

class FakeVm final : public ak::hull::ServiceVm {
public:
    explicit FakeVm(fs::path socket)
        : _socket{std::move(socket)}, _fd{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)} {}
    FakeVm(const FakeVm&) = delete;
    auto operator=(const FakeVm&) -> FakeVm& = delete;
    FakeVm(FakeVm&&) = delete;
    auto operator=(FakeVm&&) -> FakeVm& = delete;
    ~FakeVm() override { ::close(_fd); }

    bool up{true};
    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    [[nodiscard]] auto booted() -> bool override { return up; }
    [[nodiscard]] auto vsock_socket() const -> fs::path override { return _socket; }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return ::getegid(); }
    auto revoke_all() -> void override {}
    auto kill() -> void override {}
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return 137; }
    auto exit_now() -> void { static_cast<void>(::eventfd_write(_fd, 1)); }

private:
    fs::path _socket;
    int _fd;
};

class FakeLauncher final : public ak::hull::ServiceVmLauncher {
public:
    explicit FakeLauncher(fs::path dir) : _dir{std::move(dir)} {}
    std::map<Kind, FakeVm*> live;
    bool boots{true};

    auto launch(const ServiceVmPlan& plan)
        -> std::expected<std::unique_ptr<ak::hull::ServiceVm>, LaunchFailure> override {
        auto v = std::make_unique<FakeVm>(
            _dir / (std::string{proto::to_string(plan.service())} + "-vsock"));
        v->up = boots;
        live[plan.service()] = v.get();
        return v;
    }

private:
    fs::path _dir;
};

auto plan_of(Kind s) -> ServiceVmPlan {
    ServiceVmPlan p;
    p.line.service = s;
    p.line.cpus = {8};
    p.line.memory_mib = 1024;
    p.line.drives = {"SN-1"};
    p.functions = {{.device_id = "d", .bdf = "0000:41:00.0", .iommu_group = 1},
                   {.device_id = "n", .bdf = "0000:43:00.2", .iommu_group = 2}};
    return p;
}

struct Harness {
    Harness()
        : launcher{dir},
          supervisor{{.vms = {plan_of(Kind::khold), plan_of(Kind::s3_storage)}}, launcher},
          host{{.log = [this](const std::string& l) { lines.push_back(l); }}, supervisor} {
        fs::remove_all(dir);
        fs::create_directories(dir);
    }
    Harness(const Harness&) = delete;
    auto operator=(const Harness&) -> Harness& = delete;
    Harness(Harness&&) = delete;
    auto operator=(Harness&&) -> Harness& = delete;
    ~Harness() { fs::remove_all(dir); }

    auto step_until(const std::function<bool()>& done) -> bool {
        for (int i = 0; i < 200; ++i) {
            host.step();
            if (done()) {
                return true;
            }
            ::usleep(5'000);
        }
        return false;
    }
    [[nodiscard]] auto sideband_path() const -> std::string {
        return (dir / "helm-vsock").string() + "_" +
               std::to_string(proto::service_vm_sideband_vsock_port(Kind::khold));
    }

    fs::path dir{fs::temp_directory_path() / ("service_vm_host_" + std::to_string(::getpid()))};
    std::vector<std::string> lines;
    FakeLauncher launcher;
    ak::hull::ServiceVmSupervisor supervisor;
    ak::hull::ServiceVmHost host;
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_lost_service_vm_is_a_host_fault,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto f = ak::hull::service_vm_fault(ServiceVmLost{.service = Kind::s3_storage,
                                                            .reason = ServiceVmLostReason::fenced,
                                                            .wait_status = 9,
                                                            .tpm = std::nullopt});
    BOOST_TEST(f.code == mb::FaultCode::device_lost);
    BOOST_TEST(f.slot == mb::no_slot);
    BOOST_TEST(f.detail == 0x5356'0202'0000'0009ULL);

    Harness h;
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.host.vsock(Kind::khold).has_value(); }));
    BOOST_TEST(h.host.take_faults().empty());
    h.launcher.live.at(Kind::khold)->exit_now();
    BOOST_TEST_REQUIRE(h.step_until([&] { return !h.host.vsock(Kind::khold).has_value(); }));
    const auto faults = h.host.take_faults();
    BOOST_REQUIRE(faults.size() == 1U);
    BOOST_TEST(faults[0].detail == 0x5356'0101'0000'0089ULL);  // khold, exited, 137
    BOOST_TEST(std::ranges::count(h.lines, "khold service VM lost: exited, wait status 137") == 1);
}

BOOST_AUTO_TEST_CASE(helm_reaches_khold_only_while_it_is_up,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.launcher.boots = false;
    h.host.on_promoted(h.dir / "helm-vsock");
    auto link = ak::helm::VsockLink::connect_unix(h.sideband_path());
    BOOST_TEST_REQUIRE(link.has_value());
    BOOST_TEST_REQUIRE(h.step_until([&] { return h.host.stats().sideband_failures == 1; }));
    std::array<std::byte, 16> buf{};
    BOOST_TEST(h.step_until([&] {
        static_cast<void>((*link)->receive(buf));
        return (*link)->closed();
    }));
    BOOST_TEST(h.host.relays() == 0U);
    // The guest is fenced: its listener goes.
    h.host.drop_guest();
    BOOST_TEST(!fs::exists(h.sideband_path()));
}

BOOST_AUTO_TEST_CASE(no_khold_vm_means_no_sideband,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const fs::path dir =
        fs::temp_directory_path() / ("service_vm_host_s3_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    FakeLauncher launcher{dir};
    ak::hull::ServiceVmSupervisor supervisor{{.vms = {plan_of(Kind::s3_storage)}}, launcher};
    ak::hull::ServiceVmHost host{{}, supervisor};
    host.on_promoted(dir / "helm-vsock");
    BOOST_TEST(!fs::exists((dir / "helm-vsock").string() + "_1057"));
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(reports_each_vm_state_on_change_and_on_connect,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const fs::path dir =
        fs::temp_directory_path() / ("service_vm_host_st_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    FakeLauncher launcher{dir};
    ak::hull::ServiceVmSupervisor supervisor{{.vms = {plan_of(Kind::khold)}}, launcher};
    ak::hull::ServiceVmHost host{{.split = 0x85}, supervisor};
    auto states = host.take_states();
    BOOST_REQUIRE(states.size() == 1U);
    BOOST_TEST(states[0].service == 1U);
    BOOST_TEST((states[0].state == mb::ServiceVmRunState::restarting));
    BOOST_TEST(states[0].split == 0x85U);
    BOOST_TEST(states[0].cpus == 1U);
    BOOST_TEST(states[0].drives == 1U);
    BOOST_TEST(states[0].memory_mib == 1024U);
    BOOST_TEST((states[0].network == mb::service_vm_network_field("0000:43:00.2")));
    BOOST_TEST(host.take_states().empty());  // nothing changed
    for (int i = 0; i < 200 && !host.vsock(Kind::khold); ++i) {
        host.step();
        ::usleep(5'000);
    }
    states = host.take_states();
    BOOST_REQUIRE(states.size() == 1U);
    BOOST_TEST((states[0].state == mb::ServiceVmRunState::running));
    host.resend_states();
    BOOST_TEST(host.take_states().size() == 1U);
    BOOST_TEST(!host.state_of(Kind::s3_storage).has_value());
    fs::remove_all(dir);
}
