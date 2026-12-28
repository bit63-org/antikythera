// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/hull-host-agent/ task 12c: SERVICE_VM's status, stop,
// start and sanitize against the supervisor with a fake launcher, and a
// drive's sanitize over hull's admin queue against a model controller.

#define BOOST_TEST_MODULE service_vm_commands_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/service_vm_commands.hpp"
#include "hull/service_vm_supervisor.hpp"
#include "nvme_model.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace proto = ak::proto;
namespace mb = ak::helm::mailbox;
using ak::hull::DriveOutcome;
using ak::hull::ServiceVmCommands;
using ak::hull::ServiceVmPlan;
using ak::hull::ServiceVmSupervisor;
using ak::test::unit_timeout_seconds;
using ak::test::nvme_model::ModelNvme;
using Kind = proto::ServiceKind;
using RunState = mb::ServiceVmRunState;
using namespace std::chrono_literals;

BOOST_TEST_DONT_PRINT_LOG_VALUE(mb::Status)
BOOST_TEST_DONT_PRINT_LOG_VALUE(mb::SanitizeResult)
BOOST_TEST_DONT_PRINT_LOG_VALUE(RunState)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<RunState>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<DriveOutcome>)

namespace {

class FakeVm final : public ak::hull::ServiceVm {
public:
    FakeVm() : _fd{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)} {}
    FakeVm(const FakeVm&) = delete;
    auto operator=(const FakeVm&) -> FakeVm& = delete;
    FakeVm(FakeVm&&) = delete;
    auto operator=(FakeVm&&) -> FakeVm& = delete;
    ~FakeVm() override { ::close(_fd); }

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    [[nodiscard]] auto booted() -> bool override { return true; }
    [[nodiscard]] auto vsock_socket() const -> fs::path override { return "/run/hull/vsock"; }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return 4000; }
    auto revoke_all() -> void override {}
    auto kill() -> void override {}
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return 9; }

private:
    int _fd;
};

class FakeLauncher final : public ak::hull::ServiceVmLauncher {
public:
    int launches{0};
    auto launch(const ServiceVmPlan&)
        -> std::expected<std::unique_ptr<ak::hull::ServiceVm>, ak::hull::LaunchFailure> override {
        ++launches;
        return std::make_unique<FakeVm>();
    }
};

// A drive that finishes after `polls` polls with `outcome`.
class FakeSanitize final : public ak::hull::DriveSanitize {
public:
    FakeSanitize(int polls, DriveOutcome outcome) : _polls{polls}, _outcome{outcome} {}
    [[nodiscard]] auto poll() -> std::optional<DriveOutcome> override {
        if (_polls-- > 0) {
            return std::nullopt;
        }
        return _outcome;
    }

private:
    int _polls;
    DriveOutcome _outcome;
};

class FakeSanitizer final : public ak::hull::DriveSanitizer {
public:
    std::vector<std::string> begun;
    std::map<std::string, std::pair<int, DriveOutcome>> drives;
    auto begin(const std::string& bdf) -> std::unique_ptr<ak::hull::DriveSanitize> override {
        begun.push_back(bdf);
        const auto& [polls, outcome] = drives.at(bdf);
        return std::make_unique<FakeSanitize>(polls, outcome);
    }
};

auto khold_plan() -> ServiceVmPlan {
    ServiceVmPlan p;
    p.line.service = Kind::khold;
    p.line.cpus = {8};
    p.line.memory_mib = 1024;
    p.line.drives = {"0000:41:00.0", "0000:42:00.0"};
    p.functions = {{.device_id = "ak-khold-drive-0", .bdf = "0000:41:00.0", .iommu_group = 41},
                   {.device_id = "ak-khold-drive-1", .bdf = "0000:42:00.0", .iommu_group = 42},
                   {.device_id = "ak-khold-net", .bdf = "0000:43:00.2", .iommu_group = 43}};
    return p;
}

struct Harness {
    Harness()
        : supervisor{{.vms = {khold_plan()}}, launcher},
          commands{supervisor,
                   sanitizer,
                   {{.bdf = "0000:41:00.0", .serial = "SN-A"},
                    {.bdf = "0000:42:00.0", .serial = "SN-B"}}} {
        (void)supervisor.poll();
        (void)supervisor.poll();
        (void)supervisor.take_events();
    }
    auto run(mb::ServiceVmOp op, Kind s = Kind::khold) -> ak::hull::CommandOutcome {
        return commands.command({.op = op, .service = static_cast<std::uint8_t>(s)});
    }
    static auto state(const ak::hull::CommandOutcome& o) -> mb::ServiceVmState {
        const auto s = mb::decode_service_vm_state(o.payload);
        BOOST_TEST_REQUIRE(s.has_value());
        return *s;
    }
    FakeLauncher launcher;
    FakeSanitizer sanitizer;
    ServiceVmSupervisor supervisor;
    ServiceVmCommands commands;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(commands)

BOOST_AUTO_TEST_CASE(status_stop_and_start, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    auto o = h.run(mb::ServiceVmOp::status);
    BOOST_TEST(o.status == mb::Status::ok);
    auto s = Harness::state(o);
    BOOST_TEST(s.service == 1U);
    BOOST_TEST(s.state == RunState::running);
    BOOST_TEST(s.drives == 2U);
    s = Harness::state(h.run(mb::ServiceVmOp::stop));
    BOOST_TEST(s.state == RunState::stopped);
    s = Harness::state(h.run(mb::ServiceVmOp::start));
    BOOST_TEST(s.state == RunState::restarting);
    // A service with no VM, or one that is not a service.
    BOOST_TEST(h.run(mb::ServiceVmOp::status, Kind::s3_storage).status ==
               mb::Status::unknown_device);
    BOOST_TEST(h.commands.command({.op = mb::ServiceVmOp::status, .service = 0}).status ==
               mb::Status::unknown_device);
}

BOOST_AUTO_TEST_CASE(sanitize_stops_the_vm_and_reports_each_drive,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.sanitizer.drives["0000:41:00.0"] = {0, {.result = mb::SanitizeResult::ok, .action = 4}};
    h.sanitizer.drives["0000:42:00.0"] = {2, {.result = mb::SanitizeResult::failed, .action = 2}};
    const auto o = h.run(mb::ServiceVmOp::sanitize);
    BOOST_TEST(o.status == mb::Status::ok);
    BOOST_TEST(Harness::state(o).state == RunState::sanitizing);
    // The drives only, never the network function.
    BOOST_TEST((h.sanitizer.begun == std::vector<std::string>{"0000:41:00.0", "0000:42:00.0"}));
    BOOST_TEST(h.supervisor.state(Kind::khold) == std::optional{RunState::stopped});
    BOOST_TEST(h.commands.sanitizing());
    // The first drive finished on the command's own poll.
    auto events = h.commands.take_events();
    BOOST_REQUIRE(events.size() == 1U);
    BOOST_TEST(events[0].result == mb::SanitizeResult::ok);
    BOOST_TEST(events[0].action == 4U);
    BOOST_TEST((events[0].serial == mb::drive_serial_field("SN-A")));
    // While it runs, every op but status conflicts.
    BOOST_TEST(h.run(mb::ServiceVmOp::start).status == mb::Status::conflict);
    BOOST_TEST(h.run(mb::ServiceVmOp::stop).status == mb::Status::conflict);
    BOOST_TEST(h.run(mb::ServiceVmOp::sanitize).status == mb::Status::conflict);
    BOOST_TEST(Harness::state(h.run(mb::ServiceVmOp::status)).state == RunState::sanitizing);
    BOOST_TEST(!h.commands.poll());
    BOOST_TEST(h.commands.poll());
    events = h.commands.take_events();
    BOOST_REQUIRE(events.size() == 1U);
    BOOST_TEST(events[0].result == mb::SanitizeResult::failed);
    BOOST_TEST((events[0].serial == mb::drive_serial_field("SN-B")));
    BOOST_TEST(!h.commands.sanitizing());
    // The VM stays down until started.
    BOOST_TEST(Harness::state(h.run(mb::ServiceVmOp::status)).state == RunState::stopped);
    BOOST_TEST(h.run(mb::ServiceVmOp::start).status == mb::Status::ok);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(nvme)

namespace {

auto clock_at(std::chrono::steady_clock::time_point& t) {
    return [&t] { return t; };
}

auto sanitize(ModelNvme& m, std::chrono::steady_clock::time_point& t)
    -> std::unique_ptr<ak::hull::DriveSanitize> {
    // The model is the function; the session borrows it through a shim.
    class Borrowed final : public ak::hull::HostFunction {
    public:
        explicit Borrowed(ModelNvme& m) : _m{&m} {}
        [[nodiscard]] auto config_read(std::uint32_t o, std::size_t n)
            -> std::optional<std::uint32_t> override {
            return _m->config_read(o, n);
        }
        [[nodiscard]] auto config_write(std::uint32_t o, std::size_t n, std::uint32_t v)
            -> bool override {
            return _m->config_write(o, n, v);
        }
        [[nodiscard]] auto bar_read(std::uint8_t b, std::uint64_t o, std::size_t n)
            -> std::optional<std::uint64_t> override {
            return _m->bar_read(b, o, n);
        }
        [[nodiscard]] auto bar_write(std::uint8_t b, std::uint64_t o, std::size_t n,
                                     std::uint64_t v) -> bool override {
            return _m->bar_write(b, o, n, v);
        }
        [[nodiscard]] auto dma() -> ak::hull::DmaWindow override { return _m->dma(); }
        [[nodiscard]] auto irq_fd() const noexcept -> int override { return _m->irq_fd(); }

    private:
        ModelNvme* _m;
    };
    return ak::hull::sanitize_over(std::make_unique<Borrowed>(m), ak::test::nvme_model::fast(),
                                   std::chrono::hours{1}, clock_at(t));
}

}  // namespace

BOOST_AUTO_TEST_CASE(runs_crypto_then_block_erase,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    ModelNvme m;
    std::chrono::steady_clock::time_point t{};
    auto s = sanitize(m, t);
    std::optional<DriveOutcome> out;
    for (int i = 0; i < 20 && !out; ++i) {
        out = s->poll();
    }
    BOOST_TEST_REQUIRE(out.has_value());
    BOOST_TEST(out->result == mb::SanitizeResult::ok);
    BOOST_TEST(out->action == 2U);               // block erase came last
    BOOST_TEST((m.sanitize_dw10 & 0x7U) == 2U);  // and the drive ran it
    BOOST_TEST((m.cc & 1U) == 0U);               // queue left disabled
}

BOOST_AUTO_TEST_CASE(a_drive_without_sanitize_is_unsupported,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    ModelNvme m;
    m.sanicap = 0;
    std::chrono::steady_clock::time_point t{};
    const auto out = sanitize(m, t)->poll();
    BOOST_TEST_REQUIRE(out.has_value());
    BOOST_TEST(out->result == mb::SanitizeResult::unsupported);
}

BOOST_AUTO_TEST_CASE(a_dead_or_slow_drive_fails, *boost::unit_test::timeout(unit_timeout_seconds)) {
    ModelNvme dead;
    dead.ignore_enable = true;
    std::chrono::steady_clock::time_point t{};
    auto out = sanitize(dead, t)->poll();
    BOOST_TEST_REQUIRE(out.has_value());
    BOOST_TEST(out->result == mb::SanitizeResult::unreachable);

    ModelNvme slow;
    auto s = sanitize(slow, t);
    BOOST_TEST(!s->poll().has_value());  // started
    slow.sanitize_polls_left = 1'000'000;
    BOOST_TEST(!s->poll().has_value());  // running
    t += std::chrono::hours{2};
    out = s->poll();
    BOOST_TEST_REQUIRE(out.has_value());
    BOOST_TEST(out->result == mb::SanitizeResult::failed);
    BOOST_TEST(out->action == 4U);  // crypto erase, the first
}

BOOST_AUTO_TEST_SUITE_END()
