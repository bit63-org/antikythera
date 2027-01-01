// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/hull-host-agent/ task 8 (Requirements 6 and 8.1): the
// VmSupervisor's create, destroy, exit, list and status paths, the
// AgentHandler's dispatch and the LIST_VMS / VM_STATUS payload codecs,
// with a fake launcher, VMM and resetter. The real launcher and jail are
// in vmm_launcher_test.

#define BOOST_TEST_MODULE vm_supervisor_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <expected>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/agent_handler.hpp"
#include "hull/cpu_topology.hpp"
#include "hull/json.hpp"
#include "hull/resource_allocator.hpp"
#include "hull/vm_supervisor.hpp"
#include "test_support.hpp"

namespace mb = ak::helm::mailbox;
using ak::hull::Allocation;
using ak::hull::BootPayload;
using ak::hull::CpuTopology;
using ak::hull::DeviceInventory;
using ak::hull::InventoryEntry;
using ak::hull::LaunchError;
using ak::hull::LaunchFailure;
using ak::hull::ResetMethod;
using ak::hull::ResourceAllocator;
using ak::hull::VmmApi;
using ak::hull::VmmApiError;
using ak::hull::VmmApiFailure;
using ak::hull::VmmHandle;
using ak::hull::VmmInfo;
using ak::hull::VmmState;
using ak::hull::VmSupervisor;
using ak::test::unit_timeout_seconds;

BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<std::uint64_t>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<bool>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<ak::hull::json::JsonError>)

namespace {

// What every fake VMM did, kept after the VMM is gone.
struct VmmLog {
    std::vector<std::string> calls;
    std::string config;
    bool killed{false};
    bool destroyed{false};
    std::map<std::string, std::vector<std::byte>> run_files;  // the newest of each
};

class FakeApi final : public VmmApi {
public:
    explicit FakeApi(VmmLog& log) : _log{&log} {}
    bool fail_create{false};
    bool fail_boot{false};
    std::optional<VmmApiError> fail_add;  // with timed_out, the add still happens
    bool eject_at_once{false};            // a running guest ejects on request
    std::vector<std::string> devices;
    bool running{false};

    auto create(std::string_view config) -> Result override {
        _log->calls.emplace_back("create");
        _log->config = config;
        if (fail_create) {
            return std::unexpected(
                VmmApiFailure{.error = VmmApiError::refused, .http_status = 400});
        }
        return {};
    }
    auto boot() -> Result override {
        _log->calls.emplace_back("boot");
        if (fail_boot) {
            return std::unexpected(
                VmmApiFailure{.error = VmmApiError::refused, .http_status = 500});
        }
        running = true;
        return {};
    }
    auto add_device(std::string_view id, const std::filesystem::path& path) -> Result override {
        _log->calls.push_back("add " + std::string{id} + " " + path.native());
        if (fail_add == VmmApiError::refused) {
            return std::unexpected(
                VmmApiFailure{.error = VmmApiError::refused, .http_status = 500});
        }
        devices.emplace_back(id);
        if (fail_add) {
            return std::unexpected(VmmApiFailure{.error = *fail_add});
        }
        return {};
    }
    auto add_user_device(std::string_view id, const std::filesystem::path& socket)
        -> Result override {
        _log->calls.push_back("user " + std::string{id} + " " + socket.native());
        if (fail_add == VmmApiError::refused) {
            return std::unexpected(
                VmmApiFailure{.error = VmmApiError::refused, .http_status = 500});
        }
        devices.emplace_back(id);
        return {};
    }
    auto remove_device(std::string_view id) -> Result override {
        _log->calls.push_back("remove " + std::string{id});
        const auto it = std::ranges::find(devices, id);
        if (it == devices.end()) {
            return std::unexpected(
                VmmApiFailure{.error = VmmApiError::refused, .http_status = 404});
        }
        if (!running || eject_at_once) {
            devices.erase(it);
        }
        return {};
    }
    auto info() -> std::expected<VmmInfo, VmmApiFailure> override {
        return VmmInfo{.state = running ? VmmState::running : VmmState::created,
                       .device_ids = devices};
    }
    auto shutdown_vmm() -> Result override { return {}; }

    // The guest acknowledges an eject request.
    auto guest_ejects(const std::string& id) -> void { std::erase(devices, id); }

private:
    VmmLog* _log;
};

// A VMM whose "exit" is an eventfd the test writes to.
class FakeVmm final : public VmmHandle {
public:
    FakeVmm(VmmLog& log, int wait_status)
        : _log{&log},
          _api{log},
          _status{wait_status},
          _fd{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)} {}
    FakeVmm(const FakeVmm&) = delete;
    auto operator=(const FakeVmm&) -> FakeVmm& = delete;
    FakeVmm(FakeVmm&&) = delete;
    auto operator=(FakeVmm&&) -> FakeVmm& = delete;
    ~FakeVmm() override {
        _log->destroyed = true;
        ::close(_fd);
    }

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    auto api() -> VmmApi& override { return _api; }
    auto kill() -> void override {
        _log->killed = true;
        exit_now(SIGKILL);  // what the kernel reports for a SIGKILLed process
    }
    auto wait() -> std::expected<int, int> override { return _status; }
    auto grant_group(std::uint32_t g) -> bool override {
        _log->calls.push_back("grant " + std::to_string(g));
        return true;
    }
    auto revoke_group(std::uint32_t g) -> bool override {
        _log->calls.push_back("revoke " + std::to_string(g));
        return true;
    }
    auto grant_socket(const std::filesystem::path& p) -> bool override {
        _log->calls.push_back("grant " + p.native());
        return true;
    }
    auto revoke_socket(const std::filesystem::path& p) -> bool override {
        _log->calls.push_back("revoke " + p.native());
        return true;
    }
    [[nodiscard]] auto uid() const noexcept -> uid_t override { return ::getuid(); }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return ::getgid(); }
    auto write_run_file(std::string_view name, std::span<const std::byte> bytes)
        -> std::optional<std::filesystem::path> override {
        if (fail_run_files) {
            return std::nullopt;
        }
        _log->run_files[std::string{name}].assign(bytes.begin(), bytes.end());
        return std::filesystem::path{"/run/vm"} / name;
    }
    bool fail_run_files{false};

    auto exit_now(int wait_status) -> void {
        _status = wait_status;
        static_cast<void>(::eventfd_write(_fd, 1));
    }
    FakeApi& fake_api() { return _api; }

private:
    VmmLog* _log;
    FakeApi _api;
    int _status;
    int _fd{-1};
};

class FakeLauncher final : public ak::hull::VmmLauncher {
public:
    std::map<std::uint64_t, VmmLog> logs;
    std::map<std::uint64_t, FakeVmm*> live;  // valid until the supervisor drops the VM
    bool fail_next{false};
    bool fail_create_next{false};
    bool fail_add_next{false};

    auto launch(const Allocation& a)
        -> std::expected<std::unique_ptr<VmmHandle>, LaunchFailure> override {
        if (fail_next) {
            fail_next = false;
            return std::unexpected(LaunchFailure{.error = LaunchError::exited, .detail = {}});
        }
        auto& log = logs[a.vm_id];
        log = {};
        auto vmm = std::make_unique<FakeVmm>(log, 0);
        vmm->fake_api().fail_create = fail_create_next;
        fail_create_next = false;
        if (fail_add_next) {
            vmm->fake_api().fail_add = VmmApiError::refused;
            fail_add_next = false;
        }
        live[a.vm_id] = vmm.get();
        return vmm;
    }
};

class FakeResetter final : public ak::hull::FunctionResetter {
public:
    std::vector<std::string> resets;
    std::set<std::string> failing;  // BDFs whose reset fails
    auto reset(const InventoryEntry& f) -> bool override {
        resets.push_back(f.bdf);
        return !failing.contains(f.bdf);
    }
};

// Four whole 2-thread cores (cpus 0-7) for guests, 8 huge pages.
auto topology() -> CpuTopology {
    return CpuTopology::from_cores({{0, 1}, {2, 3}, {4, 5}, {6, 7}}).value();
}

struct Harness {
    explicit Harness(
        BootPayload payload = {.firmware = "/fw", .kernel = {}, .cmdline = {}, .initramfs = {}})
        : topo{topology()},
          allocator{topo, std::vector<ak::hull::CpuId>{0, 1, 2, 3, 4, 5, 6, 7}, 8},
          inventory{std::vector<InventoryEntry>{
              {.ref = nic, .bdf = "0000:03:00.1", .iommu_group = 11, .reset = ResetMethod::flr},
              {.ref = blk, .bdf = "0000:04:00.0", .iommu_group = 12, .reset = ResetMethod::bus},
          }},
          supervisor{allocator, launcher, resetter, inventory, std::move(payload)} {}

    static constexpr mb::DeviceRef nic{.slot = 3, .type = mb::DeviceType::nic_vf, .function = 1};
    static constexpr mb::DeviceRef blk{.slot = 4, .type = mb::DeviceType::blk_fn, .function = 0};

    CpuTopology topo;
    ResourceAllocator allocator;
    DeviceInventory inventory;
    FakeLauncher launcher;
    FakeResetter resetter;
    VmSupervisor supervisor;
};

}  // namespace

BOOST_AUTO_TEST_CASE(create_starts_a_vmm_with_the_allocation,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 5, .vcpus = 3, .memory_mib = 1500}) == mb::Status::ok));
    BOOST_TEST(h.supervisor.contains(5));
    BOOST_TEST(h.allocator.free_cores() == 2U);      // 3 vCPUs: two whole cores
    BOOST_TEST(h.allocator.free_hugepages() == 6U);  // 1500 MiB rounds up to 2 GiB
    const auto& log = h.launcher.logs[5];
    BOOST_TEST((log.calls == std::vector<std::string>{"create"}));
    const auto config = ak::hull::json::parse(log.config);
    BOOST_TEST_REQUIRE(config.has_value());
    BOOST_TEST(config->find("cpus")->find("boot_vcpus")->as_u64() ==
               std::optional<std::uint64_t>{3});
    BOOST_TEST(*config->find("payload")->find("firmware")->as_string() == "/fw");
    BOOST_TEST(h.supervisor.take_events().empty());
}

// helm-kvm-guests task 3 (Requirements 3.1, 3.5): on kvm no tenant starts
// while the start gate is closed, and helm's own guests' IDs are never a
// tenant's.
BOOST_AUTO_TEST_CASE(create_honours_the_kvm_start_gate,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST((h.supervisor.create(
                    {.vm_id = ak::hull::helm_guest_vm_id(1), .vcpus = 1, .memory_mib = 1024}) ==
                mb::Status::conflict));
    bool open = false;
    h.supervisor.set_start_gate([&] { return open; });
    BOOST_TEST((h.supervisor.create({.vm_id = 5, .vcpus = 1, .memory_mib = 1024}) ==
                mb::Status::conflict));
    BOOST_TEST(h.launcher.logs.empty());  // nothing was launched or allocated
    BOOST_TEST(h.allocator.free_cores() == 4U);
    open = true;
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 5, .vcpus = 1, .memory_mib = 1024}) == mb::Status::ok));
}

BOOST_AUTO_TEST_CASE(create_refuses_without_partial_allocation,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST((h.supervisor.create({.vm_id = 1, .vcpus = 9, .memory_mib = 1024}) ==
                mb::Status::insufficient_resources));
    BOOST_TEST((h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 9 * 1024}) ==
                mb::Status::insufficient_resources));
    BOOST_TEST(h.allocator.free_cores() == 4U);
    BOOST_TEST(h.allocator.free_hugepages() == 8U);
    BOOST_TEST(h.launcher.logs.empty());  // nothing was started
}

BOOST_AUTO_TEST_CASE(create_twice_is_a_conflict, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST((h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) ==
                mb::Status::conflict));
    BOOST_TEST(h.allocator.free_cores() == 3U);
}

BOOST_AUTO_TEST_CASE(create_rolls_back_a_failed_launch_or_vm_create,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.launcher.fail_next = true;
    BOOST_TEST((h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) ==
                mb::Status::internal_error));
    BOOST_TEST(!h.supervisor.contains(1));
    BOOST_TEST(h.allocator.free_cores() == 4U);

    h.launcher.fail_create_next = true;
    BOOST_TEST((h.supervisor.create({.vm_id = 2, .vcpus = 2, .memory_mib = 1024}) ==
                mb::Status::internal_error));
    BOOST_TEST(!h.supervisor.contains(2));
    BOOST_TEST(h.launcher.logs[2].destroyed);  // the VMM was killed and released
    BOOST_TEST(h.allocator.free_cores() == 4U);
    BOOST_TEST(h.allocator.free_hugepages() == 8U);
    BOOST_TEST(h.supervisor.stats().launch_failures == 1U);
    BOOST_TEST(h.supervisor.stats().api_failures == 1U);
}

BOOST_AUTO_TEST_CASE(destroy_kills_and_frees, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST((h.supervisor.destroy({.vm_id = 1}) == mb::Status::ok));
    BOOST_TEST(h.launcher.logs[1].killed);
    BOOST_TEST(h.launcher.logs[1].destroyed);
    BOOST_TEST(!h.supervisor.contains(1));
    BOOST_TEST(h.allocator.free_cores() == 4U);
    // No functions were held, so nothing is released, and a VM hull
    // destroyed does not report VM_EXITED.
    BOOST_TEST(h.supervisor.take_events().empty());
    BOOST_TEST(h.supervisor.poll_exits() == 0U);
    BOOST_TEST((h.supervisor.destroy({.vm_id = 1}) == mb::Status::unknown_vm));
}

// helm-kvm-guests task 11: a power order stops every tenant the way
// DESTROY_VM does, and reports nothing.
BOOST_AUTO_TEST_CASE(stop_all_destroys_every_vm, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 2, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST(h.supervisor.stop_all() == 2U);
    BOOST_TEST(h.supervisor.vm_count() == 0U);
    BOOST_TEST(h.launcher.logs[1].killed);
    BOOST_TEST(h.launcher.logs[2].destroyed);
    BOOST_TEST(h.allocator.free_cores() == 4U);
    BOOST_TEST(h.supervisor.take_events().empty());
    BOOST_TEST(h.supervisor.stop_all() == 0U);
}

BOOST_AUTO_TEST_CASE(unexpected_exit_reports_vm_exited,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 2, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST(h.supervisor.exit_fds().size() == 2U);
    BOOST_TEST(h.supervisor.poll_exits() == 0U);

    h.launcher.live[2]->exit_now(0);  // the guest powered off: exit status 0
    BOOST_TEST(h.supervisor.poll_exits() == 1U);
    auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(
        (std::get<mb::VmExited>(events[0]) ==
         mb::VmExited{.vm_id = 2, .exit_status = 0, .reason = mb::ExitReason::guest_shutdown}));
    BOOST_TEST(!h.supervisor.contains(2));
    BOOST_TEST(h.supervisor.contains(1));
    BOOST_TEST(h.allocator.free_cores() == 3U);

    h.launcher.live[1]->exit_now(SIGSEGV);  // the VMM crashed
    BOOST_TEST(h.supervisor.poll_exits() == 1U);
    events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(
        (std::get<mb::VmExited>(events[0]) == mb::VmExited{.vm_id = 1,
                                                           .exit_status = 128 + SIGSEGV,
                                                           .reason = mb::ExitReason::vmm_failure}));
    BOOST_TEST(h.supervisor.stats().exited == 2U);
    BOOST_TEST(h.supervisor.vm_count() == 0U);
}

BOOST_AUTO_TEST_CASE(exit_report_maps_wait_statuses,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    using ak::hull::exit_report;
    // waitpid(2) encodings: exit code in bits 8-15, signal in bits 0-6.
    BOOST_TEST((exit_report(0).first == mb::ExitReason::guest_shutdown));
    BOOST_TEST((exit_report(3 << 8) == std::pair{mb::ExitReason::vmm_failure, std::uint32_t{3}}));
    BOOST_TEST(
        (exit_report(SIGKILL) == std::pair{mb::ExitReason::vmm_failure, std::uint32_t{137}}));
}

BOOST_AUTO_TEST_CASE(list_and_status, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    auto empty = h.supervisor.list();
    BOOST_TEST((empty.status == mb::Status::ok));
    BOOST_TEST((mb::decode_vm_list_payload(empty.payload)->vm_ids.empty()));

    BOOST_TEST(
        (h.supervisor.create({.vm_id = 9, .vcpus = 1, .memory_mib = 512}) == mb::Status::ok));
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 4, .vcpus = 2, .memory_mib = 2048}) == mb::Status::ok));
    const auto list = mb::decode_vm_list_payload(h.supervisor.list().payload);
    BOOST_TEST_REQUIRE(list.has_value());
    BOOST_TEST(list->total == 2U);
    BOOST_TEST((list->vm_ids == std::vector<std::uint64_t>{4, 9}));

    const auto st = h.supervisor.status({.vm_id = 4});
    BOOST_TEST((st.status == mb::Status::ok));
    BOOST_TEST((mb::decode_vm_status_payload(st.payload).value() ==
                mb::VmStatusInfo{.vm_id = 4,
                                 .state = mb::VmRunState::created,
                                 .devices = 0,
                                 .vcpus = 2,
                                 .hugepages = 2}));
    BOOST_TEST((h.supervisor.status({.vm_id = 5}).status == mb::Status::unknown_vm));
    BOOST_TEST(h.supervisor.status({.vm_id = 5}).payload.empty());
}

// bluefield2-control-card task 12: a restarted helm's census, paged.
BOOST_AUTO_TEST_CASE(census_pages_every_vm_with_its_size,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    const auto none = mb::decode_vm_census_page(h.supervisor.census({.from_vm = 0}).payload, 0);
    BOOST_TEST_REQUIRE(none.has_value());
    BOOST_TEST(none->vms.empty());
    BOOST_TEST(!none->more);
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 9, .vcpus = 1, .memory_mib = 512}) == mb::Status::ok));
    BOOST_TEST(
        (h.supervisor.create({.vm_id = 4, .vcpus = 2, .memory_mib = 2048}) == mb::Status::ok));
    const auto all = mb::decode_vm_census_page(h.supervisor.census({.from_vm = 0}).payload, 0);
    BOOST_TEST_REQUIRE(all.has_value());
    BOOST_TEST((all->vms == std::vector<mb::CensusVm>{{.vm_id = 4, .vcpus = 2, .hugepages = 2},
                                                      {.vm_id = 9, .vcpus = 1, .hugepages = 1}}));
    BOOST_TEST(!all->more);
    // From an ID on (the next page's start).
    const auto rest = mb::decode_vm_census_page(h.supervisor.census({.from_vm = 5}).payload, 5);
    BOOST_TEST_REQUIRE(rest.has_value());
    BOOST_TEST(rest->vms.size() == 1U);
    BOOST_TEST(rest->vms.front().vm_id == 9U);
    ak::hull::AgentHandler handler{h.supervisor};
    BOOST_TEST(
        (handler.handle(mb::Message{}, mb::VmCensus{.from_vm = 0}).status == mb::Status::ok));
}

// --- Payload codecs ----------------------------------------------------------

BOOST_AUTO_TEST_CASE(vm_status_payload_round_trip_and_checks,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const mb::VmStatusInfo info{.vm_id = 0x1122334455667788,
                                .state = mb::VmRunState::running,
                                .devices = 3,
                                .vcpus = 0x0102,
                                .hugepages = 0x0A0B0C0D};
    const auto bytes = mb::encode_vm_status_payload(info);
    BOOST_TEST((bytes == ak::test::bytes_of(0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x02,
                                            0x03, 0x02, 0x01, 0x0D, 0x0C, 0x0B, 0x0A)));
    BOOST_TEST((mb::decode_vm_status_payload(bytes).value() == info));

    auto bad = bytes;
    bad[8] = std::byte{3};  // unknown state
    BOOST_TEST(!mb::decode_vm_status_payload(bad).has_value());
    BOOST_TEST(!mb::decode_vm_status_payload(std::span{bytes}.first(15)).has_value());
    auto zero_id = mb::encode_vm_status_payload({.vm_id = 0, .vcpus = 1, .hugepages = 1});
    BOOST_TEST(!mb::decode_vm_status_payload(zero_id).has_value());
}

BOOST_AUTO_TEST_CASE(vm_list_payload_cuts_to_the_slot,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    std::vector<std::uint64_t> ids;
    for (std::uint64_t i = 1; i <= 40; ++i) {
        ids.push_back(i * 10);
    }
    const auto bytes = mb::encode_vm_list_payload(ids);
    BOOST_TEST(bytes.size() <= mb::max_response_payload);
    const auto list = mb::decode_vm_list_payload(bytes);
    BOOST_TEST_REQUIRE(list.has_value());
    BOOST_TEST(list->total == 40U);
    BOOST_TEST(list->vm_ids.size() == mb::max_listed_vms);
    BOOST_TEST(list->vm_ids.front() == 10U);

    // Not ascending, zero IDs, reserved bits, a short list that claims more.
    auto two = mb::encode_vm_list_payload(std::vector<std::uint64_t>{5, 6});
    auto swapped = two;
    std::swap_ranges(swapped.begin() + 8, swapped.begin() + 16, swapped.begin() + 16);
    BOOST_TEST(!mb::decode_vm_list_payload(swapped).has_value());
    auto rsvd = two;
    rsvd[4] = std::byte{1};
    BOOST_TEST(!mb::decode_vm_list_payload(rsvd).has_value());
    auto claims_more = two;
    claims_more[0] = std::byte{3};
    BOOST_TEST(!mb::decode_vm_list_payload(claims_more).has_value());
    BOOST_TEST(!mb::decode_vm_list_payload(std::span{two}.first(20)).has_value());
}

// --- AgentHandler --------------------------------------------------------------

BOOST_AUTO_TEST_CASE(handler_dispatches_every_command,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    ak::hull::AgentHandler handler{h.supervisor};
    const mb::Message msg{};
    auto status = [&](const mb::Body& b) { return handler.handle(msg, b).status; };

    BOOST_TEST(
        (status(mb::CreateVm{.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST(h.supervisor.contains(1));
    BOOST_TEST((handler.handle(msg, mb::ListVms{}).payload.size() == mb::vm_list_fixed_size + 8));
    BOOST_TEST((status(mb::VmStatus{.vm_id = 1}) == mb::Status::ok));
    BOOST_TEST((status(mb::AttachDevice{
                    .vm_id = 1, .device = Harness::nic, .vni = 1, .nic_id = 1, .mac = {}}) ==
                mb::Status::ok));
    BOOST_TEST((status(mb::AttachVolume{.volume_id = 3, .vm_id = 1, .device = Harness::blk}) ==
                mb::Status::ok));
    // A target function (NVMe/TCP, iSCSI) has no device: nothing is
    // plugged, and a known VM is all it takes.
    const mb::DeviceRef target{
        .slot = Harness::blk.slot, .type = mb::DeviceType::blk_fn, .function = 0x8003};
    BOOST_TEST(
        (status(mb::AttachVolume{.volume_id = 4,
                                 .vm_id = 1,
                                 .device = target,
                                 .interface = mb::volume_interface_iscsi}) == mb::Status::ok));
    BOOST_TEST((status(mb::AttachVolume{.volume_id = 4,
                                        .vm_id = 9,
                                        .device = target,
                                        .interface = mb::volume_interface_iscsi}) ==
                mb::Status::unknown_vm));
    BOOST_TEST(
        (status(mb::DetachVolume{.volume_id = 4, .vm_id = 1, .device = target}) == mb::Status::ok));
    BOOST_TEST(
        (status(mb::DetachDevice{.vm_id = 1,
                                 .device = Harness::nic,
                                 .timeout_s = 5,
                                 .policy = mb::DetachPolicy::force}) == mb::Status::accepted));
    BOOST_TEST(
        (status(mb::DetachVolume{.volume_id = 3,
                                 .vm_id = 1,
                                 .device = Harness::blk,
                                 .timeout_s = 5,
                                 .policy = mb::DetachPolicy::force}) == mb::Status::accepted));
    BOOST_TEST(
        (status(mb::CreateVolume{.volume_id = 1, .owner_vm = 1, .size_gib = 1}) == mb::Status::ok));
    BOOST_TEST((status(mb::CreateNetwork{.vni = 7}) == mb::Status::ok));
    // helm answers WITHDRAW_DETACH itself and never relays it.
    BOOST_TEST((status(mb::WithdrawDetach{.volume_id = 3, .vm_id = 1, .device = Harness::blk}) ==
                mb::Status::unsupported));
    // helm runs a conversion's copy once hull has checked the signature.
    BOOST_TEST((status(mb::ConvertVolume{.local_volume_id = 1,
                                         .owner_vm = 1,
                                         .network_volume_id = 2,
                                         .direction = mb::ConvertDirection::to_network,
                                         .mib_per_s = 0}) == mb::Status::ok));
    BOOST_TEST((status(mb::DestroyVm{.vm_id = 1}) == mb::Status::ok));
    BOOST_TEST(!h.supervisor.contains(1));
    BOOST_TEST((status(mb::VmExited{.vm_id = 1}) == mb::Status::malformed));
}

// --- Attach and detach (task 9) -------------------------------------------------

namespace {

auto calls(Harness& h, std::uint64_t vm) -> const std::vector<std::string>& {
    return h.launcher.logs[vm].calls;
}

auto released(const mb::Body& e) -> mb::DeviceReleased {
    return std::get<mb::DeviceReleased>(e);
}

// A harness clock the test moves by hand.
struct ManualClock {
    VmSupervisor::Clock::time_point t{};
    auto operator()() const { return t; }
};

}  // namespace

BOOST_AUTO_TEST_CASE(attach_cold_plugs_and_boots_on_the_volume,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    // A NIC first: cold-plugged, nothing boots.
    BOOST_TEST((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    auto st = mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload).value();
    BOOST_TEST((st.state == mb::VmRunState::created));
    BOOST_TEST(st.devices == 1U);
    // The volume: cold-plugged, then the VM boots from it.
    BOOST_TEST((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
    st = mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload).value();
    BOOST_TEST((st.state == mb::VmRunState::running));
    BOOST_TEST((calls(h, 1) == std::vector<std::string>{
                                   "create",
                                   "grant 11",
                                   "add ak-s3-nic-f1 /sys/bus/pci/devices/0000:03:00.1",
                                   "grant 12",
                                   "add ak-s4-blk-f0 /sys/bus/pci/devices/0000:04:00.0",
                                   "boot",
                               }));
    BOOST_TEST(h.supervisor.stats().attached == 2U);
}

// A kernel payload (harbor) needs no boot volume: the VM boots once its
// first function of any kind is cold-plugged, and later ones hot-plug.
BOOST_AUTO_TEST_CASE(a_kernel_payload_boots_on_the_first_function,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h{{.firmware = {}, .kernel = "/k", .cmdline = {}, .initramfs = "/i"}};
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    auto st = mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload).value();
    BOOST_TEST((st.state == mb::VmRunState::running));
    BOOST_TEST((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
    BOOST_TEST((calls(h, 1) == std::vector<std::string>{
                                   "create",
                                   "grant 11",
                                   "add ak-s3-nic-f1 /sys/bus/pci/devices/0000:03:00.1",
                                   "boot",
                                   "grant 12",
                                   "add ak-s4-blk-f0 /sys/bus/pci/devices/0000:04:00.0",
                               }));
}

// storage-vm-nvme task 17d: a firmware VM whose first volume is an iSCSI
// attachment (a target function: nothing plugged) waits, created, for
// helm's ISCSI_BOOT; hull then writes the firmware's fw_cfg file and
// boots it. The file exists, empty, from vm.create on.
namespace {

constexpr std::uint64_t boot_volume = 0x51;
constexpr mb::DeviceRef target_fn{.slot = 4, .type = mb::DeviceType::blk_fn, .function = 0x8000};

auto iscsi_attach(std::uint64_t volume) -> mb::AttachVolume {
    return {.volume_id = volume,
            .vm_id = 1,
            .device = target_fn,
            .interface = mb::volume_interface_iscsi};
}

auto iscsi_boot(std::uint64_t volume) -> mb::IScsiBoot {
    mb::IScsiBoot b{.vm_id = 1, .volume_id = volume, .secret = {}, .peer_secret = {}};
    std::ranges::copy(std::string_view{"Abcdefgh12345678"}, b.secret.begin());
    std::ranges::copy(std::string_view{"Zyxwvuts98765432"}, b.peer_secret.begin());
    return b;
}

auto contains(const std::vector<std::byte>& bytes, std::string_view text) -> bool {
    const std::string s{reinterpret_cast<const char*>(bytes.data()), bytes.size()};
    return s.find(text) != std::string::npos;
}

}  // namespace

BOOST_AUTO_TEST_CASE(an_iscsi_boot_volume_boots_with_its_logins,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    const auto& log = h.launcher.logs[1];
    BOOST_TEST_REQUIRE(log.run_files.contains("iscsi-boot"));
    BOOST_TEST(log.run_files.at("iscsi-boot").empty());
    // The firmware reads the file through fw_cfg.
    BOOST_TEST(
        log.config.find(
            R"("name":"opt/org.bit63.antikythera/iscsi-boot","file":"/run/vm/iscsi-boot")") !=
        std::string::npos);
    BOOST_TEST((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    BOOST_TEST((h.supervisor.attach_target(iscsi_attach(boot_volume)) == mb::Status::ok));
    auto st = mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload).value();
    BOOST_TEST((st.state == mb::VmRunState::created));
    // A second iSCSI volume is a data volume: no boot for it.
    BOOST_TEST((h.supervisor.attach_target(iscsi_attach(boot_volume + 1)) == mb::Status::ok));
    BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(boot_volume + 1)) == mb::Status::conflict));
    BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(boot_volume)) == mb::Status::ok));
    st = mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload).value();
    BOOST_TEST((st.state == mb::VmRunState::running));
    BOOST_TEST(calls(h, 1).back() == "boot");
    const auto& file = log.run_files.at("iscsi-boot");
    BOOST_TEST_REQUIRE(file.size() > 20U);
    BOOST_TEST(contains(file, "AKIB"));
    BOOST_TEST(static_cast<unsigned>(file[5]) == 1U);  // mutual CHAP
    BOOST_TEST(static_cast<unsigned>(file[6]) == 3260U % 256U);
    BOOST_TEST(static_cast<unsigned>(file[8]) == 169U);
    BOOST_TEST(static_cast<unsigned>(file[11]) == 252U);
    BOOST_TEST(contains(file, "iqn.2026-12.org.bit63.kythira:vol-00000000000000051"));
    BOOST_TEST(contains(file, "iqn.2026-12.org.bit63.kythira:vm-0000000000000001"));
    BOOST_TEST(contains(file, "Abcdefgh12345678"));
    BOOST_TEST(contains(file, "ak-storage-target"));
    BOOST_TEST(contains(file, "Zyxwvuts98765432"));
    // Once running there is nothing to boot.
    BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(boot_volume)) == mb::Status::conflict));
}

BOOST_AUTO_TEST_CASE(iscsi_boot_only_for_the_first_volume_of_a_firmware_vm,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    {
        // A volume plugged first boots the VM; the iSCSI one is data.
        Harness h;
        BOOST_TEST_REQUIRE(
            (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
        BOOST_TEST((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
        BOOST_TEST((h.supervisor.attach_target(iscsi_attach(boot_volume)) == mb::Status::ok));
        BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(boot_volume)) == mb::Status::conflict));
        BOOST_TEST(h.launcher.logs[1].run_files.at("iscsi-boot").empty());
    }
    {
        // A kernel payload has no firmware to read the settings.
        Harness h{{.firmware = {}, .kernel = "/k", .cmdline = {}, .initramfs = "/i"}};
        BOOST_TEST_REQUIRE(
            (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
        BOOST_TEST(!h.launcher.logs[1].run_files.contains("iscsi-boot"));
        BOOST_TEST((h.supervisor.attach_target(iscsi_attach(boot_volume)) == mb::Status::ok));
        BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(boot_volume)) == mb::Status::conflict));
    }
    {
        // Detached before its logins came: the VM waits for another.
        Harness h;
        BOOST_TEST_REQUIRE(
            (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
        BOOST_TEST((h.supervisor.attach_target(iscsi_attach(boot_volume)) == mb::Status::ok));
        // The boot volume holds back a plugged volume's boot.
        BOOST_TEST((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
        auto st = mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload).value();
        BOOST_TEST((st.state == mb::VmRunState::created));
        BOOST_TEST(
            (h.supervisor.detach_target({.volume_id = boot_volume,
                                         .vm_id = 1,
                                         .device = target_fn,
                                         .timeout_s = 0,
                                         .policy = mb::DetachPolicy::force}) == mb::Status::ok));
        BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(boot_volume)) == mb::Status::conflict));
        BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(0)) == mb::Status::conflict));
        BOOST_TEST((h.supervisor.iscsi_boot(
                        {.vm_id = 9, .volume_id = boot_volume, .secret = {}, .peer_secret = {}}) ==
                    mb::Status::unknown_vm));
    }
}

BOOST_AUTO_TEST_CASE(a_failed_iscsi_boot_leaves_no_logins_behind,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST((h.supervisor.attach_target(iscsi_attach(boot_volume)) == mb::Status::ok));
    h.launcher.live[1]->fake_api().fail_boot = true;
    BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(boot_volume)) == mb::Status::internal_error));
    BOOST_TEST(h.launcher.logs[1].run_files.at("iscsi-boot").empty());
    // helm's retry (a new ISCSI_BOOT) boots it.
    h.launcher.live[1]->fake_api().fail_boot = false;
    BOOST_TEST((h.supervisor.iscsi_boot(iscsi_boot(boot_volume)) == mb::Status::ok));
    // Settings that cannot be written are not booted without.
    Harness g;
    BOOST_TEST_REQUIRE(
        (g.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST((g.supervisor.attach_target(iscsi_attach(boot_volume)) == mb::Status::ok));
    g.launcher.live[1]->fail_run_files = true;
    BOOST_TEST((g.supervisor.iscsi_boot(iscsi_boot(boot_volume)) == mb::Status::internal_error));
    BOOST_TEST(std::ranges::count(calls(g, 1), std::string{"boot"}) == 0);
}

BOOST_AUTO_TEST_CASE(attach_checks_vm_inventory_and_ownership,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 2, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST((h.supervisor.attach(7, Harness::nic) == mb::Status::unknown_vm));
    // Not in the inventory, and in it but under another type.
    BOOST_TEST(
        (h.supervisor.attach(1, {.slot = 9, .type = mb::DeviceType::nic_vf, .function = 0}) ==
         mb::Status::unknown_device));
    BOOST_TEST(
        (h.supervisor.attach(1, {.slot = 3, .type = mb::DeviceType::gpu_vf, .function = 1}) ==
         mb::Status::unknown_device));
    BOOST_TEST((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    BOOST_TEST((h.supervisor.attach(2, Harness::nic) == mb::Status::conflict));
    BOOST_TEST((h.supervisor.attach(1, Harness::nic) == mb::Status::conflict));
}

BOOST_AUTO_TEST_CASE(attach_failures_undo_the_grant,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    auto& api = h.launcher.live[1]->fake_api();

    api.fail_add = VmmApiError::refused;
    BOOST_TEST((h.supervisor.attach(1, Harness::nic) == mb::Status::internal_error));
    BOOST_TEST(calls(h, 1).back() == "revoke 11");
    // The reason is kept for the agent's log, once.
    BOOST_TEST(h.supervisor.take_failure().starts_with("attach ak-s3-nic-f1: add-device refused"));
    BOOST_TEST(h.supervisor.take_failure().empty());

    // A timeout after which the VMM does list the device: it is attached.
    api.fail_add = VmmApiError::timed_out;
    BOOST_TEST((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    api.fail_add.reset();

    // The boot fails: the volume comes out of the configuration again.
    api.fail_boot = true;
    BOOST_TEST((h.supervisor.attach(1, Harness::blk) == mb::Status::internal_error));
    BOOST_TEST(calls(h, 1).back() == "revoke 12");
    BOOST_TEST(h.supervisor.take_failure().starts_with("attach ak-s4-blk-f0: boot "));
    BOOST_TEST((api.devices == std::vector<std::string>{"ak-s3-nic-f1"}));
    BOOST_TEST((mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload)->state ==
                mb::VmRunState::created));
}

BOOST_AUTO_TEST_CASE(detach_before_boot_releases_at_once,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    BOOST_TEST(
        (h.supervisor.detach(1, Harness::nic, 10, mb::DetachPolicy::force) == mb::Status::ok));
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(
        (released(events[0]) ==
         mb::DeviceReleased{.vm_id = 1, .device = Harness::nic, .reset = mb::ResetResult::ok}));
    BOOST_TEST((h.resetter.resets == std::vector<std::string>{"0000:03:00.1"}));
    BOOST_TEST(calls(h, 1).back() == "revoke 11");
    BOOST_TEST(!h.supervisor.has_pending_detaches());
    BOOST_TEST((h.supervisor.detach(1, Harness::nic, 10, mb::DetachPolicy::force) ==
                mb::Status::unknown_device));
    BOOST_TEST((h.supervisor.detach(5, Harness::nic, 10, mb::DetachPolicy::force) ==
                mb::Status::unknown_vm));
}

BOOST_AUTO_TEST_CASE(detach_waits_for_the_guest_to_eject,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    ManualClock clock;
    h.supervisor.set_clock(std::ref(clock));
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));  // boots
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));  // hot-plug
    auto& api = h.launcher.live[1]->fake_api();

    BOOST_TEST((h.supervisor.detach(1, Harness::nic, 30, mb::DetachPolicy::force) ==
                mb::Status::accepted));
    BOOST_TEST((h.supervisor.detach(1, Harness::nic, 30, mb::DetachPolicy::force) ==
                mb::Status::conflict));  // already under way
    BOOST_TEST(h.supervisor.has_pending_detaches());
    clock.t += std::chrono::seconds{10};
    BOOST_TEST(h.supervisor.poll_detaches() == 0U);
    BOOST_TEST(h.supervisor.take_events().empty());

    api.guest_ejects("ak-s3-nic-f1");
    BOOST_TEST(h.supervisor.poll_detaches() == 1U);
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST((released(events[0]).device == Harness::nic));
    BOOST_TEST(!h.supervisor.has_pending_detaches());
    BOOST_TEST(h.supervisor.stats().detached == 1U);
    BOOST_TEST(h.supervisor.stats().detach_timeouts == 0U);
    // The function can go to another VM now.
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 2, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST((h.supervisor.attach(2, Harness::nic) == mb::Status::ok));
}

BOOST_AUTO_TEST_CASE(detach_timeout_destroys_the_vm,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    ManualClock clock;
    h.supervisor.set_clock(std::ref(clock));
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    BOOST_TEST((h.supervisor.detach(1, Harness::nic, 30, mb::DetachPolicy::destroy_vm) ==
                mb::Status::accepted));
    clock.t += std::chrono::seconds{29};
    BOOST_TEST(h.supervisor.poll_detaches() == 0U);
    BOOST_TEST(h.supervisor.contains(1));
    clock.t += std::chrono::seconds{1};
    BOOST_TEST(h.supervisor.poll_detaches() == 2U);
    BOOST_TEST(!h.supervisor.contains(1));
    BOOST_TEST(h.launcher.logs[1].killed);
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 3U);
    BOOST_TEST(
        (std::get<mb::VmExited>(events[0]) == mb::VmExited{.vm_id = 1,
                                                           .exit_status = 128 + SIGKILL,
                                                           .reason = mb::ExitReason::vmm_failure}));
    BOOST_TEST((released(events[1]).device == Harness::blk));
    BOOST_TEST((released(events[2]).device == Harness::nic));
    BOOST_TEST(h.allocator.free_cores() == 4U);
    BOOST_TEST(h.supervisor.stats().detach_timeouts == 1U);
}

// `wait` reaches hull only after helm saw the guest release the volume
// (Requirement 7.2), so there is no deadline: the function is released
// whenever the guest's eject completes, however long that takes.
BOOST_AUTO_TEST_CASE(detach_wait_has_no_deadline,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    ManualClock clock;
    h.supervisor.set_clock(std::ref(clock));
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
    BOOST_TEST(
        (h.supervisor.detach(1, Harness::blk, 5, mb::DetachPolicy::wait) == mb::Status::accepted));
    clock.t += std::chrono::hours{1};
    BOOST_TEST(h.supervisor.poll_detaches() == 0U);
    BOOST_TEST(h.supervisor.contains(1));
    BOOST_TEST(h.resetter.resets.empty());
    BOOST_TEST(h.supervisor.stats().detach_timeouts == 0U);
    h.launcher.live[1]->fake_api().guest_ejects("ak-s4-blk-f0");
    BOOST_TEST(h.supervisor.poll_detaches() == 1U);
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST((released(events[0]).device == Harness::blk));
}

BOOST_AUTO_TEST_CASE(detach_timeout_forces_in_place,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    ManualClock clock;
    h.supervisor.set_clock(std::ref(clock));
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    BOOST_TEST(
        (h.supervisor.detach(1, Harness::nic, 5, mb::DetachPolicy::force) == mb::Status::accepted));
    clock.t += std::chrono::seconds{6};
    BOOST_TEST(h.supervisor.poll_detaches() == 0U);
    // Reset in place, not released: the VMM still has it open.
    BOOST_TEST((h.resetter.resets == std::vector<std::string>{"0000:03:00.1"}));
    BOOST_TEST(h.supervisor.take_events().empty());
    BOOST_TEST(h.supervisor.stats().forced_in_place == 1U);
    BOOST_TEST((h.supervisor.attach(1, Harness::nic) == mb::Status::conflict));
    // Polling again does not reset it again.
    clock.t += std::chrono::seconds{60};
    BOOST_TEST(h.supervisor.poll_detaches() == 0U);
    BOOST_TEST(h.resetter.resets.size() == 1U);

    // The guest ejects it at last: reset again (the guest may have touched
    // it since) and released.
    h.launcher.live[1]->fake_api().guest_ejects("ak-s3-nic-f1");
    BOOST_TEST(h.supervisor.poll_detaches() == 1U);
    BOOST_TEST(h.resetter.resets.size() == 2U);
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST((released(events[0]).device == Harness::nic));
}

BOOST_AUTO_TEST_CASE(destroy_and_exit_release_held_functions,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.resetter.failing.insert("0000:04:00.0");
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, Harness::nic) == mb::Status::ok));
    BOOST_TEST(
        (h.supervisor.detach(1, Harness::nic, 5, mb::DetachPolicy::force) == mb::Status::accepted));
    // Destroy while the NIC's detach is still pending.
    BOOST_TEST((h.supervisor.destroy({.vm_id = 1}) == mb::Status::ok));
    auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 2U);
    BOOST_TEST(
        (released(events[0]) ==
         mb::DeviceReleased{.vm_id = 1, .device = Harness::blk, .reset = mb::ResetResult::failed}));
    BOOST_TEST(
        (released(events[1]) ==
         mb::DeviceReleased{.vm_id = 1, .device = Harness::nic, .reset = mb::ResetResult::ok}));
    BOOST_TEST(!h.supervisor.has_pending_detaches());
    BOOST_TEST(h.supervisor.stats().reset_failures == 1U);

    // An unexpected exit: VM_EXITED, then the releases.
    h.resetter.failing.clear();
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 2, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(2, Harness::blk) == mb::Status::ok));
    h.launcher.live[2]->exit_now(0);
    BOOST_TEST(h.supervisor.poll_exits() == 1U);
    events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 2U);
    BOOST_TEST(std::holds_alternative<mb::VmExited>(events[0]));
    BOOST_TEST((released(events[1]).vm_id == 2U));
}

// helm-kvm-guests task 4: on kvm a tenant's NIC and disks are software
// boards' vfio-user functions. They attach by socket, need no VFIO group,
// and are unplugged and re-plugged when their board restarts.
namespace {

struct KvmHarness {
    KvmHarness()
        : topo{topology()},
          allocator{topo, std::vector<ak::hull::CpuId>{0, 1, 2, 3, 4, 5, 6, 7}, 8},
          inventory{std::vector<InventoryEntry>{
              {.ref = nic,
               .bdf = {},
               .iommu_group = 0,
               .reset = ResetMethod::bus,
               .kind = ak::hull::FunctionKind::vfio_user,
               .board = ak::proto::SoftwareBoard::oar_net,
               .board_function = 2},
              {.ref = blk,
               .bdf = {},
               .iommu_group = 0,
               .reset = ResetMethod::bus,
               .kind = ak::hull::FunctionKind::vfio_user,
               .board = ak::proto::SoftwareBoard::oar_blk,
               .board_function = 0},
          }},
          supervisor{allocator,
                     launcher,
                     resetter,
                     inventory,
                     {.firmware = "/fw", .kernel = {}, .cmdline = {}, .initramfs = {}}} {
        supervisor.set_vm_extras({.vsock = std::nullopt, .prefault = false, .shared_memory = true});
        supervisor.set_user_device_dir("/run/hull/boards");
    }

    static constexpr mb::DeviceRef nic{.slot = 8, .type = mb::DeviceType::nic_vf, .function = 2};
    static constexpr mb::DeviceRef blk{.slot = 9, .type = mb::DeviceType::blk_fn, .function = 0};

    CpuTopology topo;
    ResourceAllocator allocator;
    DeviceInventory inventory;
    FakeLauncher launcher;
    FakeResetter resetter;
    VmSupervisor supervisor;
};

}  // namespace

BOOST_AUTO_TEST_CASE(vfio_user_functions_attach_by_socket,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    KvmHarness h;
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST(h.launcher.logs[1].config.find(R"("shared":true)") != std::string::npos);
    BOOST_TEST((h.supervisor.attach(1, KvmHarness::nic) == mb::Status::ok));
    BOOST_TEST((h.supervisor.attach(1, KvmHarness::blk) == mb::Status::ok));
    BOOST_TEST((h.launcher.logs[1].calls ==
                std::vector<std::string>{
                    "create",
                    "grant /run/hull/boards/oar-net/function-2.sock",
                    "user ak-s8-nic-f2 /run/hull/boards/oar-net/function-2.sock",
                    "grant /run/hull/boards/oar-blk/function-0.sock",
                    "user ak-s9-blk-f0 /run/hull/boards/oar-blk/function-0.sock",
                    "boot",
                }));
    // Destroying the VM gives each socket back to root.
    BOOST_TEST((h.supervisor.destroy({.vm_id = 1}) == mb::Status::ok));
    const auto events = h.supervisor.take_events();
    BOOST_TEST(events.size() == 2U);
    const auto& calls = h.launcher.logs[1].calls;
    BOOST_TEST((std::ranges::find(calls, "revoke /run/hull/boards/oar-net/function-2.sock") !=
                calls.end()));
    BOOST_TEST((std::ranges::find(calls, "revoke /run/hull/boards/oar-blk/function-0.sock") !=
                calls.end()));
}

// storage-vm-nvme task 5: a storage VM's emulated controller is in the
// inventory, but attaching one needs StorageFunctions.
BOOST_AUTO_TEST_CASE(storage_vm_controllers_need_storage_functions,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto topo = topology();
    ResourceAllocator allocator{topo, std::vector<ak::hull::CpuId>{0, 1, 2, 3}, 8};
    constexpr mb::DeviceRef ctrl{.slot = 10, .type = mb::DeviceType::blk_fn, .function = 0};
    DeviceInventory inventory{
        std::vector<InventoryEntry>{{.ref = ctrl,
                                     .bdf = {},
                                     .iommu_group = 0,
                                     .reset = ResetMethod::bus,
                                     .kind = ak::hull::FunctionKind::storage_vm,
                                     .board = ak::proto::SoftwareBoard::oar_blk,
                                     .board_function = 0,
                                     .storage_vm = 1}}};
    FakeLauncher launcher;
    FakeResetter resetter;
    VmSupervisor supervisor{allocator,
                            launcher,
                            resetter,
                            inventory,
                            {.firmware = "/fw", .kernel = {}, .cmdline = {}, .initramfs = {}}};
    BOOST_TEST_REQUIRE(
        (supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST((supervisor.attach(1, ctrl) == mb::Status::unsupported));
    BOOST_TEST((launcher.logs[1].calls == std::vector<std::string>{"create"}));
}

namespace {

class FakeStorage final : public ak::hull::StorageFunctions {
public:
    std::vector<std::string> calls;
    std::optional<mb::Status> refuse;
    std::size_t zones_seen{0};
    bool serves{true};

    auto open(const InventoryEntry& e, ak::hull::VmId vm, std::span<const ak::hull::MemoryZone> z)
        -> std::expected<void, mb::Status> override {
        calls.push_back("open " + std::to_string(e.ref.function) + " vm " + std::to_string(vm));
        zones_seen = z.size();
        if (refuse) {
            return std::unexpected(*refuse);
        }
        return {};
    }
    auto close(const InventoryEntry& e, ak::hull::VmId vm) -> void override {
        calls.push_back("close " + std::to_string(e.ref.function) + " vm " + std::to_string(vm));
    }
    [[nodiscard]] auto socket(const InventoryEntry& e) const -> std::filesystem::path override {
        return "/run/hull/storage/relay-1/fn-" + std::to_string(e.ref.function) + ".sock";
    }
    [[nodiscard]] auto serving(const InventoryEntry& /*e*/) const -> bool override {
        return serves;
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(storage_vm_controllers_attach_through_the_relay,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto mem = std::filesystem::temp_directory_path() /
                     ("vm_supervisor_mem_" + std::to_string(::getpid()));
    std::filesystem::remove_all(mem);
    std::filesystem::create_directories(mem);
    const auto topo = topology();
    ResourceAllocator allocator{topo, std::vector<ak::hull::CpuId>{0, 1, 2, 3}, 8};
    constexpr mb::DeviceRef ctrl{.slot = 10, .type = mb::DeviceType::blk_fn, .function = 1};
    DeviceInventory inventory{
        std::vector<InventoryEntry>{{.ref = ctrl,
                                     .bdf = {},
                                     .iommu_group = 0,
                                     .reset = ResetMethod::bus,
                                     .kind = ak::hull::FunctionKind::storage_vm,
                                     .board = ak::proto::SoftwareBoard::oar_blk,
                                     .board_function = 0,
                                     .storage_vm = 1}}};
    FakeLauncher launcher;
    FakeResetter resetter;
    FakeStorage storage;
    VmSupervisor supervisor{allocator,
                            launcher,
                            resetter,
                            inventory,
                            {.firmware = "/fw", .kernel = {}, .cmdline = {}, .initramfs = {}}};
    supervisor.set_storage_functions(&storage, mem);
    // 3 GiB of RAM: two zone files, the whole of it in the configuration.
    BOOST_TEST_REQUIRE(
        (supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 3072}) == mb::Status::ok));
    BOOST_TEST(std::filesystem::file_size(mem / "vm-1" / "zone-0") == 2ULL << 30U);
    BOOST_TEST(std::filesystem::file_size(mem / "vm-1" / "zone-1") == 1ULL << 30U);
    BOOST_TEST(launcher.logs[1].config.find(R"("memory":{"size":0,"shared":true,"zones":[)") !=
               std::string::npos);

    BOOST_TEST((supervisor.attach(1, ctrl) == mb::Status::ok));
    BOOST_TEST(storage.zones_seen == 2U);
    BOOST_TEST((launcher.logs[1].calls ==
                std::vector<std::string>{"create", "grant /run/hull/storage/relay-1/fn-1.sock",
                                         "user ak-s10-blk-f1 /run/hull/storage/relay-1/fn-1.sock",
                                         "boot"}));
    BOOST_TEST((supervisor.attach(1, ctrl) == mb::Status::conflict));

    // A refusal from the storage side reaches helm as it is.
    BOOST_TEST_REQUIRE(
        (supervisor.create({.vm_id = 2, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    storage.refuse = mb::Status::insufficient_resources;
    BOOST_TEST((supervisor.destroy({.vm_id = 1}) == mb::Status::ok));
    BOOST_TEST((supervisor.attach(2, ctrl) == mb::Status::insufficient_resources));
    BOOST_TEST((launcher.logs[2].calls == std::vector<std::string>{"create"}));

    // Destroy closed the controller, released it, and removed the files.
    BOOST_TEST((std::ranges::find(storage.calls, "close 1 vm 1") != storage.calls.end()));
    const auto events = supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST((std::get<mb::DeviceReleased>(events[0]).reset == mb::ResetResult::ok));
    BOOST_TEST(resetter.resets.empty());
    BOOST_TEST(!std::filesystem::exists(mem / "vm-1"));
    BOOST_TEST((supervisor.destroy({.vm_id = 2}) == mb::Status::ok));
    BOOST_TEST(!std::filesystem::exists(mem / "vm-2"));
    std::filesystem::remove_all(mem);
}

// The storage VM brings a controller up only with its key, which helm
// sends once the attach is answered: a boot (or hot-add) made in the
// attach would wait on the relay for a controller that cannot come yet.
// Run 7 of the latency comparison timed out exactly so.
BOOST_AUTO_TEST_CASE(storage_functions_boot_once_their_controllers_serve,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto mem = std::filesystem::temp_directory_path() /
                     ("vm_supervisor_wait_" + std::to_string(::getpid()));
    std::filesystem::remove_all(mem);
    std::filesystem::create_directories(mem);
    const auto topo = topology();
    ResourceAllocator allocator{topo, std::vector<ak::hull::CpuId>{0, 1, 2, 3}, 8};
    constexpr mb::DeviceRef first{.slot = 10, .type = mb::DeviceType::blk_fn, .function = 0};
    constexpr mb::DeviceRef second{.slot = 10, .type = mb::DeviceType::blk_fn, .function = 1};
    const auto entry = [](mb::DeviceRef ref) {
        return InventoryEntry{.ref = ref,
                              .bdf = {},
                              .iommu_group = 0,
                              .reset = ResetMethod::bus,
                              .kind = ak::hull::FunctionKind::storage_vm,
                              .board = ak::proto::SoftwareBoard::oar_blk,
                              .board_function = ref.function,
                              .storage_vm = 1};
    };
    DeviceInventory inventory{std::vector<InventoryEntry>{entry(first), entry(second)}};
    FakeLauncher launcher;
    FakeResetter resetter;
    FakeStorage storage;
    VmSupervisor supervisor{allocator,
                            launcher,
                            resetter,
                            inventory,
                            {.firmware = "/fw", .kernel = {}, .cmdline = {}, .initramfs = {}}};
    supervisor.set_storage_functions(&storage, mem);
    BOOST_TEST_REQUIRE(
        (supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));

    // Answered at once; the VMM records the function but does not boot.
    storage.serves = false;
    BOOST_TEST((supervisor.attach(1, first) == mb::Status::ok));
    BOOST_TEST(
        (launcher.logs[1].calls ==
         std::vector<std::string>{"create", "grant /run/hull/storage/relay-1/fn-0.sock",
                                  "user ak-s10-blk-f0 /run/hull/storage/relay-1/fn-0.sock"}));
    BOOST_TEST(supervisor.has_pending_storage());
    BOOST_TEST(supervisor.poll_storage() == 0U);
    BOOST_TEST((mb::decode_vm_status_payload(supervisor.status({.vm_id = 1}).payload)->state ==
                mb::VmRunState::created));

    // Its controller serves: the VM boots.
    storage.serves = true;
    BOOST_TEST(supervisor.poll_storage() == 1U);
    BOOST_TEST(!supervisor.has_pending_storage());
    BOOST_TEST(launcher.logs[1].calls.back() == "boot");
    BOOST_TEST((mb::decode_vm_status_payload(supervisor.status({.vm_id = 1}).payload)->state ==
                mb::VmRunState::running));

    // A running VM's is hot-added only once served.
    storage.serves = false;
    launcher.logs[1].calls.clear();
    BOOST_TEST((supervisor.attach(1, second) == mb::Status::ok));
    BOOST_TEST((launcher.logs[1].calls ==
                std::vector<std::string>{"grant /run/hull/storage/relay-1/fn-1.sock"}));
    BOOST_TEST(supervisor.poll_storage() == 0U);
    // Detached before it was served: released without asking the VMM.
    BOOST_TEST((supervisor.detach(1, second, 5, mb::DetachPolicy::force) == mb::Status::ok));
    const auto released = supervisor.take_events();
    BOOST_TEST_REQUIRE(released.size() == 1U);
    BOOST_TEST((std::get<mb::DeviceReleased>(released[0]).device == second));
    BOOST_TEST((std::ranges::find(storage.calls, "close 1 vm 1") != storage.calls.end()));
    BOOST_TEST(!supervisor.has_pending_storage());

    BOOST_TEST((supervisor.attach(1, second) == mb::Status::ok));
    storage.serves = true;
    BOOST_TEST(supervisor.poll_storage() == 1U);
    BOOST_TEST(launcher.logs[1].calls.back() ==
               "user ak-s10-blk-f1 /run/hull/storage/relay-1/fn-1.sock");
    BOOST_TEST((supervisor.destroy({.vm_id = 1}) == mb::Status::ok));
    (void)supervisor.take_events();

    // A boot that fails once served ends the VM, with the reason kept.
    BOOST_TEST_REQUIRE(
        (supervisor.create({.vm_id = 2, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    storage.serves = false;
    BOOST_TEST((supervisor.attach(2, first) == mb::Status::ok));
    launcher.live[2]->fake_api().fail_boot = true;
    storage.serves = true;
    BOOST_TEST(supervisor.poll_storage() == 0U);
    BOOST_TEST(!supervisor.contains(2));
    BOOST_TEST(supervisor.take_failure().starts_with("boot of VM 2: "));
    const auto events = supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 2U);
    BOOST_TEST(std::holds_alternative<mb::VmExited>(events[0]));
    BOOST_TEST((std::get<mb::DeviceReleased>(events[1]).device == first));
    std::filesystem::remove_all(mem);
}

BOOST_AUTO_TEST_CASE(a_board_restart_replugs_its_functions,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    KvmHarness h;
    BOOST_TEST_REQUIRE(
        (h.supervisor.create({.vm_id = 1, .vcpus = 2, .memory_mib = 1024}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, KvmHarness::nic) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.supervisor.attach(1, KvmHarness::blk) == mb::Status::ok));
    auto& api = h.launcher.live[1]->fake_api();
    h.launcher.logs[1].calls.clear();

    // Only oar-net's function is touched.
    BOOST_TEST(h.supervisor.replug_board(ak::proto::SoftwareBoard::oar_net) == 1U);
    BOOST_TEST(h.supervisor.replug_board(ak::proto::SoftwareBoard::oar_net) == 0U);  // pending
    BOOST_TEST(h.supervisor.has_pending_replugs());
    BOOST_TEST((h.launcher.logs[1].calls == std::vector<std::string>{"remove ak-s8-nic-f2"}));
    // The guest has not ejected it yet: nothing is added back.
    BOOST_TEST(h.supervisor.poll_replugs() == 0U);
    api.guest_ejects("ak-s8-nic-f2");
    BOOST_TEST(h.supervisor.poll_replugs() == 1U);
    BOOST_TEST(!h.supervisor.has_pending_replugs());
    // The board's new socket is the VM's again before the VMM reconnects.
    const auto& calls = h.launcher.logs[1].calls;
    BOOST_TEST_REQUIRE(calls.size() >= 2U);
    BOOST_TEST(calls[calls.size() - 2] == "grant /run/hull/boards/oar-net/function-2.sock");
    BOOST_TEST(calls.back() == "user ak-s8-nic-f2 /run/hull/boards/oar-net/function-2.sock");
    BOOST_TEST(h.supervisor.take_events().empty());  // the VM still holds it

    // A re-add the VMM refuses releases the function so helm faults it.
    BOOST_TEST(h.supervisor.replug_board(ak::proto::SoftwareBoard::oar_blk) == 1U);
    api.guest_ejects("ak-s9-blk-f0");
    api.fail_add = VmmApiError::refused;
    BOOST_TEST(h.supervisor.poll_replugs() == 0U);
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST((released(events[0]).device == KvmHarness::blk));
}

// storage-vm-nvme task 20b (Requirement 20.2-20.3): CREATE_VM's direct
// drives are cold-plugged with the VM, never attached or detached on
// their own, and released through the drive pool, which sanitizes each
// before its DEVICE_RELEASED.
namespace {

class FakeDrives final : public ak::hull::DirectDriveHost {
public:
    std::set<std::uint16_t> ready_functions;  // of slot 9
    std::vector<std::pair<std::uint16_t, std::uint64_t>> taken_by;
    std::vector<std::tuple<std::uint16_t, std::uint64_t, bool>> released_by;
    std::vector<mb::Body> pending;
    int resends{0};

    [[nodiscard]] auto ready(const InventoryEntry& d) const -> bool override {
        return ready_functions.contains(d.ref.function);
    }
    auto taken(const InventoryEntry& d, std::uint64_t vm) -> void override {
        ready_functions.erase(d.ref.function);
        taken_by.emplace_back(d.ref.function, vm);
    }
    auto released(const InventoryEntry& d, std::uint64_t vm, bool reset_ok) -> void override {
        released_by.emplace_back(d.ref.function, vm, reset_ok);
    }
    auto poll() -> bool override { return !pending.empty(); }
    [[nodiscard]] auto take_events() -> std::vector<mb::Body> override {
        return std::exchange(pending, {});
    }
    auto resend_states() -> void override {
        ++resends;
        pending.emplace_back(mb::DirectDriveEvent{.slot = 9,
                                                  .state = mb::DirectDriveState::ready,
                                                  .function = 0,
                                                  .size_bytes = 0,
                                                  .serial = {},
                                                  .firmware = {},
                                                  .model = {}});
    }
};

struct DriveHarness {
    DriveHarness()
        : topo{topology()},
          allocator{topo, std::vector<ak::hull::CpuId>{0, 1, 2, 3, 4, 5, 6, 7}, 8},
          inventory{std::vector<InventoryEntry>{
              {.ref = Harness::blk, .bdf = "0000:04:00.0", .iommu_group = 12},
              {.ref = d0, .bdf = "0000:09:00.0", .iommu_group = 21},
              {.ref = d1, .bdf = "0000:0a:00.0", .iommu_group = 22},
          }},
          supervisor{allocator,
                     launcher,
                     resetter,
                     inventory,
                     {.firmware = "/fw", .kernel = {}, .cmdline = {}, .initramfs = {}}} {
        drives.ready_functions = {0, 1};
        supervisor.set_direct_drives(&drives);
    }

    static constexpr mb::DeviceRef d0{.slot = 9, .type = mb::DeviceType::nvme_drive, .function = 0};
    static constexpr mb::DeviceRef d1{.slot = 9, .type = mb::DeviceType::nvme_drive, .function = 1};

    auto create(std::uint64_t vm, std::vector<mb::DeviceRef> refs) -> mb::Status {
        return supervisor.create(
            {.vm_id = vm, .vcpus = 2, .memory_mib = 1024, .drives = std::move(refs)});
    }

    CpuTopology topo;
    ResourceAllocator allocator;
    DeviceInventory inventory;
    FakeLauncher launcher;
    FakeResetter resetter;
    FakeDrives drives;
    VmSupervisor supervisor;
};

}  // namespace

BOOST_AUTO_TEST_CASE(create_cold_plugs_its_direct_drives,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    DriveHarness h;
    BOOST_TEST_REQUIRE((h.create(1, {DriveHarness::d0, DriveHarness::d1}) == mb::Status::ok));
    BOOST_TEST((h.launcher.logs[1].calls ==
                std::vector<std::string>{
                    "create", "grant 21", "add ak-s9-nvme-f0 /sys/bus/pci/devices/0000:09:00.0",
                    "grant 22", "add ak-s9-nvme-f1 /sys/bus/pci/devices/0000:0a:00.0"}));
    BOOST_TEST((h.drives.taken_by ==
                std::vector<std::pair<std::uint16_t, std::uint64_t>>{{0, 1}, {1, 1}}));
    auto st = mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload).value();
    BOOST_TEST(st.devices == 2U);
    BOOST_TEST((st.state == mb::VmRunState::created));  // it still boots from its volume
    BOOST_TEST((h.supervisor.attach(1, Harness::blk) == mb::Status::ok));
    st = mb::decode_vm_status_payload(h.supervisor.status({.vm_id = 1}).payload).value();
    BOOST_TEST((st.state == mb::VmRunState::running));
}

BOOST_AUTO_TEST_CASE(create_checks_each_direct_drive,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    DriveHarness h;
    // Not one of the inventory's drives.
    const mb::DeviceRef other{.slot = 9, .type = mb::DeviceType::nvme_drive, .function = 7};
    BOOST_TEST((h.create(1, {other}) == mb::Status::unknown_device));
    // Not ready (sanitizing or held).
    h.drives.ready_functions = {1};
    BOOST_TEST((h.create(1, {DriveHarness::d1, DriveHarness::d0}) == mb::Status::conflict));
    BOOST_TEST(h.launcher.logs.empty());  // checked before anything starts
    // Another VM's.
    BOOST_TEST_REQUIRE((h.create(1, {DriveHarness::d1}) == mb::Status::ok));
    h.drives.ready_functions.insert(1);  // even if the pool said ready
    BOOST_TEST((h.create(2, {DriveHarness::d1}) == mb::Status::conflict));
    BOOST_TEST(!h.launcher.logs.contains(2));

    // A host without the drive pool has none to give.
    Harness plain;
    BOOST_TEST((plain.supervisor.create(
                    {.vm_id = 3, .vcpus = 2, .memory_mib = 1024, .drives = {DriveHarness::d0}}) ==
                mb::Status::unsupported));
}

BOOST_AUTO_TEST_CASE(a_failed_drive_plug_undoes_the_create,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    DriveHarness h;
    h.launcher.fail_add_next = true;
    BOOST_TEST((h.create(1, {DriveHarness::d0, DriveHarness::d1}) == mb::Status::internal_error));
    const auto& calls = h.launcher.logs[1].calls;
    BOOST_TEST_REQUIRE(calls.size() == 5U);
    BOOST_TEST(calls[3] == "revoke 21");
    BOOST_TEST(calls[4] == "revoke 22");
    BOOST_TEST(h.launcher.logs[1].destroyed);
    BOOST_TEST(h.drives.taken_by.empty());  // the VM never ran: still ready, no sanitize
    // Its allocation is free again.
    BOOST_TEST((h.create(1, {DriveHarness::d0}) == mb::Status::ok));
}

BOOST_AUTO_TEST_CASE(direct_drives_come_and_go_only_with_their_vm,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    DriveHarness h;
    BOOST_TEST_REQUIRE((h.create(1, {DriveHarness::d0}) == mb::Status::ok));
    BOOST_TEST_REQUIRE((h.create(2, {}) == mb::Status::ok));
    BOOST_TEST((h.supervisor.attach(2, DriveHarness::d1) == mb::Status::unsupported));
    BOOST_TEST((h.supervisor.detach(1, DriveHarness::d0, 5, mb::DetachPolicy::force) ==
                mb::Status::unsupported));

    // Its end: the drive is reset and handed to the pool, which sends its
    // DEVICE_RELEASED after the sanitize.
    BOOST_TEST((h.supervisor.destroy({.vm_id = 1}) == mb::Status::ok));
    BOOST_TEST(h.resetter.resets == std::vector<std::string>{"0000:09:00.0"});
    BOOST_TEST((h.drives.released_by ==
                std::vector<std::tuple<std::uint16_t, std::uint64_t, bool>>{{0, 1, true}}));
    BOOST_TEST(h.supervisor.take_events().empty());
    h.drives.pending.emplace_back(
        mb::DeviceReleased{.vm_id = 1, .device = DriveHarness::d0, .reset = mb::ResetResult::ok});
    BOOST_TEST(h.supervisor.poll_drives());
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST((released(events[0]).device == DriveHarness::d0));

    // A failed reset goes to the pool too, which holds the drive.
    h.drives.ready_functions = {1};
    h.resetter.failing.insert("0000:0a:00.0");
    BOOST_TEST_REQUIRE((h.create(3, {DriveHarness::d1}) == mb::Status::ok));
    h.launcher.live[3]->exit_now(0);
    BOOST_TEST(h.supervisor.poll_exits() == 1U);
    BOOST_TEST((std::get<2>(h.drives.released_by.back()) == false));
    BOOST_TEST(h.supervisor.stats().reset_failures == 1U);

    h.supervisor.resend_drive_states();
    BOOST_TEST(h.drives.resends == 1);
    BOOST_TEST(std::holds_alternative<mb::DirectDriveEvent>(h.supervisor.take_events().back()));
}
