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

#include <algorithm>
#include <array>
#include <cstdint>
#include <chrono>
#include <cstdio>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/measured_boot.hpp"
#include "hull/storage_vm_supervisor.hpp"
#include "hull/tenant_memory.hpp"
#include "proto/host_image.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace proto = ak::proto;
using ak::hull::HelmFunction;
using ak::hull::HelmImageError;
using ak::hull::LaunchError;
using ak::hull::LaunchFailure;
using ak::hull::MemoryZone;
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

BOOST_AUTO_TEST_CASE(the_image_boots_with_its_command_line,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    ak::hull::StorageVmRule rule;
    rule.number = 2;
    rule.slot = 9;
    rule.functions = 16;
    rule.memory_mib = 4096;
    rule.image = "/.extra/sysext/storage-vm.raw";
    const auto p = ak::hull::storage_vm_payload(rule);
    BOOST_TEST(p.firmware.empty());
    BOOST_TEST(p.kernel == rule.image);
    BOOST_TEST(p.initramfs.empty());
    BOOST_TEST(p.cmdline == "ak.storage_vm=2 ak.slot=9 ak.functions=16 hugepages=1024");
    // What the storage VM reads back from it.
    const auto boot = proto::parse_storage_vm_cmdline("console=ttyS0 " + p.cmdline);
    BOOST_REQUIRE(boot.has_value());
    BOOST_TEST(boot->number == 2);
    BOOST_TEST(boot->slot == 9);
    BOOST_TEST(boot->functions == 16);
    BOOST_TEST(!boot->server_id.has_value());

    // With this server's ID and the storage network's address (task 10).
    auto ip = proto::parse_storage_vm_ip("10.0.0.5/24");
    BOOST_REQUIRE(ip && proto::set_storage_vm_gateway(*ip, "10.0.0.1"));
    rule.net.ips = {*ip};
    const auto net = ak::hull::storage_vm_payload(rule, 77);
    BOOST_TEST(net.cmdline ==
               "ak.storage_vm=2 ak.slot=9 ak.functions=16 ak.server_id=77 "
               "ak.ip=10.0.0.5/24 ak.gw=10.0.0.1 hugepages=1024");
    const auto back = proto::parse_storage_vm_cmdline(net.cmdline);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(back->server_id.value_or(0) == 77U);
    BOOST_TEST((back->ips == rule.net.ips));
    BOOST_TEST(!back->target);

    // The storage VM serving the host's storage target (task 17).
    rule.target = true;
    const auto target = ak::hull::storage_vm_payload(rule, 77);
    BOOST_TEST(target.cmdline.find(" ak.target=1 hugepages=1024") != std::string::npos);
    const auto served = proto::parse_storage_vm_cmdline(target.cmdline);
    BOOST_REQUIRE(served.has_value());
    BOOST_TEST(served->target);
    rule.target = false;

    // hull.conf's `blank-drives format` (harbor and the bench).
    rule.net.ips.clear();
    rule.format_blank_drives = true;
    const auto blank = ak::hull::storage_vm_payload(rule);
    BOOST_TEST(blank.cmdline ==
               "ak.storage_vm=2 ak.slot=9 ak.functions=16 ak.format_blank=1 hugepages=1024");
    BOOST_TEST(proto::parse_storage_vm_cmdline(blank.cmdline).value().format_blank);
    rule.format_blank_drives = false;

    // A BlueField-2 host's storage VM: helm's Ethernet sideband (Requirement 19).
    rule.ether_sideband = true;
    const auto ether = ak::hull::storage_vm_payload(rule);
    BOOST_TEST(ether.cmdline ==
               "ak.storage_vm=2 ak.slot=9 ak.functions=16 ak.sideband=ether hugepages=1024");
    BOOST_TEST(proto::parse_storage_vm_cmdline(ether.cmdline).value().ether_sideband);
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
    BOOST_TEST(ak::hull::window_device_id(7) == "ak-win-7");
    // Windows sit past segment 0, the storage VM's own devices, one per
    // device slot after each segment's host bridge.
    using ak::hull::WindowAddress;
    BOOST_TEST((ak::hull::window_address(1) == WindowAddress{.segment = 1, .device = 1}));
    BOOST_TEST((ak::hull::window_address(31) == WindowAddress{.segment = 1, .device = 31}));
    BOOST_TEST((ak::hull::window_address(32) == WindowAddress{.segment = 2, .device = 1}));
    BOOST_TEST((ak::hull::window_address(ak::hull::max_storage_vm_windows) ==
                WindowAddress{.segment = 2, .device = 31}));
    // Doorbells after them, up to the last segment, for 64 functions.
    BOOST_TEST(ak::hull::doorbell_device_id(5) == "ak-db-5");
    BOOST_TEST((ak::hull::doorbell_address(0) == WindowAddress{.segment = 3, .device = 1}));
    BOOST_TEST((ak::hull::doorbell_address(31) == WindowAddress{.segment = 4, .device = 1}));
    BOOST_TEST((ak::hull::doorbell_address(63) ==
                WindowAddress{.segment = ak::hull::storage_vm_pci_segments - 1, .device = 2}));
    BOOST_TEST(ak::hull::storage_vm_controller_port(3) == 4099U);
    BOOST_TEST(ak::hull::storage_vm_controller_port(0) > ak::hull::storage_vm_sideband_port);
    const StorageVmRule rule{.number = 2, .cpus = {6, 7, 8}, .memory_mib = 3000};
    const auto a = ak::hull::storage_vm_allocation(rule);
    BOOST_TEST(a.vm_id == ak::hull::storage_vm_vm_id(2));
    BOOST_TEST(a.vcpus == 3U);
    BOOST_TEST(a.hugepages == 3U);
}

namespace {

// PCI functions under bus/pci/devices with their IOMMU groups, as sysfs
// lays them out.
auto add_function(const fs::path& sysfs, const std::string& bdf, std::uint32_t group) -> void {
    const auto dir = sysfs / "devices/pci0000:00" / bdf;
    fs::create_directories(dir);
    fs::create_directories(sysfs / "bus/pci/devices");
    fs::create_symlink(dir, sysfs / "bus/pci/devices" / bdf);
    const auto gdir = sysfs / "kernel/iommu_groups" / std::to_string(group);
    fs::create_directories(gdir / "devices");
    fs::create_symlink(dir, gdir / "devices" / bdf);
    fs::create_symlink(gdir, dir / "iommu_group");
}

}  // namespace

BOOST_AUTO_TEST_CASE(plans_check_every_pci_function_is_alone,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto sysfs = fs::temp_directory_path() / ("storage_vm_sys_" + std::to_string(::getpid()));
    fs::remove_all(sysfs);
    add_function(sysfs, "0000:05:00.0", 40);
    add_function(sysfs, "0000:06:00.0", 41);
    add_function(sysfs, "0000:07:00.0", 42);
    add_function(sysfs, "0000:07:00.1", 42);  // shares 42
    ak::hull::KvmConfig config;
    config.storage_vms.push_back(
        {.number = 1,
         .cpus = {6, 7, 8},
         .slot = 10,
         .functions = 4,
         .drives = {"0000:05:00.0"},
         .net = {.kind = ak::hull::StorageNetKind::pci, .bdf = "0000:06:00.0", .vlan = 0}});
    config.storage_vms.push_back(
        {.number = 2,
         .cpus = {9, 10, 11},
         .slot = 11,
         .functions = 4,
         .drives = {},
         .net = {.kind = ak::hull::StorageNetKind::oar_net_vlan, .bdf = {}, .vlan = 40}});
#if !AK_CARDLESS_HOSTS
    // oar-net's VLAN function is a kvm host's: a storage-only build refuses
    // it by name, then plans the bluefield2 kind alone.
    const auto no_vlan = ak::hull::storage_vm_plans(config.storage_vms, sysfs, "/run/hull/boards");
    BOOST_TEST_REQUIRE(!no_vlan.has_value());
    BOOST_TEST(no_vlan.error().find("built without AK_CARDLESS_HOSTS") != std::string::npos,
               no_vlan.error());
    config.storage_vms.pop_back();
#endif
    const auto plans = ak::hull::storage_vm_plans(config.storage_vms, sysfs, "/run/hull/boards");
    BOOST_TEST_REQUIRE(plans.has_value(), plans.error());
    BOOST_TEST_REQUIRE(plans->size() == (AK_CARDLESS_HOSTS ? 2U : 1U));
    const auto& one = (*plans)[0].functions;
    BOOST_TEST_REQUIRE(one.size() == 2U);
    BOOST_TEST(
        (one[0] ==
         HelmFunction{.device_id = "ak-sv1-drive-0", .bdf = "0000:05:00.0", .iommu_group = 40}));
    BOOST_TEST((one[1] ==
                HelmFunction{.device_id = "ak-sv1-net", .bdf = "0000:06:00.0", .iommu_group = 41}));
#if AK_CARDLESS_HOSTS
    // oar-net's VLAN function is its socket.
    const auto& two = (*plans)[1].functions;
    BOOST_TEST_REQUIRE(two.size() == 1U);
    BOOST_TEST(two[0].device_id == "ak-sv2-net");
    BOOST_TEST(two[0].socket == fs::path{"/run/hull/boards/oar-net/storage-2.sock"});
#endif
    // A drive that shares its group is refused, by name.
    config.storage_vms[0].drives.emplace_back("0000:07:00.0");
    const auto bad = ak::hull::storage_vm_plans(config.storage_vms, sysfs, "/run/hull/boards");
    BOOST_TEST_REQUIRE(!bad.has_value());
    BOOST_TEST(bad.error().starts_with("ak-sv1-drive-1 0000:07:00.0"), bad.error());
    fs::remove_all(sysfs);
}

BOOST_AUTO_TEST_CASE(doorbells_are_made_once_and_kept,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto dir = fs::temp_directory_path() / ("storage_vm_db_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir);
    const StorageVmRule rule{.number = 2, .cpus = {6, 7, 8}, .slot = 4, .functions = 2};
    const auto devices = ak::hull::prepare_doorbells(dir, rule, ::getgid());
    BOOST_TEST_REQUIRE(devices.has_value());
    BOOST_TEST_REQUIRE(devices->size() == 3U);
    const auto& d1 = (*devices)[1];
    BOOST_TEST(d1.id == "ak-db-1");
    BOOST_TEST(d1.file == dir / "sv-2" / "fn-1");
    BOOST_TEST(d1.size == ak::hull::storage_vm_doorbell_size);
    BOOST_TEST(d1.segment == 3U);
    BOOST_TEST(d1.device == 2U);
    BOOST_TEST(fs::file_size(d1.file) == ak::hull::storage_vm_doorbell_size);
    // The record table is its own device, past the doorbells.
    const auto& rec = (*devices)[2];
    BOOST_TEST(rec.id == "ak-rec");
    BOOST_TEST(rec.file == dir / "sv-2" / "records");
    BOOST_TEST(rec.file == ak::hull::record_file(dir, 2));
    BOOST_TEST(rec.size == ak::proto::storage_vm_record_table_size);
    BOOST_TEST(rec.segment == 5U);
    BOOST_TEST(rec.device == 31U);
    BOOST_TEST(fs::file_size(rec.file) == ak::proto::storage_vm_record_table_size);
    BOOST_TEST(((fs::status(rec.file).permissions() & fs::perms::mask) ==
                (fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read |
                 fs::perms::group_write)));
    BOOST_TEST(((fs::status(d1.file).permissions() & fs::perms::mask) ==
                (fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read |
                 fs::perms::group_write)));
    // A tenant's doorbell survives the storage VM's next launch.
    {
        std::FILE* f = std::fopen(d1.file.c_str(), "r+b");
        BOOST_TEST_REQUIRE(f != nullptr);
        BOOST_TEST(std::fputs("db", f) >= 0);
        BOOST_TEST(std::fclose(f) == 0);
    }
    BOOST_TEST_REQUIRE(ak::hull::prepare_doorbells(dir, rule, ::getgid()).has_value());
    std::array<char, 2> head{};
    {
        std::FILE* f = std::fopen(d1.file.c_str(), "rb");
        BOOST_TEST_REQUIRE(f != nullptr);
        BOOST_TEST(std::fread(head.data(), 1, head.size(), f) == head.size());
        BOOST_TEST(std::fclose(f) == 0);
    }
    BOOST_TEST((head == std::array<char, 2>{'d', 'b'}));
    BOOST_TEST(fs::file_size(d1.file) == ak::hull::storage_vm_doorbell_size);
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(doorbells_are_in_the_configuration,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const ak::hull::Allocation a{.vm_id = 1, .vcpus = 1, .cpus = {4}, .hugepages = 1};
    const ak::hull::BootPayload payload{
        .firmware = {}, .kernel = "/k", .cmdline = {}, .initramfs = {}};
    const auto j = ak::hull::vm_config_json(
        a, payload,
        {.ivshmem = {{.id = "ak-db-0", .file = "/d/0", .size = 16384, .segment = 3, .device = 1},
                     {.id = "ak-db-1", .file = "/d/1", .size = 16384, .segment = 3, .device = 2}}});
    BOOST_TEST(j.find(R"(,"ivshmem":[{"path":"/d/0","size":16384,"id":"ak-db-0","pci_segment":3,)"
                      R"("pci_device_id":1},{"path":"/d/1","size":16384,"id":"ak-db-1",)"
                      R"("pci_segment":3,"pci_device_id":2}])") != std::string::npos,
               j);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(supervisor)

namespace {

struct VmLog {
    std::vector<std::string> calls;
    std::uint64_t memlock{0};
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
    bool refuse_memlock{false};
    std::size_t refuse_after{SIZE_MAX};  // adds that succeed before refusing

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    [[nodiscard]] auto booted() -> bool override { return up; }
    [[nodiscard]] auto add_window(std::uint32_t window, const fs::path& file, std::uint64_t size)
        -> bool override {
        _log->calls.push_back("add " + std::to_string(window) + " " + file.string() + " " +
                              std::to_string(size));
        if (refuse_after == 0) {
            return false;
        }
        if (refuse_after != SIZE_MAX) {
            --refuse_after;
        }
        return !refuse_windows;
    }
    [[nodiscard]] auto remove_window(std::uint32_t window) -> bool override {
        _log->calls.push_back("remove " + std::to_string(window));
        return !refuse_windows;
    }
    [[nodiscard]] auto set_memlock(std::uint64_t bytes) -> bool override {
        if (refuse_memlock) {
            return false;
        }
        _log->memlock = bytes;
        return true;
    }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return 3000 + _n; }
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
// Storage VM 1's memlock with no windows: its 4 GiB and the margin.
constexpr std::uint64_t base_memlock = 4 * gib + ak::hull::storage_vm_memlock_margin;

auto one(const char* file, std::uint64_t size) -> std::vector<MemoryZone> {
    return {MemoryZone{.id = "ak-mem0", .file = file, .size = size}};
}

struct Harness {
    Harness()
        : supervisor{{.vms = {{.rule = {.number = 1, .cpus = {6, 7, 8}, .slot = 4},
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
    auto& log = *h.launcher.logs.at(1);
    // 12 GiB of tenant RAM: two zones, two windows.
    const auto zones = ak::hull::tenant_memory_plan("/run/hull/mem", tenant_a, 12 * gib);
    const auto ids = h.supervisor.open_window(1, tenant_a, zones);
    BOOST_TEST_REQUIRE(ids.has_value());
    BOOST_TEST((*ids == std::vector<std::uint32_t>{1, 2}));
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, zones) == ids));
    BOOST_TEST(h.supervisor.window_holders(1, tenant_a) == 2U);
    BOOST_TEST(
        (log.calls == std::vector<std::string>{"add 1 /run/hull/mem/vm-16/zone-0 8589934592",
                                               "add 2 /run/hull/mem/vm-16/zone-1 4294967296"}));
    BOOST_TEST(log.memlock == base_memlock + 12 * gib);
    // Another tenant takes the next free IDs.
    BOOST_TEST(
        (h.supervisor.open_window(1, tenant_b, one("/b", gib)) == std::vector<std::uint32_t>{3}));
    BOOST_TEST(log.memlock == base_memlock + 13 * gib);
    BOOST_TEST(h.supervisor.close_window(1, tenant_a).has_value());
    BOOST_TEST(log.calls.size() == 3U);  // one controller still holds it
    BOOST_TEST(h.supervisor.close_window(1, tenant_a).has_value());
    BOOST_TEST((std::vector<std::string>{log.calls.end() - 2, log.calls.end()} ==
                std::vector<std::string>{"remove 2", "remove 1"}));
    BOOST_TEST(log.memlock == base_memlock + gib);
    BOOST_TEST(h.supervisor.window_holders(1, tenant_a) == 0U);
    BOOST_TEST((h.supervisor.close_window(1, tenant_a).error() == WindowError::not_open));
    // Freed IDs are reused.
    BOOST_TEST(
        (h.supervisor.open_window(1, tenant_a, one("/a", gib)) == std::vector<std::uint32_t>{1}));
    BOOST_TEST((h.supervisor.memory_gid(1) == std::optional<gid_t>{3001}));
    BOOST_TEST((h.supervisor.memory_gid(9) == std::nullopt));
}

BOOST_AUTO_TEST_CASE(windows_are_checked, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    BOOST_TEST((h.supervisor.open_window(9, tenant_a, one("/f", gib)).error() ==
                WindowError::unknown_storage_vm));
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, one("/f", 3 * gib)).error() ==
                WindowError::bad_size));
    BOOST_TEST(
        (h.supervisor.open_window(1, tenant_a, one("/f", 0)).error() == WindowError::bad_size));
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, std::vector<MemoryZone>{}).error() ==
                WindowError::bad_size));
    const std::vector<MemoryZone> many(17, MemoryZone{.id = "z", .file = "/z", .size = gib});
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, many).error() == WindowError::bad_size));
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, one("/f", gib)).has_value());
    BOOST_TEST(
        (h.supervisor.open_window(1, tenant_a, one("/g", gib)).error() == WindowError::mismatch));
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, one("/f", 2 * gib)).error() ==
                WindowError::mismatch));
    // A VMM that refuses: nothing is counted.
    h.launcher.live.at(1)->refuse_windows = true;
    BOOST_TEST((h.supervisor.open_window(1, tenant_b, one("/b", gib)).error() == WindowError::vmm));
    BOOST_TEST(h.supervisor.window_holders(1, tenant_b) == 0U);
    BOOST_TEST(h.supervisor.stats().window_failures == 1U);
    // One it will not remove stays, unheld, and is reused.
    BOOST_TEST((h.supervisor.close_window(1, tenant_a).error() == WindowError::vmm));
    h.launcher.live.at(1)->refuse_windows = false;
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, one("/f", gib)).has_value());
    BOOST_TEST(h.supervisor.window_holders(1, tenant_a) == 1U);
    BOOST_TEST(std::ranges::count(h.launcher.logs.at(1)->calls, "add 1 /f 1073741824") == 1);
}

BOOST_AUTO_TEST_CASE(a_tenant_gets_all_its_windows_or_none,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    auto& vm = *h.launcher.live.at(1);
    auto& log = *h.launcher.logs.at(1);
    const auto zones = ak::hull::tenant_memory_plan("/m", tenant_a, 12 * gib);
    // The second window is refused: the first comes out again.
    vm.refuse_after = 1;
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, zones).error() == WindowError::vmm));
    BOOST_TEST(
        (log.calls == std::vector<std::string>{"add 1 /m/vm-16/zone-0 8589934592",
                                               "add 2 /m/vm-16/zone-1 4294967296", "remove 1"}));
    BOOST_TEST(log.memlock == base_memlock);
    // No memlock, no windows.
    vm.refuse_after = SIZE_MAX;
    vm.refuse_memlock = true;
    log.calls.clear();
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, zones).error() == WindowError::vmm));
    BOOST_TEST(log.calls.empty());
    vm.refuse_memlock = false;
    BOOST_TEST((h.supervisor.open_window(1, tenant_a, zones) == std::vector<std::uint32_t>{1, 2}));
}

BOOST_AUTO_TEST_CASE(window_ids_run_out, *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    const std::vector<MemoryZone> sixteen(16, MemoryZone{.id = "z", .file = "/z", .size = gib});
    for (ak::hull::VmId t = 0x20; t < 0x23; ++t) {
        BOOST_TEST(h.supervisor.open_window(1, t, sixteen).has_value());  // 48 used
    }
    BOOST_TEST((h.supervisor.open_window(1, 0x23, sixteen).error() == WindowError::full));
    BOOST_TEST((h.supervisor.open_window(1, 0x23, std::span{sixteen}.first(14)).value().back() ==
                ak::hull::max_storage_vm_windows));
}

BOOST_AUTO_TEST_CASE(a_window_opened_while_booting_is_added_once_up,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, one("/f", gib)).has_value());
    BOOST_TEST(h.launcher.logs.at(1)->calls.empty());
    h.boot(1);
    BOOST_TEST((h.launcher.logs.at(1)->calls == std::vector<std::string>{"add 1 /f 1073741824"}));
    BOOST_TEST(h.launcher.logs.at(1)->memlock == base_memlock + gib);
}

BOOST_AUTO_TEST_CASE(an_exit_is_reaped_and_restarted_with_its_windows,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, one("/f", gib)).has_value());
    static_cast<void>(h.supervisor.take_events());
    auto* first = h.launcher.logs.at(1);

    h.launcher.live.at(1)->exit_now();
    BOOST_TEST(h.supervisor.poll());
    // Killed, reaped, and only then the drives' groups back.
    BOOST_TEST((first->calls ==
                std::vector<std::string>{"add 1 /f 1073741824", "kill", "wait", "revoke", "gone"}));
    BOOST_TEST(!h.supervisor.state(1).has_value());
    auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(std::get<StorageVmLost>(events[0]).number == 1);
    BOOST_TEST(h.supervisor.stats().exits == 1U);
    // Not before the retry time.
    static_cast<void>(h.supervisor.take_launches());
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
    // Both launches are reported for the log, the failed one with why.
    const auto attempts = h.supervisor.take_launches();
    BOOST_TEST_REQUIRE(attempts.size() == 2U);
    BOOST_TEST(attempts[0].number == 1);
    BOOST_TEST(attempts[0].failure.has_value());
    BOOST_TEST(!attempts[1].failure.has_value());
    BOOST_TEST(!h.supervisor.retry_deadline().has_value());
    h.boot(1);
    // Back, recovering, with the tenant's window there again.
    BOOST_TEST((h.supervisor.state(1) == std::optional{State::recovering}));
    BOOST_TEST((h.launcher.logs.at(1)->calls == std::vector<std::string>{"add 1 /f 1073741824"}));
    events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(std::get<StorageVmUp>(events[0]).restarted);
    BOOST_TEST(h.supervisor.window_holders(1, tenant_a) == 1U);
    h.supervisor.note_recovered(1);
    BOOST_TEST((h.supervisor.state(1) == std::optional{State::running}));
}

// Task 11: a storage VM that stops beating is fenced and restarted.
BOOST_AUTO_TEST_CASE(a_silent_storage_vm_is_fenced,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    using std::chrono::seconds;
    Harness h;
    static_cast<void>(h.supervisor.poll());
    h.supervisor.note_heartbeat(1);  // not booted yet: ignored
    BOOST_TEST(h.supervisor.stats().heartbeats == 0U);
    h.boot(1);
    static_cast<void>(h.supervisor.take_events());
    // The first beat may take the 60 s grace.
    BOOST_TEST_REQUIRE(h.supervisor.retry_deadline().has_value());
    BOOST_TEST((*h.supervisor.retry_deadline() > h.now + seconds{59}));
    h.now += seconds{59};
    static_cast<void>(h.supervisor.poll());
    BOOST_TEST(h.supervisor.state(1).has_value());
    h.supervisor.note_heartbeat(1);
    // Then one every 5 s keeps it up...
    for (int i = 0; i < 10; ++i) {
        h.now += seconds{5};
        static_cast<void>(h.supervisor.poll());
        h.supervisor.note_heartbeat(1);
    }
    BOOST_TEST(h.supervisor.stats().fences == 0U);
    BOOST_TEST(h.supervisor.state(1).has_value());
    // ...and three missed fence it: killed, reaped, a fault to report.
    h.now += seconds{15};
    static_cast<void>(h.supervisor.poll());
    BOOST_TEST(h.supervisor.state(1).has_value());  // at the limit, not past it
    h.now += seconds{1};
    BOOST_TEST(h.supervisor.poll());
    BOOST_TEST(!h.supervisor.state(1).has_value());
    BOOST_TEST(h.supervisor.stats().fences == 1U);
    auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    const auto& lost = std::get<StorageVmLost>(events[0]);
    BOOST_TEST(lost.number == 1);
    BOOST_TEST(lost.slot == 4);
    BOOST_TEST((lost.reason == ak::hull::StorageVmLostReason::fenced));
    // Restarted after the retry, with a fresh grace.
    h.now += seconds{1};
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    BOOST_TEST((h.supervisor.state(1) == std::optional{State::recovering}));
    h.now += seconds{30};
    static_cast<void>(h.supervisor.poll());
    BOOST_TEST(h.supervisor.state(1).has_value());
    // Storage VM 2 never booted: nothing has answered, so nothing fenced it.
    BOOST_TEST(h.supervisor.stats().fences == 1U);
}

BOOST_AUTO_TEST_CASE(a_planned_restart_relaunches_at_once,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(!h.supervisor.restart(1));  // not launched yet
    static_cast<void>(h.supervisor.poll());
    h.boot(1);
    BOOST_TEST(h.supervisor.open_window(1, tenant_a, one("/f", gib)).has_value());
    static_cast<void>(h.supervisor.take_events());
    const auto launches = h.launcher.launches.size();
    BOOST_TEST(h.supervisor.restart(1));
    BOOST_TEST(h.supervisor.stats().planned_restarts == 1U);
    auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(events.size() == 1U);
    BOOST_TEST(
        (std::get<StorageVmLost>(events[0]).reason == ak::hull::StorageVmLostReason::planned));
    // No retry wait: the next poll launches it again, windows kept.
    static_cast<void>(h.supervisor.poll());
    BOOST_TEST(h.launcher.launches.size() == launches + 1);
    h.boot(1);
    BOOST_TEST((h.launcher.logs.at(1)->calls == std::vector<std::string>{"add 1 /f 1073741824"}));
    BOOST_TEST(!h.supervisor.restart(9));
}

BOOST_AUTO_TEST_SUITE_END()
