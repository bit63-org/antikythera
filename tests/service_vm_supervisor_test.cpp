// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/hull-host-agent/ task 12b: the service VM's initrd, its
// image check, the plan a layout makes against hull.conf's allow-list and
// the drives' serials, and the supervisor's state machine (launch, boot,
// exit and restart with backoff, fence, stop and start) with a fake
// launcher.

#define BOOST_TEST_MODULE service_vm_supervisor_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/initrd_cpio.hpp"
#include "hull/measured_boot.hpp"
#include "hull/service_vm_supervisor.hpp"
#include "proto/host_image.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace proto = ak::proto;
namespace mb = ak::helm::mailbox;
using ak::hull::HelmImageError;
using ak::hull::LaunchError;
using ak::hull::LaunchFailure;
using ak::hull::ServiceDrive;
using ak::hull::ServiceVmLost;
using ak::hull::ServiceVmLostReason;
using ak::hull::ServiceVmPlan;
using ak::hull::ServiceVmSupervisor;
using ak::hull::ServiceVmUp;
using ak::test::unit_timeout_seconds;
using Kind = proto::ServiceKind;
using RunState = mb::ServiceVmRunState;

BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<HelmImageError>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(HelmImageError)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<RunState>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(ServiceVmLostReason)
BOOST_TEST_DONT_PRINT_LOG_VALUE(Kind)

namespace {

auto text(std::span<const std::byte> b, std::size_t at, std::size_t n) -> std::string {
    std::string s;
    for (std::size_t i = 0; i < n; ++i) {
        s.push_back(static_cast<char>(b[at + i]));
    }
    return s;
}

auto pad4(std::size_t n) -> std::size_t {
    return (n + 3U) & ~std::size_t{3};
}

struct CpioRecord {
    std::uint32_t mode{0};
    std::string name;
    std::string data;
};

// Reads a newc archive back, as the kernel's unpacker does.
auto read_cpio(std::span<const std::byte> b) -> std::vector<CpioRecord> {
    std::vector<CpioRecord> out;
    std::size_t at = 0;
    for (;;) {
        BOOST_REQUIRE(at + 110 <= b.size());
        BOOST_REQUIRE(text(b, at, 6) == "070701");
        const auto field = [&](std::size_t i) {
            return static_cast<std::uint32_t>(
                std::stoul(text(b, at + 6 + (8 * i), 8), nullptr, 16));
        };
        CpioRecord r;
        r.mode = field(1U);
        const auto size = field(6U);
        const auto name_size = field(11U);
        BOOST_TEST(field(2U) == 0U);  // uid
        BOOST_TEST(field(5U) == 0U);  // mtime
        r.name = text(b, at + 110, name_size - 1);
        BOOST_TEST(static_cast<char>(b[at + 110 + name_size - 1]) == '\0');
        at = pad4(at + 110 + name_size);
        r.data = text(b, at, size);
        at = pad4(at + size);
        if (r.name == "TRAILER!!!") {
            BOOST_TEST(at == b.size());
            return out;
        }
        out.push_back(std::move(r));
    }
}

}  // namespace

BOOST_AUTO_TEST_SUITE(initrd)

BOOST_AUTO_TEST_CASE(the_initrd_holds_the_frame_at_kythiras_path,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    std::vector<std::byte> frame;
    for (int i = 0; i < 0x2b; ++i) {  // odd length, so the data is padded
        frame.push_back(static_cast<std::byte>(0x41 + (i % 26)));
    }
    const auto archive = ak::hull::service_vm_initrd(frame);
    BOOST_TEST(archive.size() % 4 == 0U);
    const auto records = read_cpio(archive);
    BOOST_REQUIRE(records.size() == 2U);
    BOOST_TEST(records[0].name == "kythira");
    BOOST_TEST(records[0].mode == 040755U);
    BOOST_TEST(records[1].name == "kythira/host-provisioning");
    BOOST_TEST(records[1].mode == 0100444U);
    BOOST_TEST(records[1].data == text(frame, 0, frame.size()));
    // Nothing but the entries decides the bytes.
    BOOST_TEST((ak::hull::service_vm_initrd(frame) == archive));
}

// host-model-profiles task 6: a helm guest's initrd carries the model
// profile's helm section beside the image's helm.conf.
BOOST_AUTO_TEST_CASE(the_helm_guest_initrd_holds_the_model_section,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::string model = "slot 1 vsock:1057 8 20 10 30\n";
    const auto bytes = std::as_bytes(std::span{model});
    const auto archive = ak::hull::helm_guest_initrd(bytes);
    BOOST_TEST(archive.size() % 4 == 0U);
    const auto records = read_cpio(archive);
    BOOST_REQUIRE(records.size() == 4U);
    BOOST_TEST(records[0].name == "etc");
    BOOST_TEST(records[1].name == "etc/ak");
    BOOST_TEST(records[2].name == "etc/ak/helm.conf.d");
    for (std::size_t i = 0; i < 3; ++i) {
        BOOST_TEST(records[i].mode == 040755U);
    }
    BOOST_TEST(records[3].name == "etc/ak/helm.conf.d/model.conf");
    BOOST_TEST(records[3].mode == 0100444U);
    BOOST_TEST(records[3].data == model);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

constexpr ak::hull::KeyId image_key_id = 7;

struct Signed {
    std::vector<std::byte> descriptor;
    std::vector<std::byte> image;
};

auto make_image(proto::HostImageKind kind, Kind service = Kind::khold) -> Signed {
    Signed s;
    for (int i = 0; i < 1000; ++i) {
        s.image.push_back(static_cast<std::byte>(i * 3));
    }
    proto::HostImage h;
    h.key_id = image_key_id;
    h.image_version = 2;
    h.size = s.image.size();
    h.kind = kind;
    h.digest = ak::hull::sha256(s.image).value();
    if (kind == proto::HostImageKind::service_vm) {
        h.service = service;
    }
    s.descriptor = proto::encode_host_image(h).value();
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    proto::set_host_image_signature(s.descriptor,
                                    signer.sign(proto::host_image_signed_bytes(s.descriptor)));
    return s;
}

auto error_of(const Signed& s) -> std::optional<HelmImageError> {
    const std::array k{ak::test::controller_key(image_key_id, ak::test::rfc_test1_public)};
    const auto keys = ak::hull::SignatureVerifier::create(k).value();
    const auto r = ak::hull::verify_service_vm_image(s.descriptor, s.image, keys, Kind::khold);
    return r ? std::nullopt : std::optional{r.error()};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(image)

BOOST_AUTO_TEST_CASE(only_a_signed_service_vm_image_verifies,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(!error_of(make_image(proto::HostImageKind::service_vm)).has_value());
    BOOST_TEST(error_of(make_image(proto::HostImageKind::storage_vm)) ==
               HelmImageError::wrong_kind);
    auto t = make_image(proto::HostImageKind::service_vm);
    t.image[9] ^= std::byte{1};
    BOOST_TEST(error_of(t) == HelmImageError::wrong_digest);
    // Signed for the S3 service: never started as khold.
    BOOST_TEST(error_of(make_image(proto::HostImageKind::service_vm, Kind::s3_storage)) ==
               HelmImageError::wrong_service);
}

BOOST_AUTO_TEST_CASE(the_image_boots_with_the_frame_as_its_initrd,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    ServiceVmPlan plan;
    plan.line.service = Kind::s3_storage;
    plan.image = "/.extra/sysext/service-vm-s3_storage.raw";
    const auto p = ak::hull::service_vm_payload(plan, "/run/hull/service-vm/initrd");
    BOOST_TEST(p.firmware.empty());
    BOOST_TEST(p.kernel == plan.image);
    BOOST_TEST(p.cmdline.empty());
    BOOST_TEST(p.initramfs == fs::path{"/run/hull/service-vm/initrd"});
    BOOST_TEST(ak::hull::service_vm_vm_id(Kind::khold) == 0xFFFF'FFFF'FFFF'FF31U);
    BOOST_TEST(ak::hull::is_helm_guest_vm_id(ak::hull::service_vm_vm_id(Kind::s3_storage)));
    BOOST_TEST(proto::service_vm_sideband_vsock_port(Kind::khold) == 1057U);
}

BOOST_AUTO_TEST_SUITE_END()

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

auto add_vf(const fs::path& sysfs, const std::string& pf, int index, const std::string& vf,
            std::uint32_t group) -> void {
    add_function(sysfs, vf, group);
    fs::create_symlink("../" + vf,
                       sysfs / "devices/pci0000:00" / pf / ("virtfn" + std::to_string(index)));
}

struct Host {
    Host() {
        fs::remove_all(sysfs);
        add_function(sysfs, "0000:5e:00.0", 50);
        add_function(sysfs, "0000:5f:00.0", 51);
        add_function(sysfs, "0000:60:00.0", 52);
        add_function(sysfs, "0000:61:00.0", 52);  // shares 52
        add_function(sysfs, "0000:41:00.0", 60);  // the PF
        add_vf(sysfs, "0000:41:00.0", 3, "0000:41:00.4", 63);
        add_function(sysfs, "0000:42:00.1", 70);  // a whole port
        allow.drives = {"0000:5e:00.0", "0000:5f:00.0", "0000:60:00.0", "0000:61:00.0"};
        allow.vf_parents = {"0000:41:00.0"};
        allow.ports = {"0000:42:00.1"};
        allow.tpm_nv = std::pair{0x01c20000U, 0x01c200ffU};
    }
    Host(const Host&) = delete;
    auto operator=(const Host&) -> Host& = delete;
    Host(Host&&) = delete;
    auto operator=(Host&&) -> Host& = delete;
    ~Host() { fs::remove_all(sysfs); }

    [[nodiscard]] auto plan(const std::string& layout_text) const
        -> std::expected<std::vector<ServiceVmPlan>, ak::hull::LayoutFailure> {
        const auto layout = ak::hull::parse_service_layout(layout_text);
        BOOST_REQUIRE_MESSAGE(layout.has_value(), (layout ? "" : layout.error().reason));
        return ak::hull::plan_service_vms(*layout, allow, drives, cpus, sysfs);
    }
    [[nodiscard]] auto refusal(const std::string& layout_text) const -> std::string {
        const auto p = plan(layout_text);
        return p ? std::string{} : std::to_string(p.error().line) + ": " + p.error().reason;
    }

    fs::path sysfs{fs::temp_directory_path() / ("service_vm_sys_" + std::to_string(::getpid()))};
    ak::hull::ServiceVmAllowList allow;
    std::vector<ServiceDrive> drives{{.bdf = "0000:5e:00.0", .serial = "S1"},
                                     {.bdf = "0000:5f:00.0", .serial = "S2"},
                                     {.bdf = "0000:60:00.0", .serial = "S3"},
                                     {.bdf = "0000:61:00.0", .serial = "S4"}};
    std::vector<ak::hull::CpuId> cpus{8, 9, 10, 11, 12};
};

const std::string khold =
    "service-vm khold cpus 8-10 mem 8192M drives S2,S1 net vf 0000:41:00.0/3\n";
const std::string s3 =
    "service-vm s3_storage cpus 11-12 mem 6144M drives S3 net port 0000:42:00.1\n";

}  // namespace

BOOST_AUTO_TEST_SUITE(plans)

BOOST_AUTO_TEST_CASE(a_layout_plans_against_the_allow_list_and_serials,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const Host h;
    // S3 shares its group with S4, so this layout uses only S1 and S2 ...
    const auto only_khold = h.plan(khold);
    BOOST_REQUIRE_MESSAGE(only_khold.has_value(), (only_khold ? "" : only_khold.error().reason));
    BOOST_REQUIRE(only_khold->size() == 1U);
    const auto& k = (*only_khold)[0];
    BOOST_TEST(k.service() == Kind::khold);
    BOOST_REQUIRE(k.functions.size() == 3U);
    // ... in the line's order, matched by serial.
    BOOST_TEST(k.functions[0].device_id == "ak-khold-drive-0");
    BOOST_TEST(k.functions[0].bdf == "0000:5f:00.0");
    BOOST_TEST(k.functions[0].iommu_group == 51U);
    BOOST_TEST(k.functions[1].bdf == "0000:5e:00.0");
    BOOST_TEST(k.functions[2].device_id == "ak-khold-net");
    BOOST_TEST(k.functions[2].bdf == "0000:41:00.4");  // virtfn3
    BOOST_TEST(k.functions[2].iommu_group == 63U);
    BOOST_TEST(!k.tpm.has_value());
    BOOST_TEST(k.image == fs::path{"/.extra/sysext/service-vm-khold.raw"});
    const auto a = ak::hull::service_vm_allocation(k);
    BOOST_TEST(a.vm_id == ak::hull::service_vm_vm_id(Kind::khold));
    BOOST_TEST(a.vcpus == 3U);
    BOOST_TEST(a.hugepages == 8U);
    BOOST_TEST((ak::hull::held_functions(*only_khold) ==
                std::vector<std::string>{"0000:5f:00.0", "0000:5e:00.0", "0000:41:00.4"}));
    BOOST_TEST(ak::hull::vf_function("0000:41:00.0", 3, h.sysfs).value_or("") == "0000:41:00.4");
    BOOST_TEST(!ak::hull::vf_function("0000:41:00.0", 4, h.sysfs).has_value());
}

BOOST_AUTO_TEST_CASE(an_s3_vm_gets_the_tpm_range,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Host h;
    h.drives.pop_back();  // S4's drive is not allow-listed here
    h.allow.drives.pop_back();
    fs::remove_all(h.sysfs / "kernel/iommu_groups/52/devices/0000:61:00.0");
    const auto p = h.plan(khold + s3);
    BOOST_REQUIRE_MESSAGE(p.has_value(), (p ? "" : p.error().reason));
    BOOST_REQUIRE(p->size() == 2U);
    const auto& s = (*p)[1];
    BOOST_TEST(s.service() == Kind::s3_storage);
    BOOST_REQUIRE(s.tpm.has_value());
    BOOST_TEST(s.tpm->nv_first == 0x01c20000U);
    BOOST_TEST(s.tpm->nv_last == 0x01c200ffU);
    BOOST_TEST(s.functions.back().bdf == "0000:42:00.1");
    BOOST_TEST(ak::hull::service_vm_allocation(s).hugepages == 6U);

    h.allow.tpm_nv.reset();
    BOOST_TEST(h.refusal(s3).find("2: ") == std::string::npos);  // one line: line 1
    BOOST_TEST(h.refusal(s3).find("service-vm-tpm") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(refuses_a_layout_that_does_not_fit,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Host h;
    // S3's drive shares an IOMMU group.
    BOOST_TEST(h.refusal(s3).find("1: 0000:60:00.0") == 0U);
    BOOST_TEST(h.refusal("service-vm khold cpus 8 mem 512M drives S9 net port 0000:42:00.1\n")
                   .find("no allow-listed drive has serial S9") != std::string::npos);
    BOOST_TEST(h.refusal("service-vm khold cpus 7 mem 512M drives S1 net port 0000:42:00.1\n")
                   .find("CPU 7") != std::string::npos);
    BOOST_TEST(h.refusal("service-vm khold cpus 8 mem 512M drives S1 net port 0000:41:00.0\n")
                   .find("not an allow-listed service-vm-net port") != std::string::npos);
    BOOST_TEST(h.refusal("service-vm khold cpus 8 mem 512M drives S1 net vf 0000:42:00.1/0\n")
                   .find("not an allow-listed service-vm-net vf parent") != std::string::npos);
    BOOST_TEST(h.refusal("service-vm khold cpus 8 mem 512M drives S1 net vf 0000:41:00.0/7\n")
                   .find("no VF 7 of 0000:41:00.0") != std::string::npos);
    // The second line is the one named.
    BOOST_TEST(h.refusal("service-vm khold cpus 8 mem 512M drives S1 net port 0000:42:00.1\n"
                         "service-vm s3_storage cpus 9 mem 512M drives S2 net vf 0000:41:00.0/9\n")
                   .find("2: ") == 0U);
    // Two drives with one serial, or a drive hull.conf does not list.
    h.drives[1].serial = "S1";
    BOOST_TEST(h.refusal(khold).find("report serial S1") != std::string::npos);
    h.drives[1] = {.bdf = "0000:99:00.0", .serial = "S2"};
    BOOST_TEST(h.refusal(khold).find("not in hull.conf's allow-list") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

struct VmLog {
    std::vector<std::string> calls;
};

class FakeVm final : public ak::hull::ServiceVm {
public:
    FakeVm(Kind s, VmLog& log) : _s{s}, _log{&log}, _fd{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)} {}
    FakeVm(const FakeVm&) = delete;
    auto operator=(const FakeVm&) -> FakeVm& = delete;
    FakeVm(FakeVm&&) = delete;
    auto operator=(FakeVm&&) -> FakeVm& = delete;
    ~FakeVm() override {
        _log->calls.emplace_back("gone");
        ::close(_fd);
    }

    bool up{false};

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    [[nodiscard]] auto booted() -> bool override { return up; }
    [[nodiscard]] auto vsock_socket() const -> fs::path override {
        return "/run/hull/vm-" + std::string{proto::to_string(_s)} + "/vsock";
    }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return 4000; }
    auto revoke_all() -> void override { _log->calls.emplace_back("revoke"); }
    auto kill() -> void override { _log->calls.emplace_back("kill"); }
    [[nodiscard]] auto wait() -> std::expected<int, int> override {
        _log->calls.emplace_back("wait");
        return 9;
    }
    auto exit_now() -> void { static_cast<void>(::eventfd_write(_fd, 1)); }

private:
    Kind _s;
    VmLog* _log;
    int _fd;
};

class FakeLauncher final : public ak::hull::ServiceVmLauncher {
public:
    std::deque<VmLog> history;
    std::map<Kind, FakeVm*> live;
    std::vector<Kind> launches;
    int fail{0};

    auto launch(const ServiceVmPlan& plan)
        -> std::expected<std::unique_ptr<ak::hull::ServiceVm>, LaunchFailure> override {
        launches.push_back(plan.service());
        if (fail > 0) {
            --fail;
            return std::unexpected(LaunchFailure{.error = LaunchError::jail, .detail = {}});
        }
        auto v = std::make_unique<FakeVm>(plan.service(), history.emplace_back());
        live[plan.service()] = v.get();
        return v;
    }
};

using namespace std::chrono_literals;

auto plan_of(Kind s) -> ServiceVmPlan {
    ServiceVmPlan p;
    p.line.service = s;
    p.line.cpus = {8};
    p.line.memory_mib = 1024;
    return p;
}

struct Harness {
    Harness()
        : supervisor{{.vms = {plan_of(Kind::khold), plan_of(Kind::s3_storage)},
                      .retry = 1s,
                      .max_retry = 4s,
                      .stable = 60s},
                     launcher} {
        supervisor.set_clock([this] { return now; });
    }
    auto exit(Kind s) -> void {
        launcher.live.at(s)->exit_now();
        launcher.live.erase(s);
    }
    FakeLauncher launcher;
    ServiceVmSupervisor supervisor;
    ServiceVmSupervisor::Clock::time_point now{};
};

}  // namespace

BOOST_AUTO_TEST_SUITE(supervisor)

BOOST_AUTO_TEST_CASE(starts_every_vm_and_reports_it_up,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(h.supervisor.state(Kind::khold) == std::optional{RunState::restarting});
    BOOST_TEST(h.supervisor.poll());
    BOOST_TEST((h.launcher.launches == std::vector{Kind::khold, Kind::s3_storage}));
    BOOST_TEST(h.supervisor.take_launches().size() == 2U);
    BOOST_TEST(h.supervisor.fds().size() == 2U);
    h.launcher.live.at(Kind::khold)->up = true;
    BOOST_TEST(h.supervisor.poll());
    BOOST_TEST(h.supervisor.state(Kind::khold) == std::optional{RunState::running});
    BOOST_TEST(h.supervisor.state(Kind::s3_storage) == std::optional{RunState::restarting});
    const auto events = h.supervisor.take_events();
    BOOST_REQUIRE(events.size() == 1U);
    const auto& up = std::get<ServiceVmUp>(events[0]);
    BOOST_TEST(up.service == Kind::khold);
    BOOST_TEST(!up.restarted);
    BOOST_TEST(up.vsock_socket == fs::path{"/run/hull/vm-khold/vsock"});
    BOOST_TEST(!h.supervisor.poll());  // nothing new
}

BOOST_AUTO_TEST_CASE(an_exit_restarts_with_a_doubling_backoff,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    (void)h.supervisor.poll();
    h.launcher.live.at(Kind::khold)->up = true;
    (void)h.supervisor.poll();
    (void)h.supervisor.take_events();
    const auto expect_restart_after = [&h](std::chrono::seconds wait) {
        h.exit(Kind::khold);
        BOOST_TEST(h.supervisor.poll());
        const auto events = h.supervisor.take_events();
        BOOST_REQUIRE(events.size() == 1U);
        const auto& lost = std::get<ServiceVmLost>(events[0]);
        BOOST_TEST(lost.service == Kind::khold);
        BOOST_TEST(lost.reason == ServiceVmLostReason::exited);
        BOOST_TEST(lost.wait_status == 9);
        BOOST_TEST(h.supervisor.state(Kind::khold) == std::optional{RunState::restarting});
        const auto before = h.launcher.launches.size();
        h.now += wait - 1ms;
        (void)h.supervisor.poll();
        BOOST_TEST(h.launcher.launches.size() == before);
        h.now += 1ms;
        (void)h.supervisor.poll();
        BOOST_TEST(h.launcher.launches.size() == before + 1);
        h.launcher.live.at(Kind::khold)->up = true;
        (void)h.supervisor.poll();
        const auto up = h.supervisor.take_events();
        BOOST_REQUIRE(up.size() == 1U);
        BOOST_TEST(std::get<ServiceVmUp>(up[0]).restarted);
    };
    expect_restart_after(1s);
    expect_restart_after(2s);
    expect_restart_after(4s);
    expect_restart_after(4s);  // max_retry
    BOOST_TEST(h.supervisor.restarts(Kind::khold) == 4U);
    // The VMM was reaped before its functions went back.
    const auto& calls = h.launcher.history.front().calls;
    BOOST_TEST((std::vector<std::string>(calls.begin(), calls.begin() + 4) ==
                std::vector<std::string>{"kill", "wait", "revoke", "gone"}));
    // Up a minute: the backoff starts over.
    h.now += 60s;
    expect_restart_after(1s);
}

BOOST_AUTO_TEST_CASE(a_failed_launch_backs_off_too,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.launcher.fail = 3;
    (void)h.supervisor.poll();  // khold and s3 fail
    const auto attempts = h.supervisor.take_launches();
    BOOST_REQUIRE(attempts.size() == 2U);
    BOOST_TEST(attempts[0].failure.has_value());
    BOOST_TEST(h.supervisor.stats().launch_failures == 2U);
    BOOST_REQUIRE(h.supervisor.deadline().has_value());
    BOOST_TEST((*h.supervisor.deadline() == h.now + 1s));
    h.now += 1s;
    (void)h.supervisor.poll();  // khold fails again, s3 starts
    BOOST_TEST(h.launcher.live.contains(Kind::s3_storage));
    h.now += 1s;
    (void)h.supervisor.poll();
    BOOST_TEST(!h.launcher.live.contains(Kind::khold));  // its wait is 2 s now
    h.now += 1s;
    (void)h.supervisor.poll();
    BOOST_TEST(h.launcher.live.contains(Kind::khold));
}

BOOST_AUTO_TEST_CASE(a_vm_that_stops_beating_is_fenced,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    (void)h.supervisor.poll();
    h.launcher.live.at(Kind::s3_storage)->up = true;
    (void)h.supervisor.poll();
    (void)h.supervisor.take_events();
    // 60 s of grace from boot, then three 5 s beats.
    h.now += 59s;
    (void)h.supervisor.poll();
    h.supervisor.note_heartbeat(Kind::s3_storage);
    h.supervisor.note_heartbeat(Kind::khold);  // not booted: ignored
    BOOST_TEST(h.supervisor.stats().heartbeats == 1U);
    h.now += 15s;
    (void)h.supervisor.poll();
    BOOST_TEST(h.supervisor.take_events().empty());
    h.now += 1ms;
    (void)h.supervisor.poll();
    const auto events = h.supervisor.take_events();
    BOOST_REQUIRE(events.size() == 1U);
    BOOST_TEST(std::get<ServiceVmLost>(events[0]).reason == ServiceVmLostReason::fenced);
    BOOST_TEST(h.supervisor.stats().fences == 1U);
}

BOOST_AUTO_TEST_CASE(stop_keeps_it_down_until_start,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    (void)h.supervisor.poll();
    h.launcher.live.at(Kind::khold)->up = true;
    (void)h.supervisor.poll();
    (void)h.supervisor.take_events();
    BOOST_TEST(h.supervisor.stop(Kind::khold));
    // Reaped by the time stop() returns.
    const auto& calls = h.launcher.history.front().calls;
    BOOST_TEST((calls == std::vector<std::string>{"kill", "wait", "revoke", "gone"}));
    BOOST_TEST(h.supervisor.state(Kind::khold) == std::optional{RunState::stopped});
    const auto events = h.supervisor.take_events();
    BOOST_REQUIRE(events.size() == 1U);
    BOOST_TEST(std::get<ServiceVmLost>(events[0]).reason == ServiceVmLostReason::stopped);
    BOOST_TEST(h.supervisor.restarts(Kind::khold) == 0U);  // asked for: not a restart
    h.now += 10min;
    (void)h.supervisor.poll();
    BOOST_TEST(h.launcher.launches.size() == 2U);
    BOOST_TEST(h.supervisor.start(Kind::khold));
    (void)h.supervisor.poll();
    BOOST_TEST(h.launcher.launches.size() == 3U);
    BOOST_TEST(h.supervisor.state(Kind::khold) == std::optional{RunState::restarting});
    // One still booting stops too; a service with no VM is refused.
    BOOST_TEST(h.supervisor.stop(Kind::s3_storage));
    BOOST_TEST(h.supervisor.state(Kind::s3_storage) == std::optional{RunState::stopped});
    ServiceVmSupervisor none{{}, h.launcher};
    BOOST_TEST(!none.stop(Kind::khold));
    BOOST_TEST(!none.start(Kind::khold));
    BOOST_TEST(!none.state(Kind::khold).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
