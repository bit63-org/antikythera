// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/hull-host-agent/ task 3 (Requirements 3.1, 4.1, 4.4, 5.1,
// 5.2, 5.3): the allow-list parser, discovery, SR-IOV VF creation,
// vfio-pci binding and the IOMMU group check against a fake sysfs tree, the inventory file, the
// server ID sources and the compiled-in controller keys; and hull-init end to end, exec'ing a
// stand-in agent that records its arguments.

#define BOOST_TEST_MODULE host_setup_test
#include <boost/test/unit_test.hpp>

#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <map>
#include <expected>
#include <array>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "hull/helm_supervisor.hpp"
#include "hull/host_setup.hpp"
#include "proto/provisioning.hpp"
#include "hull/software_board.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace mb = ak::helm::mailbox;
using namespace ak::hull;
using ak::test::unit_timeout_seconds;

BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<mb::ServerId>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(ServerIdSource)
BOOST_TEST_DONT_PRINT_LOG_VALUE(ResetMethod)
BOOST_TEST_DONT_PRINT_LOG_VALUE(mb::DeviceType)

namespace {

constexpr std::string_view good_config = R"(# hull.conf
mailbox 1af4:10ff
slot 0 port 0000:00:01.0 type nic_vf id 8086:1889   # E810 VFs
slot 1 port 0000:00:02.0 type blk_fn id 1b36:0010
server-id cmdline
)";

auto reason(std::string_view text) -> std::string {
    const auto r = parse_host_config(text);
    return r ? std::string{"accepted"} : r.error().reason;
}

auto slurp(const fs::path& p) -> std::string {
    std::ifstream in{p};
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

// A sysfs tree with PCI devices under root ports, the way the kernel lays
// it out: the real directories under devices/pci0000:00/, links to them in
// bus/pci/devices/, IOMMU groups under kernel/iommu_groups/.
class FakeSysfs {
public:
    FakeSysfs() {
        const auto* tc = boost::unit_test::framework::current_test_case().p_name->c_str();
        _root = fs::temp_directory_path() /
                ("ak_host_setup_test_" + std::to_string(::getpid()) + "_" + tc);
        fs::remove_all(_root);
        fs::create_directories(_root / "bus/pci/devices");
        fs::create_directories(_root / "bus/pci/drivers/vfio-pci");
        fs::create_directories(_root / "bus/pci/drivers/ixgbevf");
        touch("bus/pci/drivers_probe");
        touch("bus/pci/drivers/ixgbevf/unbind");
    }
    FakeSysfs(const FakeSysfs&) = delete;
    auto operator=(const FakeSysfs&) -> FakeSysfs& = delete;
    FakeSysfs(FakeSysfs&&) = delete;
    auto operator=(FakeSysfs&&) -> FakeSysfs& = delete;
    ~FakeSysfs() {
        std::error_code ec;
        fs::remove_all(_root, ec);
    }

    void touch(const fs::path& rel) const {
        fs::create_directories((_root / rel).parent_path());
        std::ofstream{_root / rel};
    }

    // `parent` is the real path below devices/ of the port (empty for a
    // device on the root complex).
    void device(const std::string& bdf, const fs::path& parent, std::string_view id,
                std::uint32_t group, bool vf = false, std::string_view driver = {}) const {
        const auto rel = fs::path{"devices/pci0000:00"} / parent / bdf;
        const auto dir = _root / rel;
        fs::create_directories(dir);
        std::ofstream{dir / "vendor"} << "0x" << id.substr(0, 4) << "\n";
        std::ofstream{dir / "device"} << "0x" << id.substr(5) << "\n";
        std::ofstream{dir / "driver_override"} << "";
        fs::create_symlink(fs::path{"../../.."} / rel, _root / "bus/pci/devices" / bdf);
        const auto gdir = _root / "kernel/iommu_groups" / std::to_string(group) / "devices";
        fs::create_directories(gdir);
        fs::create_symlink(dir, gdir / bdf);
        fs::create_symlink(_root / "kernel/iommu_groups" / std::to_string(group),
                           dir / "iommu_group");
        if (vf) {
            fs::create_symlink(dir.parent_path(), dir / "physfn");
        }
        if (!driver.empty()) {
            fs::create_symlink(_root / "bus/pci/drivers" / driver, dir / "driver");
        }
    }

    // The standard host: a mailbox, two VFs and a PF below port 01.0 (only
    // the VFs match slot 0), one block function below port 02.0, and a
    // matching VF below an unlisted port 03.0.
    void standard_host() const {
        device("0000:00:1f.0", {}, "1af4:10ff", 1, false, "vfio-pci");
        device("0000:00:01.0", {}, "8086:7a38", 2);
        device("0000:01:00.0", "0000:00:01.0", "8086:1592", 3);
        device("0000:01:01.1", "0000:00:01.0", "8086:1889", 5, true, "vfio-pci");
        device("0000:01:01.0", "0000:00:01.0", "8086:1889", 4, true, "vfio-pci");
        device("0000:00:02.0", {}, "8086:7a39", 6);
        device("0000:02:00.0", "0000:00:02.0", "1b36:0010", 7, false, "vfio-pci");
        device("0000:00:03.0", {}, "8086:7a3a", 8);
        device("0000:03:00.1", "0000:00:03.0", "8086:1889", 9, true);
    }

    // Makes the standard host's PF (0000:01:00.0, 8086:1592, below port
    // 01.0) an SR-IOV PF bound to vfio-pci with `total` VFs possible and
    // `current` made. The fake cannot make VFs appear; the standard host
    // already has the two the slot line expects.
    void sriov_pf(unsigned total, unsigned current) const {
        const fs::path dir = _root / "devices/pci0000:00/0000:00:01.0/0000:01:00.0";
        fs::create_symlink(_root / "bus/pci/drivers/vfio-pci", dir / "driver");
        std::ofstream{dir / "sriov_totalvfs"} << total << "\n";
        std::ofstream{dir / "sriov_numvfs"} << current << "\n";
        touch("module/vfio_pci/parameters/enable_sriov");
    }

    [[nodiscard]] auto root() const -> const fs::path& { return _root; }

private:
    fs::path _root;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(host_config, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(parses_the_allow_list) {
    const auto c = parse_host_config(good_config);
    BOOST_TEST_REQUIRE(c.has_value());
    BOOST_TEST((c->mailbox == PciId{.vendor = 0x1af4, .device = 0x10ff}));
    BOOST_TEST_REQUIRE(c->slots.size() == 2U);
    BOOST_TEST(c->slots[0].slot == 0U);
    BOOST_TEST(c->slots[0].port == "0000:00:01.0");
    BOOST_TEST(c->slots[0].type == mb::DeviceType::nic_vf);
    BOOST_TEST((c->slots[0].id == PciId{.vendor = 0x8086, .device = 0x1889}));
    BOOST_TEST(c->slots[1].type == mb::DeviceType::blk_fn);
    BOOST_TEST(c->server_id_source == ServerIdSource::cmdline);

    const auto f = parse_host_config("mailbox 1af4:10ff\nserver-id file /etc/hull/server-id\n");
    BOOST_TEST_REQUIRE(f.has_value());
    BOOST_TEST(f->slots.empty());
    BOOST_TEST(f->server_id_source == ServerIdSource::file);
    const auto part = parse_host_config("mailbox 1af4:10ff\nserver-id partition\n");
    BOOST_TEST_REQUIRE(part.has_value());
    BOOST_TEST(part->server_id_source == ServerIdSource::partition);
    // An HTTP-booted host: helm answers on the mailbox link.
    const auto asked = parse_host_config("mailbox 1af4:1041 packet\nserver-id mailbox\n");
    BOOST_REQUIRE(asked.has_value());
    BOOST_TEST(asked->server_id_source == ServerIdSource::mailbox);
    BOOST_TEST(f->server_id_file == fs::path{"/etc/hull/server-id"});
    BOOST_TEST(parse_host_config("\tmailbox\t1af4:10ff  \n\n# x\nserver-id cmdline").has_value());
}

// dpu-profiles Requirement 2, fallback: the host port under its kernel
// driver as the mailbox.
BOOST_AUTO_TEST_CASE(parses_a_packet_mailbox) {
    const auto c = parse_host_config("mailbox 15b3:a2d6 packet\nserver-id cmdline\n");
    BOOST_TEST_REQUIRE(c.has_value());
    BOOST_TEST((c->mailbox == PciId{.vendor = 0x15b3, .device = 0xa2d6}));
    BOOST_TEST(c->mailbox_packet);
    BOOST_TEST(!parse_host_config(good_config)->mailbox_packet);
    BOOST_TEST(reason("mailbox 15b3:a2d6 kernel\n") ==
               "mailbox takes one <vendor>:<device>, then optionally packet");
    BOOST_TEST(reason("mailbox 15b3:a2d6 packet x\n") ==
               "mailbox takes one <vendor>:<device>, then optionally packet");
}

BOOST_AUTO_TEST_CASE(rejects_a_bad_allow_list) {
    BOOST_TEST(reason("") == "no server-id line");
    BOOST_TEST(reason("mailbox 1af4:10ff\n") == "no server-id line");
    // host-model-profiles task 3: without a mailbox line hull-init uses
    // its compiled mailbox table.
    BOOST_TEST(!parse_host_config("server-id cmdline\n")->mailbox.has_value());
    const std::string head = "mailbox 1af4:10ff\nserver-id cmdline\n";
    BOOST_TEST(reason(head + "mailbox 1af4:10fe\n") == "second mailbox line");
    BOOST_TEST(reason(head + "server-id cmdline\n") == "second server-id line");
    BOOST_TEST(reason("mailbox 1AF4:10ff\nserver-id cmdline\n") == "bad PCI ID");
    BOOST_TEST(reason("mailbox 1af4:10f\nserver-id cmdline\n") == "bad PCI ID");
    BOOST_TEST(reason("mailbox 1af4\nserver-id cmdline\n") == "bad PCI ID");
    BOOST_TEST(reason("mailbox 1af4:10ff x\nserver-id cmdline\n") ==
               "mailbox takes one <vendor>:<device>, then optionally packet");
    BOOST_TEST(reason(head + "slot 255 port 0000:00:01.0 type nic_vf id 8086:1889\n") ==
               "bad slot number");
    BOOST_TEST(reason(head + "slot 01 port 0000:00:01.0 type nic_vf id 8086:1889\n") ==
               "bad slot number");
    BOOST_TEST(reason(head + "slot 1 port 00:01.0 type nic_vf id 8086:1889\n") ==
               "bad port address");
    BOOST_TEST(reason(head + "slot 1 port 0000:00:01.0 type nic id 8086:1889\n") ==
               "unknown function type");
    BOOST_TEST(reason(head + "slot 1 port 0000:00:01.0 type nic_vf 8086:1889\n") ==
               "slot <n> port <bdf> type <type> id <vendor>:<device>");
    BOOST_TEST(reason(head + "slot 1 port 0000:00:01.0 type nic_vf id 8086:1889\n" +
                      "slot 1 port 0000:00:02.0 type blk_fn id 8086:1889\n") ==
               "a slot's lines name different functions");
    BOOST_TEST(reason(head + "slot 1 port 0000:00:01.0 type nic_vf id 8086:1889\n" +
                      "slot 1 port 0000:00:02.0 type nic_vf id 8086:1890\n") ==
               "a slot's lines name different functions");
    BOOST_TEST(reason(head + "slot 1 port 0000:00:01.0 type nic_vf id 8086:1889\n" +
                      "slot 2 port 0000:00:01.0 type blk_fn id 1b36:0010\n") ==
               "port listed twice");
    BOOST_TEST(reason("mailbox 1af4:10ff\nserver-id file relative\n") ==
               "server-id cmdline | server-id file <absolute path> | server-id partition | "
               "server-id mailbox");
    BOOST_TEST(reason("mailbox 1af4:10ff\nserver-id file /etc/../x\n") ==
               "server-id file path is not normal");
    BOOST_TEST(reason(head + "kernel /boot/vmlinuz\n") == "unknown keyword");
    BOOST_TEST(reason(head + "\r\n") == "control or non-ASCII byte");
    BOOST_TEST(reason(std::string{"mailbox 1af4:10ff\0", 18} + "\nserver-id cmdline\n") ==
               "control or non-ASCII byte");
    BOOST_TEST(reason(head + "# caf\xc3\xa9\n") == "control or non-ASCII byte");
    BOOST_TEST(reason(head + std::string(max_config_bytes, '#')) == "file too large");

    const auto r = parse_host_config(head + "\nbogus\n");
    BOOST_TEST_REQUIRE(!r.has_value());
    BOOST_TEST(r.error().line == 4U);
}

// host-model-profiles Requirement 7.1-7.2 (task 12): a release hull's
// guest memory and cores come from the allow-list, not the command line.
BOOST_AUTO_TEST_CASE(parses_hugepages_and_guest_cpus) {
    const std::string head = "mailbox 1af4:10ff\nserver-id cmdline\n";
    const auto none = parse_host_config(head);
    BOOST_TEST_REQUIRE(none.has_value());
    BOOST_TEST(!none->hugepages.has_value());
    BOOST_TEST(!none->guest_cpus.has_value());

    const auto count = parse_host_config(head + "hugepages 48\nguest-cpus 2-15,18-31\n");
    BOOST_TEST_REQUIRE(count.has_value(), count.error().reason);
    BOOST_TEST_REQUIRE(count->hugepages.has_value());
    BOOST_TEST((count->hugepages->kind == HugepageRule::Kind::count));
    BOOST_TEST(count->hugepages->value == 48U);
    BOOST_TEST_REQUIRE(count->guest_cpus.has_value());
    BOOST_TEST(count->guest_cpus->size() == 28U);
    BOOST_TEST(count->guest_cpus->front() == 2U);
    BOOST_TEST(count->guest_cpus->back() == 31U);

    const auto keep = parse_host_config(head + "hugepages keep 0\n");
    BOOST_TEST_REQUIRE(keep.has_value(), keep.error().reason);
    BOOST_TEST((keep->hugepages->kind == HugepageRule::Kind::keep));
    BOOST_TEST(keep->hugepages->value == 0U);
    BOOST_TEST(parse_host_config(head + "hugepages keep 1024\n").has_value());
    BOOST_TEST(parse_host_config(head + "hugepages 16777216\n").has_value());

    BOOST_TEST(reason(head + "hugepages 0\n") == "bad 1 GiB page count");
    BOOST_TEST(reason(head + "hugepages 16777217\n") == "bad 1 GiB page count");
    BOOST_TEST(reason(head + "hugepages 08\n") == "bad 1 GiB page count");
    BOOST_TEST(reason(head + "hugepages -1\n") == "bad 1 GiB page count");
    BOOST_TEST(reason(head + "hugepages keep 1025\n") == "bad GiB to keep");
    BOOST_TEST(reason(head + "hugepages keep\n") == "bad 1 GiB page count");
    BOOST_TEST(reason(head + "hugepages\n") == "hugepages <n> | hugepages keep <GiB>");
    BOOST_TEST(reason(head + "hugepages all 4\n") == "hugepages <n> | hugepages keep <GiB>");
    BOOST_TEST(reason(head + "hugepages 4\nhugepages keep 2\n") == "second hugepages line");
    BOOST_TEST(reason(head + "guest-cpus\n") == "guest-cpus <cpulist>");
    BOOST_TEST(reason(head + "guest-cpus 2 3\n") == "guest-cpus <cpulist>");
    BOOST_TEST(reason(head + "guest-cpus 3-2\n").starts_with("guest-cpus: "));
    BOOST_TEST(reason(head + "guest-cpus 2,,3\n").starts_with("guest-cpus: "));
    BOOST_TEST(reason(head + "guest-cpus 4,2\n").starts_with("guest-cpus: "));
    BOOST_TEST(reason(head + "guest-cpus 2\nguest-cpus 3\n") == "second guest-cpus line");
}

BOOST_AUTO_TEST_CASE(parses_sriov_boards) {
    const std::string head = "mailbox 1af4:10ff\nserver-id cmdline\n";
    const auto c = parse_host_config(head + "sriov port 0000:00:01.0 pf 8086:1592 vfs 16\n" +
                                     "slot 0 port 0000:00:01.0 type nic_vf id 8086:1889\n" +
                                     "sriov port 0000:00:02.0 pf 8086:1592 vfs 65535\n");
    BOOST_TEST_REQUIRE(c.has_value());
    BOOST_TEST_REQUIRE(c->sriov.size() == 2U);
    BOOST_TEST(c->sriov[0].port == "0000:00:01.0");
    BOOST_TEST((c->sriov[0].pf == PciId{.vendor = 0x8086, .device = 0x1592}));
    BOOST_TEST(c->sriov[0].vfs == 16U);
    BOOST_TEST(c->sriov[1].vfs == 65535U);
    BOOST_TEST(parse_host_config(good_config)->sriov.empty());

    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086:1592 vfs 0\n") == "bad VF count");
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086:1592 vfs 65536\n") == "bad VF count");
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086:1592 vfs 08\n") == "bad VF count");
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086:1592 vfs -1\n") == "bad VF count");
    BOOST_TEST(reason(head + "sriov port 00:01.0 pf 8086:1592 vfs 4\n") == "bad port address");
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086 vfs 4\n") == "bad PCI ID");
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086:1592\n") ==
               "sriov port <bdf> pf <vendor>:<device> vfs <n>");
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 id 8086:1592 vfs 4\n") ==
               "sriov port <bdf> pf <vendor>:<device> vfs <n>");
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086:1592 vfs 4\n" +
                      "sriov port 0000:00:01.0 pf 8086:1593 vfs 4\n") == "sriov port listed twice");
    // The PF is never handed out, whichever line comes first.
    BOOST_TEST(reason(head + "slot 0 port 0000:00:01.0 type nic_vf id 8086:1592\n" +
                      "sriov port 0000:00:01.0 pf 8086:1592 vfs 4\n") ==
               "sriov PF ID is also a slot's ID on its port");
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086:1592 vfs 4\n" +
                      "slot 0 port 0000:00:01.0 type nic_vf id 8086:1592\n") ==
               "sriov PF ID is also a slot's ID on its port");
    // The same ID below another port is another board.
    BOOST_TEST(reason(head + "sriov port 0000:00:01.0 pf 8086:1592 vfs 4\n" +
                      "slot 0 port 0000:00:02.0 type nic_vf id 8086:1592\n") == "accepted");
}

BOOST_AUTO_TEST_CASE(pci_addresses_are_canonical) {
    BOOST_TEST(valid_bdf("0000:00:1f.7"));
    BOOST_TEST(valid_bdf("ffff:ff:1f.0"));
    BOOST_TEST(!valid_bdf("0000:00:20.0"));  // device numbers stop at 1f
    BOOST_TEST(!valid_bdf("0000:00:1f.8"));  // function numbers stop at 7
    BOOST_TEST(!valid_bdf("0000:00:1F.0"));
    BOOST_TEST(!valid_bdf("00:1f.0"));
    BOOST_TEST(!valid_bdf("0000:00:1f.0 "));
    BOOST_TEST(!valid_bdf("../00:1f.0aa"));
    BOOST_TEST(!valid_bdf(""));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(server_id, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(from_the_kernel_command_line) {
    BOOST_TEST(server_id_from_cmdline("ro quiet hull.server_id=42\n") ==
               std::optional<mb::ServerId>{42});
    BOOST_TEST(server_id_from_cmdline("hull.server_id=1 hull.server_id=7") ==
               std::optional<mb::ServerId>{7});
    BOOST_TEST(server_id_from_cmdline("hull.server_id=18446744073709551615") ==
               std::optional<mb::ServerId>{UINT64_MAX});
    BOOST_TEST(!server_id_from_cmdline("ro quiet\n").has_value());
    BOOST_TEST(!server_id_from_cmdline("hull.server_id=0").has_value());
    BOOST_TEST(!server_id_from_cmdline("hull.server_id=").has_value());
    BOOST_TEST(!server_id_from_cmdline("hull.server_id=-1").has_value());
    BOOST_TEST(!server_id_from_cmdline("hull.server_id=0x10").has_value());
    BOOST_TEST(!server_id_from_cmdline("hull.server_id=18446744073709551616").has_value());
    BOOST_TEST(!server_id_from_cmdline("xhull.server_id=5").has_value());
}

BOOST_AUTO_TEST_CASE(from_a_provisioning_file) {
    BOOST_TEST(server_id_from_text("12\n") == std::optional<mb::ServerId>{12});
    BOOST_TEST(server_id_from_text("12") == std::optional<mb::ServerId>{12});
    BOOST_TEST(!server_id_from_text("12\n\n").has_value());
    BOOST_TEST(!server_id_from_text(" 12").has_value());
    BOOST_TEST(!server_id_from_text("").has_value());
    BOOST_TEST(!server_id_from_text("0\n").has_value());
}

BOOST_AUTO_TEST_CASE(provisioning_frame_or_decimal_server_id) {
    const auto as_bytes = [](std::string_view s) {
        return std::as_bytes(std::span{s.data(), s.size()});
    };
    // The older file: the ID alone, with no epoch and no floor.
    const auto old = provisioning_from_file(as_bytes("12\n"));
    BOOST_TEST_REQUIRE(old.has_value());
    BOOST_TEST(old->server_id == 12U);
    BOOST_TEST(old->boot_epoch == 0U);
    BOOST_TEST(old->sequence_floor == 0U);
    BOOST_TEST(!provisioning_from_file(as_bytes("0\n")).has_value());
    BOOST_TEST(!provisioning_from_file({}).has_value());

    const ak::proto::Provisioning want{.server_id = 9, .boot_epoch = 3, .sequence_floor = 700};
    const auto frame = ak::proto::encode_provisioning(want);
    BOOST_TEST_REQUIRE(frame.has_value());
    BOOST_TEST((provisioning_from_file(*frame) == std::optional{want}));
    // Starts with the magic, so it must decode: a truncated or extended
    // frame is refused, never read as a decimal ID.
    BOOST_TEST(!provisioning_from_file(std::span{*frame}.first(0x1F)).has_value());
    auto longer = *frame;
    longer.push_back(std::byte{'\n'});
    BOOST_TEST(!provisioning_from_file(longer).has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(discovery, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(finds_the_mailbox_and_each_slots_functions) {
    FakeSysfs sys;
    sys.standard_host();
    const auto found = discover(*parse_host_config(good_config), sys.root());
    BOOST_TEST_REQUIRE(found.has_value());
    BOOST_TEST(found->mailbox_bdf == "0000:00:1f.0");
    BOOST_TEST_REQUIRE(found->functions.size() == 3U);
    // Numbered per slot in address order; the PF and the VF behind the
    // unlisted port are not the host's to hand out.
    const auto& f = found->functions;
    BOOST_TEST(f[0].bdf == "0000:01:01.0");
    BOOST_TEST(f[0].ref.slot == 0U);
    BOOST_TEST(f[0].ref.function == 0U);
    BOOST_TEST(f[0].ref.type == mb::DeviceType::nic_vf);
    BOOST_TEST(f[0].reset == ResetMethod::flr);
    BOOST_TEST(f[1].bdf == "0000:01:01.1");
    BOOST_TEST(f[1].ref.function == 1U);
    BOOST_TEST(f[2].bdf == "0000:02:00.0");
    BOOST_TEST(f[2].ref.slot == 1U);
    BOOST_TEST(f[2].ref.function == 0U);
    BOOST_TEST(f[2].ref.type == mb::DeviceType::blk_fn);
    BOOST_TEST(f[2].reset == ResetMethod::bus);
}

// A slot on two ports (harbor's bluefield2 host: each guest NIC on a root
// port of its own): one numbering across both, in address order.
BOOST_AUTO_TEST_CASE(numbers_a_slot_across_its_ports) {
    FakeSysfs sys;
    sys.standard_host();
    const auto config = parse_host_config(
        "mailbox 1af4:10ff\nserver-id cmdline\n"
        "slot 0 port 0000:00:03.0 type nic_vf id 8086:1889\n"
        "slot 0 port 0000:00:01.0 type nic_vf id 8086:1889\n");
    BOOST_TEST_REQUIRE(config.has_value());
    const auto found = discover(*config, sys.root());
    BOOST_TEST_REQUIRE(found.has_value());
    BOOST_TEST_REQUIRE(found->functions.size() == 3U);
    const auto& f = found->functions;
    BOOST_TEST(f[0].bdf == "0000:01:01.0");
    BOOST_TEST(f[1].bdf == "0000:01:01.1");
    BOOST_TEST(f[2].bdf == "0000:03:00.1");
    for (std::uint16_t i = 0; i < 3; ++i) {
        BOOST_TEST(f[i].ref.slot == 0U);
        BOOST_TEST(f[i].ref.function == i);
    }
}

BOOST_AUTO_TEST_CASE(refuses_a_missing_or_ambiguous_mailbox) {
    FakeSysfs none;
    none.device("0000:00:02.0", {}, "8086:7a39", 6);
    const auto missing = discover(*parse_host_config(good_config), none.root());
    BOOST_TEST_REQUIRE(!missing.has_value());
    BOOST_TEST(missing.error().step == "mailbox");

    FakeSysfs two;
    two.device("0000:00:1e.0", {}, "1af4:10ff", 1);
    two.device("0000:00:1f.0", {}, "1af4:10ff", 2);
    const auto ambiguous = discover(*parse_host_config(good_config), two.root());
    BOOST_TEST_REQUIRE(!ambiguous.has_value());
    BOOST_TEST(ambiguous.error().step == "mailbox");
}

// host-model-profiles task 3: with no mailbox line, the frame's
// transport picks a row of the compiled table.
BOOST_AUTO_TEST_CASE(the_mailbox_table_finds_a_bar0_mailbox) {
    FakeSysfs host;
    host.device("0000:00:1f.0", {}, "1de5:a010", 1);
    host.device("0000:00:02.0", {}, "1af4:1041", 2);  // a guest NIC, not probed for BAR0
    int probes = 0;
    const ak::hull::MacProbe probe = [&](const std::string&) {
        ++probes;
        return std::expected<std::optional<std::array<std::byte, 6>>, std::string>{std::nullopt};
    };
    const auto m = ak::hull::find_mailbox(ak::proto::MailboxTransport::bar0, host.root(), probe);
    BOOST_TEST_REQUIRE(m.has_value());
    BOOST_TEST(m->bdf == "0000:00:1f.0");
    BOOST_TEST((m->kind == ak::hull::MailboxKind::bar0));
    BOOST_TEST(probes == 0);

    // discover() then skips it and reports it as the mailbox.
    auto config = parse_host_config("server-id partition\n");
    BOOST_TEST_REQUIRE(config.has_value());
    const auto found = discover(*config, host.root(), m->bdf);
    BOOST_TEST_REQUIRE(found.has_value());
    BOOST_TEST(found->mailbox_bdf == "0000:00:1f.0");

    FakeSysfs two;
    two.device("0000:00:1e.0", {}, "1de5:a010", 1);
    two.device("0000:00:1f.0", {}, "1de5:a010", 2);
    const auto several =
        ak::hull::find_mailbox(ak::proto::MailboxTransport::bar0, two.root(), probe);
    BOOST_TEST_REQUIRE(!several.has_value());
    BOOST_TEST(several.error().step == "mailbox");
    BOOST_TEST(several.error().detail.find("several") != std::string::npos);
    FakeSysfs none;
    BOOST_TEST(!ak::hull::find_mailbox(ak::proto::MailboxTransport::bar0, none.root(), probe));
}

BOOST_AUTO_TEST_CASE(the_mailbox_table_tells_the_mailbox_from_guest_nics_by_mac) {
    using Mac = std::array<std::byte, 6>;
    using Probed = std::expected<std::optional<Mac>, std::string>;
    const Mac guest{std::byte{0x02}, std::byte{0}, std::byte{0},
                    std::byte{0},    std::byte{0}, std::byte{7}};
    std::map<std::string, Probed> macs;
    const ak::hull::MacProbe probe = [&](const std::string& bdf) -> Probed {
        const auto it = macs.find(bdf);
        return it == macs.end() ? Probed{std::nullopt} : it->second;
    };
    const auto find = [&](const fs::path& root) {
        return ak::hull::find_mailbox(ak::proto::MailboxTransport::ethernet, root, probe);
    };
    // A BlueField-2 host: the card's host port, and three virtio-net
    // functions with the same IDs, one of them (transitional) the mailbox.
    FakeSysfs host;
    host.device("0000:03:00.0", {}, "15b3:a2d6", 1);
    host.device("0000:03:00.1", {}, "15b3:a2d6", 2);
    host.device("0000:04:00.0", {}, "1af4:1041", 3);
    host.device("0000:04:00.1", {}, "1af4:1041", 4);
    host.device("0000:04:00.2", {}, "1af4:1000", 5);
    macs["0000:04:00.0"] = Probed{guest};
    macs["0000:04:00.1"] = Probed{std::nullopt};  // offers no MAC
    macs["0000:04:00.2"] = Probed{ak::proto::mailbox_function_mac};
    auto m = find(host.root());
    BOOST_TEST_REQUIRE(m.has_value());
    BOOST_TEST(m->bdf == "0000:04:00.2");
    BOOST_TEST((m->kind == ak::hull::MailboxKind::ethernet));

    // Two with the mailbox MAC: refused, never a guess.
    macs["0000:04:00.0"] = Probed{ak::proto::mailbox_function_mac};
    m = find(host.root());
    BOOST_TEST_REQUIRE(!m.has_value());
    BOOST_TEST(m.error().detail.find("several") != std::string::npos);

    // None: the packet fallback, the host port's function 0.
    macs["0000:04:00.0"] = Probed{guest};
    macs["0000:04:00.2"] = Probed{guest};
    m = find(host.root());
    BOOST_TEST_REQUIRE(m.has_value());
    BOOST_TEST(m->bdf == "0000:03:00.0");
    BOOST_TEST((m->kind == ak::hull::MailboxKind::packet));

    // A MAC that cannot be read stops the boot rather than falling back.
    macs["0000:04:00.1"] = Probed{std::unexpect, "vfio-pci did not take it"};
    m = find(host.root());
    BOOST_TEST_REQUIRE(!m.has_value());
    BOOST_TEST(m.error().detail.find("0000:04:00.1") != std::string::npos);

    // Two cards' host ports and no virtio-net mailbox: ambiguous.
    FakeSysfs two;
    two.device("0000:03:00.0", {}, "15b3:a2d6", 1);
    two.device("0000:05:00.0", {}, "15b3:a2d6", 2);
    BOOST_TEST(!find(two.root()).has_value());
    FakeSysfs none;
    BOOST_TEST(!find(none.root()).has_value());
}

BOOST_AUTO_TEST_CASE(finds_the_sriov_pf_below_its_port) {
    FakeSysfs sys;
    sys.standard_host();
    const SriovRule rule{
        .port = "0000:00:01.0", .pf = {.vendor = 0x8086, .device = 0x1592}, .vfs = 2};
    const auto pf = find_sriov_pf(rule, sys.root());
    BOOST_TEST_REQUIRE(pf.has_value());
    BOOST_TEST(*pf == "0000:01:00.0");

    auto elsewhere = rule;
    elsewhere.port = "0000:00:02.0";
    const auto none = find_sriov_pf(elsewhere, sys.root());
    BOOST_TEST_REQUIRE(!none.has_value());
    BOOST_TEST(none.error().step == "sriov");

    sys.device("0000:01:00.1", "0000:00:01.0", "8086:1592", 21);
    const auto two = find_sriov_pf(rule, sys.root());
    BOOST_TEST_REQUIRE(!two.has_value());
    BOOST_TEST(two.error().detail.find("two PFs") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(creates_vfs_on_the_pf) {
    const auto pf_dir = [](const FakeSysfs& s) {
        return s.root() / "bus/pci/devices/0000:01:00.0";
    };
    const auto param = [](const FakeSysfs& s) {
        return s.root() / "module/vfio_pci/parameters/enable_sriov";
    };
    {
        FakeSysfs sys;
        sys.standard_host();
        sys.sriov_pf(8, 0);
        BOOST_TEST_REQUIRE(create_vfs("0000:01:00.0", 4, sys.root()).has_value());
        BOOST_TEST(slurp(pf_dir(sys) / "sriov_numvfs") == "4");
        BOOST_TEST(slurp(param(sys)) == "1");
    }
    {
        // A different non-zero count is cleared first, then replaced.
        FakeSysfs sys;
        sys.standard_host();
        sys.sriov_pf(16, 2);
        BOOST_TEST_REQUIRE(create_vfs("0000:01:00.0", 16, sys.root()).has_value());
        BOOST_TEST(slurp(pf_dir(sys) / "sriov_numvfs") == "16");
    }
    {
        // Already right (an agent restart, or a kernel that kept them):
        // nothing is written, not even the module parameter.
        FakeSysfs sys;
        sys.standard_host();
        sys.sriov_pf(8, 4);
        BOOST_TEST_REQUIRE(create_vfs("0000:01:00.0", 4, sys.root()).has_value());
        BOOST_TEST(slurp(param(sys)).empty());
    }
    {
        FakeSysfs sys;
        sys.standard_host();
        sys.sriov_pf(8, 0);
        const auto too_many = create_vfs("0000:01:00.0", 9, sys.root());
        BOOST_TEST_REQUIRE(!too_many.has_value());
        BOOST_TEST(too_many.error().detail.find("8 supported") != std::string::npos);
        BOOST_TEST(slurp(pf_dir(sys) / "sriov_numvfs") == "0\n");
    }
    {
        // Not an SR-IOV device at all.
        FakeSysfs sys;
        sys.standard_host();
        const auto plain = create_vfs("0000:02:00.0", 1, sys.root());
        BOOST_TEST_REQUIRE(!plain.has_value());
        BOOST_TEST(plain.error().detail.find("not SR-IOV capable") != std::string::npos);
    }
    {
        // No vfio_pci enable_sriov parameter (a kernel without SR-IOV in
        // vfio-pci): the count is left alone.
        FakeSysfs sys;
        sys.standard_host();
        sys.sriov_pf(8, 0);
        fs::remove(param(sys));
        const auto no_param = create_vfs("0000:01:00.0", 2, sys.root());
        BOOST_TEST_REQUIRE(!no_param.has_value());
        BOOST_TEST(no_param.error().sys_errno == ENOENT);
        BOOST_TEST(slurp(pf_dir(sys) / "sriov_numvfs") == "0\n");
    }
    {
        FakeSysfs sys;
        BOOST_TEST(!create_vfs("../x", 1, sys.root()).has_value());
        BOOST_TEST(!create_vfs("0000:01:00.0", 0, sys.root()).has_value());
    }
}

BOOST_AUTO_TEST_CASE(binds_to_vfio_pci) {
    FakeSysfs sys;
    sys.device("0000:00:05.0", {}, "8086:1889", 3, true, "ixgbevf");
    BOOST_TEST(!bound_to_vfio("0000:00:05.0", sys.root()));
    BOOST_TEST_REQUIRE(bind_to_vfio("0000:00:05.0", sys.root()).has_value());
    BOOST_TEST(slurp(sys.root() / "bus/pci/devices/0000:00:05.0/driver_override") == "vfio-pci");
    BOOST_TEST(slurp(sys.root() / "bus/pci/drivers/ixgbevf/unbind") == "0000:00:05.0");
    BOOST_TEST(slurp(sys.root() / "bus/pci/drivers_probe") == "0000:00:05.0");

    // Already vfio-pci's: only the override is written.
    FakeSysfs bound;
    bound.device("0000:00:05.0", {}, "8086:1889", 3, true, "vfio-pci");
    BOOST_TEST(bound_to_vfio("0000:00:05.0", bound.root()));
    BOOST_TEST_REQUIRE(bind_to_vfio("0000:00:05.0", bound.root()).has_value());
    BOOST_TEST(slurp(bound.root() / "bus/pci/drivers_probe").empty());

    const auto bad = bind_to_vfio("../../x", sys.root());
    BOOST_TEST_REQUIRE(!bad.has_value());
    BOOST_TEST(bad.error().step == "bind");
    const auto gone = bind_to_vfio("0000:00:06.0", sys.root());
    BOOST_TEST_REQUIRE(!gone.has_value());
    BOOST_TEST(gone.error().sys_errno == ENOENT);
}

BOOST_AUTO_TEST_CASE(binds_to_the_kernel_driver) {
    // vfio-pci's: the override is cleared, it is unbound and probed again.
    FakeSysfs sys;
    sys.touch("bus/pci/drivers/vfio-pci/unbind");
    sys.device("0000:00:05.0", {}, "15b3:a2d6", 3, false, "vfio-pci");
    std::ofstream{sys.root() / "bus/pci/devices/0000:00:05.0/driver_override"} << "vfio-pci";
    BOOST_TEST_REQUIRE(bind_to_kernel("0000:00:05.0", sys.root()).has_value());
    BOOST_TEST(slurp(sys.root() / "bus/pci/devices/0000:00:05.0/driver_override") == "\n");
    BOOST_TEST(slurp(sys.root() / "bus/pci/drivers/vfio-pci/unbind") == "0000:00:05.0");

    // No driver at all: only probed.
    FakeSysfs bare;
    bare.device("0000:00:05.0", {}, "15b3:a2d6", 3);
    BOOST_TEST_REQUIRE(bind_to_kernel("0000:00:05.0", bare.root()).has_value());
    BOOST_TEST(slurp(bare.root() / "bus/pci/drivers_probe") == "0000:00:05.0");

    // Already its driver's: nothing but the override.
    FakeSysfs kept;
    kept.device("0000:00:05.0", {}, "15b3:a2d6", 3, false, "ixgbevf");
    BOOST_TEST_REQUIRE(bind_to_kernel("0000:00:05.0", kept.root()).has_value());
    BOOST_TEST(slurp(kept.root() / "bus/pci/drivers_probe").empty());
    BOOST_TEST(slurp(kept.root() / "bus/pci/drivers/ixgbevf/unbind").empty());

    BOOST_TEST(bind_to_kernel("../../x", sys.root()).error().step == "bind");
}

BOOST_AUTO_TEST_CASE(finds_the_network_interface) {
    FakeSysfs sys;
    sys.device("0000:00:05.0", {}, "15b3:a2d6", 3, false, "ixgbevf");
    const auto none = netdev_of("0000:00:05.0", sys.root());
    BOOST_TEST_REQUIRE(!none.has_value());
    BOOST_TEST(none.error().step == "netdev");
    sys.touch("devices/pci0000:00/0000:00:05.0/net/enp0s5f0np0/ifindex");
    BOOST_TEST(netdev_of("0000:00:05.0", sys.root()).value() == "enp0s5f0np0");
    sys.touch("devices/pci0000:00/0000:00:05.0/net/other/ifindex");
    BOOST_TEST(!netdev_of("0000:00:05.0", sys.root()).has_value());
    BOOST_TEST(!netdev_of("../x", sys.root()).has_value());
}

BOOST_AUTO_TEST_CASE(requires_a_function_alone_in_its_group) {
    FakeSysfs sys;
    sys.device("0000:00:05.0", {}, "8086:1889", 11);
    sys.device("0000:00:06.0", {}, "8086:1889", 12);
    sys.device("0000:00:06.1", {}, "8086:1889", 12);
    sys.touch("bus/pci/devices/0000:00:07.0/vendor");

    const auto alone = isolated_group("0000:00:05.0", sys.root());
    BOOST_TEST_REQUIRE(alone.has_value());
    BOOST_TEST(*alone == 11U);
    const auto shared = isolated_group("0000:00:06.0", sys.root());
    BOOST_TEST_REQUIRE(!shared.has_value());
    BOOST_TEST(shared.error().step == "iommu");
    BOOST_TEST(shared.error().detail.find("shared") != std::string::npos);
    // The root port above a function may share its group: a bridge does
    // no DMA. Another endpoint may not.
    sys.device("0000:00:08.0", {}, "8086:7a38", 13);
    std::ofstream{sys.root() / "devices/pci0000:00/0000:00:08.0/class"} << "0x060400\n";
    sys.device("0000:08:00.0", "0000:00:08.0", "1af4:1041", 13);
    const auto behind_port = isolated_group("0000:08:00.0", sys.root());
    BOOST_TEST_REQUIRE(behind_port.has_value());
    BOOST_TEST(*behind_port == 13U);
    sys.device("0000:08:00.1", "0000:00:08.0", "1af4:1041", 13);
    BOOST_TEST(!isolated_group("0000:08:00.0", sys.root()).has_value());
    const auto no_iommu = isolated_group("0000:00:07.0", sys.root());
    BOOST_TEST_REQUIRE(!no_iommu.has_value());
    BOOST_TEST(no_iommu.error().detail.find("no IOMMU group") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(inventory, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips) {
    const std::vector<InventoryEntry> entries{
        {.ref = {.slot = 3, .type = mb::DeviceType::nic_vf, .function = 1},
         .bdf = "0000:03:00.1",
         .iommu_group = 11,
         .reset = ResetMethod::flr},
        {.ref = {.slot = 254, .type = mb::DeviceType::gpu_whole, .function = 0},
         .bdf = "0000:c1:00.0",
         .iommu_group = 4294967295U,
         .reset = ResetMethod::bus},
    };
    const auto text = format_inventory(entries);
    BOOST_TEST(text ==
               "3 nic_vf 1 0000:03:00.1 11 flr\n254 gpu_whole 0 0000:c1:00.0 4294967295 bus\n");
    const auto back = parse_inventory(text);
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST((*back == entries));
    BOOST_TEST(parse_inventory("")->empty());
}

// helm-kvm-guests task 4: a software board's vfio-user function.
BOOST_AUTO_TEST_CASE(round_trips_vfio_user_functions) {
    const std::vector<InventoryEntry> entries{
        {.ref = {.slot = 3, .type = mb::DeviceType::nic_vf, .function = 1},
         .bdf = "0000:03:00.1",
         .iommu_group = 11,
         .reset = ResetMethod::flr},
        {.ref = {.slot = 8, .type = mb::DeviceType::nic_vf, .function = 0},
         .bdf = {},
         .iommu_group = 0,
         .reset = ResetMethod::bus,
         .kind = ak::hull::FunctionKind::vfio_user,
         .board = ak::proto::SoftwareBoard::oar_net,
         .board_function = 0},
        {.ref = {.slot = 9, .type = mb::DeviceType::blk_fn, .function = 1},
         .bdf = {},
         .iommu_group = 0,
         .reset = ResetMethod::bus,
         .kind = ak::hull::FunctionKind::vfio_user,
         .board = ak::proto::SoftwareBoard::oar_blk,
         .board_function = 7},
    };
    const auto text = format_inventory(entries);
    BOOST_TEST(text ==
               "3 nic_vf 1 0000:03:00.1 11 flr\n8 nic_vf 0 vfio-user oar-net 0\n"
               "9 blk_fn 1 vfio-user oar-blk 7\n");
    const auto back = parse_inventory(text);
    BOOST_TEST_REQUIRE(back.has_value());
    BOOST_TEST((*back == entries));
    BOOST_TEST(!parse_inventory("8 nic_vf 0 vfio-user oar-gpu 0\n").has_value());
    BOOST_TEST(!parse_inventory("8 nic_vf 0 vfio-user oar-net x\n").has_value());
    // The same board function twice.
    BOOST_TEST(!parse_inventory("8 nic_vf 0 vfio-user oar-net 0\n8 nic_vf 1 vfio-user oar-net 0\n")
                    .has_value());
    BOOST_TEST(ak::hull::vfio_user_socket("/run/b", ak::proto::SoftwareBoard::oar_blk, 3) ==
               std::filesystem::path{"/run/b/oar-blk/function-3.sock"});
}

BOOST_AUTO_TEST_CASE(rejects_a_bad_inventory) {
    const auto line = [](std::string_view t) {
        const auto r = parse_inventory(t);
        return r ? std::size_t{0} : r.error().line;
    };
    BOOST_TEST(line("3 nic_vf 1 0000:03:00.1 11\n") == 1U);
    BOOST_TEST(line("3 nic_vf 1 0000:03:00.1 11 reset\n") == 1U);
    BOOST_TEST(line("255 nic_vf 1 0000:03:00.1 11 flr\n") == 1U);
    BOOST_TEST(line("3 nic 1 0000:03:00.1 11 flr\n") == 1U);
    BOOST_TEST(line("3 nic_vf 65536 0000:03:00.1 11 flr\n") == 1U);
    BOOST_TEST(line("3 nic_vf 1 03:00.1 11 flr\n") == 1U);
    BOOST_TEST(line("3 nic_vf 1 0000:03:00.1 -1 flr\n") == 1U);
    // A function, address or group twice.
    BOOST_TEST(line("3 nic_vf 1 0000:03:00.1 11 flr\n3 nic_vf 1 0000:03:00.2 12 flr\n") == 2U);
    BOOST_TEST(line("3 nic_vf 1 0000:03:00.1 11 flr\n3 nic_vf 2 0000:03:00.1 12 flr\n") == 2U);
    BOOST_TEST(line("3 nic_vf 1 0000:03:00.1 11 flr\n3 nic_vf 2 0000:03:00.2 11 flr\n") == 2U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(controller_keys, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(parses_compiled_keys) {
    const std::string k1(64, 'a');
    const std::string k2 = "00" + std::string(60, '1') + "ff";
    const auto keys = parse_controller_keys("1:" + k1 + ";65535:" + k2);
    BOOST_TEST_REQUIRE(keys.has_value());
    BOOST_TEST_REQUIRE(keys->size() == 2U);
    BOOST_TEST((*keys)[0].id == 1U);
    BOOST_TEST(((*keys)[0].key[0] == std::byte{0xaa}));
    BOOST_TEST((*keys)[1].id == 65535U);
    BOOST_TEST(((*keys)[1].key[0] == std::byte{0x00}));
    BOOST_TEST(((*keys)[1].key[1] == std::byte{0x11}));
    BOOST_TEST(((*keys)[1].key[31] == std::byte{0xff}));
    BOOST_TEST(parse_controller_keys("")->empty());
}

BOOST_AUTO_TEST_CASE(rejects_bad_keys) {
    const std::string k(64, 'a');
    BOOST_TEST(!parse_controller_keys(k).has_value());
    BOOST_TEST(!parse_controller_keys("0:" + k).has_value());
    BOOST_TEST(!parse_controller_keys("65536:" + k).has_value());
    BOOST_TEST(!parse_controller_keys("1:" + k.substr(1)).has_value());
    BOOST_TEST(!parse_controller_keys("1:" + k + "a").has_value());
    BOOST_TEST(!parse_controller_keys("1:" + std::string(64, 'A')).has_value());
    BOOST_TEST(parse_controller_keys("1:" + k + ";")->size() ==
               1U);  // a trailing ';' ends the list
    const auto second = parse_controller_keys("1:" + k + ";2:xyz");
    BOOST_TEST_REQUIRE(!second.has_value());
    BOOST_TEST(second.error().line == 2U);
}

BOOST_AUTO_TEST_SUITE_END()

// hull-init with --no-mount over the fake tree: it binds (the functions
// are already vfio-pci's, since nothing here plays the PCI core), checks
// groups, writes the inventory and execs the agent, which here is a
// stand-in that writes its arguments to a file.
BOOST_AUTO_TEST_SUITE(init_binary, *boost::unit_test::timeout(unit_timeout_seconds))

namespace {

auto run_init(const FakeSysfs& sys, std::string_view config, std::string_view cmdline,
              const std::vector<std::string>& extra = {}) -> int {
    const auto dir = sys.root() / "init";
    fs::create_directories(dir);
    std::ofstream{dir / "hull.conf"} << config;
    std::ofstream{dir / "cmdline"} << cmdline;
    const auto agent = dir / "agent";
    std::ofstream{agent} << "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\"; done > \""
                         << (dir / "args").string() << "\"\n";
    fs::permissions(agent, fs::perms::owner_all);
    const std::string init = HULL_INIT_PATH;
    const std::vector<std::string> args{init,        "--no-mount",
                                        "--sysfs",   sys.root().string(),
                                        "--config",  (dir / "hull.conf").string(),
                                        "--cmdline", (dir / "cmdline").string(),
                                        "--run-dir", (dir / "run").string(),
                                        "--agent",   agent.string()};
    std::vector<std::string> all = args;
    all.insert(all.end(), extra.begin(), extra.end());
    all.insert(all.end(), {"--", "--vmm-stderr"});
    const pid_t pid = ::fork();
    if (pid == 0) {
        std::vector<char*> argv;
        for (const auto& a : all) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);
        ::execv(init.c_str(), argv.data());
        ::_exit(127);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

}  // namespace

BOOST_AUTO_TEST_CASE(writes_the_inventory_and_execs_the_agent) {
    FakeSysfs sys;
    sys.standard_host();
    BOOST_TEST_REQUIRE(run_init(sys, good_config, "ro hull.server_id=77\n") == 0);
    const auto dir = sys.root() / "init";
    BOOST_TEST(slurp(dir / "run/inventory") ==
               "0 nic_vf 0 0000:01:01.0 4 flr\n0 nic_vf 1 0000:01:01.1 5 flr\n1 blk_fn 0 "
               "0000:02:00.0 7 bus\n");
    BOOST_TEST(slurp(dir / "args") ==
               "--mailbox\n0000:00:1f.0\n--mailbox-transport\nbar0\n--inventory\n" +
                   (dir / "run/inventory").string() +
                   "\n--server-id\n77\n--boot-epoch\n0\n"
                   "--sequence-floor\n0\n--vmm-stderr\n");
}

// host-model-profiles Requirement 7 (task 12): hull-init reserves the
// allow-list's 1 GiB pages on each NUMA node, moves itself into a host
// cgroup holding every CPU but the guest CPUs, points workqueues and new
// interrupts at those, and hands the agent the guest CPUs.
BOOST_AUTO_TEST_CASE(reserves_pages_and_keeps_off_guest_cpus) {
    FakeSysfs sys;
    sys.standard_host();
    const auto& r = sys.root();
    for (const auto* node : {"node0", "node1"}) {
        const auto dir = r / "devices/system/node" / node;
        fs::create_directories(dir / "hugepages/hugepages-1048576kB");
        std::ofstream{dir / "hugepages/hugepages-1048576kB/nr_hugepages"} << "0\n";
        std::ofstream{dir / "meminfo"} << "Node 0 MemTotal:  33554432 kB\n"
                                       << "Node 0 MemFree:   30000000 kB\n";
    }
    fs::create_directories(r / "devices/system/cpu");
    std::ofstream{r / "devices/system/cpu/online"} << "0-7\n";
    std::ofstream{r / "devices/system/cpu/isolated"} << "\n";
    fs::create_directories(r / "devices/virtual/workqueue");
    fs::create_directories(r / "proc/irq");
    fs::create_directories(r / "cgroup");
    const std::vector<std::string> extra{"--procfs", (r / "proc").string(), "--cgroup",
                                         (r / "cgroup").string()};
    const std::string config = std::string{good_config} + "hugepages 5\nguest-cpus 2-5,7\n";
    BOOST_TEST_REQUIRE(run_init(sys, config, "hull.server_id=9\n", extra) == 0);
    // 5 pages over two nodes: node 0 takes the remainder.
    BOOST_TEST(slurp(r / "devices/system/node/node0/hugepages/hugepages-1048576kB/nr_hugepages") ==
               "3\n");
    BOOST_TEST(slurp(r / "devices/system/node/node1/hugepages/hugepages-1048576kB/nr_hugepages") ==
               "2\n");
    BOOST_TEST(slurp(r / "cgroup/host/cpuset.cpus") == "0-1,6\n");
    BOOST_TEST(!slurp(r / "cgroup/host/cgroup.procs").empty());
    BOOST_TEST(slurp(r / "devices/virtual/workqueue/cpumask") == "00000043\n");
    BOOST_TEST(slurp(r / "proc/irq/default_smp_affinity") == "00000043\n");
    BOOST_TEST(slurp(r / "init/args").find("--guest-cpus\n2-5,7\n") != std::string::npos);

    // A guest CPU that is not online, or no CPU left to the host, stops
    // the boot before the agent runs.
    fs::remove(r / "init/args");
    BOOST_TEST(run_init(sys, std::string{good_config} + "guest-cpus 2-8\n", "hull.server_id=9\n",
                        extra) == 1);
    BOOST_TEST(run_init(sys, std::string{good_config} + "guest-cpus 0-7\n", "hull.server_id=9\n",
                        extra) == 1);
    // isolcpus= naming other CPUs disagrees with the line.
    std::ofstream{r / "devices/system/cpu/isolated"} << "2-3\n";
    BOOST_TEST(run_init(sys, std::string{good_config} + "guest-cpus 2-5\n", "hull.server_id=9\n",
                        extra) == 1);
    BOOST_TEST(!fs::exists(r / "init/args"));
}

// cold-start Requirement 6.1-6.2: helm's provisioning frame gives the
// agent its boot epoch and the sequence floor it refuses at or below.
BOOST_AUTO_TEST_CASE(passes_the_boot_epoch_and_sequence_floor_to_the_agent) {
    FakeSysfs sys;
    sys.standard_host();
    const auto file = sys.root() / "provisioning";
    const auto frame =
        ak::proto::encode_provisioning({.server_id = 77, .boot_epoch = 5, .sequence_floor = 4242});
    BOOST_TEST_REQUIRE(frame.has_value());
    {
        std::ofstream out{file, std::ios::binary};
        out.write(reinterpret_cast<const char*>(frame->data()),
                  static_cast<std::streamsize>(frame->size()));
    }
    std::string config{good_config};
    config.replace(config.find("server-id cmdline"), 17, "server-id file " + file.string());
    BOOST_TEST_REQUIRE(run_init(sys, config, "ro\n") == 0);
    const auto dir = sys.root() / "init";
    BOOST_TEST(slurp(dir / "args") ==
               "--mailbox\n0000:00:1f.0\n--mailbox-transport\nbar0\n--inventory\n" +
                   (dir / "run/inventory").string() +
                   "\n--server-id\n77\n--boot-epoch\n5\n"
                   "--sequence-floor\n4242\n--vmm-stderr\n");

    // A frame that does not decode is not a server ID: init fails closed.
    auto bad = *frame;
    bad.at(0x10) = std::byte{0};  // boot epoch 0
    for (std::size_t i = 0x11; i < 0x18; ++i) {
        bad.at(i) = std::byte{0};
    }
    {
        std::ofstream out{file, std::ios::binary | std::ios::trunc};
        out.write(reinterpret_cast<const char*>(bad.data()),
                  static_cast<std::streamsize>(bad.size()));
    }
    fs::remove(dir / "args");
    BOOST_TEST(run_init(sys, config, "ro\n") == 1);
    BOOST_TEST(!fs::exists(dir / "args"));
}

// host-model-profiles task 2: an image with its own hull.conf refuses a
// frame that names a model profile, so a host never has two allow-lists.
BOOST_AUTO_TEST_CASE(a_baked_allow_list_refuses_a_frame_naming_a_profile) {
    FakeSysfs sys;
    sys.standard_host();
    const auto file = sys.root() / "provisioning";
    ak::proto::ImageDigest digest{};
    digest.fill(std::byte{0x42});
    const auto frame = ak::proto::encode_provisioning(
        {.server_id = 77, .boot_epoch = 5, .sequence_floor = 1, .profile_sha256 = digest});
    BOOST_TEST_REQUIRE(frame.has_value());
    {
        std::ofstream out{file, std::ios::binary};
        out.write(reinterpret_cast<const char*>(frame->data()),
                  static_cast<std::streamsize>(frame->size()));
    }
    std::string config{good_config};
    config.replace(config.find("server-id cmdline"), 17, "server-id file " + file.string());
    const auto dir = sys.root() / "init";
    BOOST_TEST(run_init(sys, config, "ro\n") == 1);
    BOOST_TEST(!fs::exists(dir / "args"));
}

// host-model-profiles task 3: without a mailbox line the table's row
// comes from the measured frame's transport; with only a command-line
// server ID there is none to pick it, so init stops.
BOOST_AUTO_TEST_CASE(without_a_mailbox_line_init_needs_a_frame_first) {
    FakeSysfs sys;
    sys.standard_host();
    std::string config{good_config};
    config.erase(config.find("mailbox 1af4:10ff\n"), 18);
    const auto dir = sys.root() / "init";
    BOOST_TEST(run_init(sys, config, "ro hull.server_id=77\n") == 1);
    BOOST_TEST(!fs::exists(dir / "args"));
}

BOOST_AUTO_TEST_CASE(creates_vfs_before_looking_for_them) {
    FakeSysfs sys;
    sys.standard_host();
    sys.sriov_pf(4, 0);
    const std::string config =
        std::string{good_config} + "sriov port 0000:00:01.0 pf 8086:1592 vfs 2\n";
    BOOST_TEST_REQUIRE(run_init(sys, config, "hull.server_id=9\n") == 0);
    BOOST_TEST(slurp(sys.root() / "bus/pci/devices/0000:01:00.0/sriov_numvfs") == "2");
    BOOST_TEST(slurp(sys.root() / "module/vfio_pci/parameters/enable_sriov") == "1");
    // The PF is not in the inventory; its VFs are.
    BOOST_TEST(slurp(sys.root() / "init/run/inventory") ==
               "0 nic_vf 0 0000:01:01.0 4 flr\n0 nic_vf 1 0000:01:01.1 5 flr\n1 blk_fn 0 "
               "0000:02:00.0 7 bus\n");
}

// A packet mailbox whose driver makes no interface fails closed, and is
// never handed to vfio-pci.
BOOST_AUTO_TEST_CASE(a_packet_mailbox_without_an_interface_fails_closed) {
    FakeSysfs sys;
    sys.standard_host();
    std::string config{good_config};
    config.replace(config.find("mailbox 1af4:10ff"), 17, "mailbox 1af4:10ff packet");
    BOOST_TEST(run_init(sys, config, "hull.server_id=9\n") == 1);
    BOOST_TEST(slurp(sys.root() / "bus/pci/devices/0000:00:1f.0/driver_override") == "\n");
    BOOST_TEST(!fs::exists(sys.root() / "init/args"));
}

BOOST_AUTO_TEST_CASE(fails_closed) {
    {
        FakeSysfs sys;
        sys.standard_host();
        BOOST_TEST(run_init(sys, good_config, "ro\n") == 1);  // no server ID
        BOOST_TEST(!fs::exists(sys.root() / "init/args"));
    }
    {
        FakeSysfs sys;
        sys.standard_host();
        // A second function in the block function's group.
        fs::create_symlink(sys.root() / "devices/pci0000:00/0000:00:02.0",
                           sys.root() / "kernel/iommu_groups/7/devices/0000:00:02.0");
        BOOST_TEST(run_init(sys, good_config, "hull.server_id=1\n") == 1);
        BOOST_TEST(!fs::exists(sys.root() / "init/args"));
    }
    {
        // vfio-pci never takes the function (nothing binds in a fake tree).
        FakeSysfs sys;
        sys.standard_host();
        sys.device("0000:01:02.0", "0000:00:01.0", "8086:1889", 20, true, "ixgbevf");
        BOOST_TEST(run_init(sys, good_config, "hull.server_id=1\n") == 1);
        BOOST_TEST(!fs::exists(sys.root() / "init/args"));
    }
    {
        FakeSysfs sys;
        sys.standard_host();
        BOOST_TEST(run_init(sys, "mailbox 1af4:10ff\n", "hull.server_id=1\n") == 1);
    }
    {
        // More VFs than the PF supports.
        FakeSysfs sys;
        sys.standard_host();
        sys.sriov_pf(4, 0);
        BOOST_TEST(
            run_init(sys, std::string{good_config} + "sriov port 0000:00:01.0 pf 8086:1592 vfs 5\n",
                     "hull.server_id=1\n") == 1);
        BOOST_TEST(!fs::exists(sys.root() / "init/args"));
    }
    {
        // The PF never becomes vfio-pci's (here it has no driver at all and
        // nothing plays the PCI core).
        FakeSysfs sys;
        sys.standard_host();
        BOOST_TEST(
            run_init(sys, std::string{good_config} + "sriov port 0000:00:01.0 pf 8086:1592 vfs 2\n",
                     "hull.server_id=1\n") == 1);
        BOOST_TEST(!fs::exists(sys.root() / "init/args"));
    }
}

BOOST_AUTO_TEST_SUITE_END()

#if AK_CARDLESS_HOSTS  // kvm is cardless code (cardless_off_test covers the refusal)
// helm-kvm-guests tasks 8-9: what oar-net's uplink and the active helm
// guest are given, from sysfs.
BOOST_AUTO_TEST_SUITE(kvm_functions)

BOOST_AUTO_TEST_CASE(resolves_each_kind_of_uplink,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    FakeSysfs sys;
    sys.device("0000:19:00.0", {}, "1af4:1041", 21);  // virtio-net
    sys.device("0000:1a:00.0", {}, "8086:1592", 22);  // E810
    sys.device("0000:1b:00.0", {}, "15b3:101d", 23);  // ConnectX, kernel driver
    sys.touch("devices/pci0000:00/0000:1b:00.0/net/enp27s0np0/ifindex");
    sys.device("0000:1c:00.0", {}, "8086:1592", 24);
    sys.device("0000:1c:00.1", {}, "8086:1592", 24);  // shares the group

    const auto net = [](std::string bdf, UplinkDriver driver) {
        BoardRule r;
        r.board = ak::proto::SoftwareBoard::oar_net;
        r.uplink_bdf = std::move(bdf);
        r.driver = driver;
        return r;
    };
    BoardRule blk;
    blk.board = ak::proto::SoftwareBoard::oar_blk;
    for (const auto& [bdf, driver, uplink, group] :
         {std::tuple{"0000:19:00.0", UplinkDriver::vfio, "vfio:0000:19:00.0",
                     std::optional<std::uint32_t>{21}},
          std::tuple{"0000:1a:00.0", UplinkDriver::vfio, "dpdk:0000:1a:00.0",
                     std::optional<std::uint32_t>{22}},
          std::tuple{"0000:1b:00.0", UplinkDriver::xdp, "enp27s0np0",
                     std::optional<std::uint32_t>{}}}) {
        std::vector<BoardRule> boards{net(bdf, driver), blk};
        BOOST_TEST_REQUIRE(resolve_board_uplinks(boards, sys.root()).has_value());
        BOOST_TEST(boards[0].uplink == uplink);
        BOOST_TEST((boards[0].uplink_group == group));
        BOOST_TEST(boards[1].uplink.empty());
    }
    std::vector<BoardRule> shared{net("0000:1c:00.0", UplinkDriver::vfio)};
    const auto refused = resolve_board_uplinks(shared, sys.root());
    BOOST_TEST_REQUIRE(!refused.has_value());
    BOOST_TEST(refused.error().find("shared") != std::string::npos);
    std::vector<BoardRule> no_netdev{net("0000:1a:00.0", UplinkDriver::xdp)};
    BOOST_TEST(!resolve_board_uplinks(no_netdev, sys.root()).has_value());
}

BOOST_AUTO_TEST_CASE(gives_the_active_guest_its_disk_and_control_port,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    FakeSysfs sys;
    sys.device("0000:3b:00.0", {}, "144d:a80a", 31);  // the helm disk
    sys.device("0000:19:00.1", {}, "8086:1592", 32);  // a spare port
    sys.device("0000:19:00.2", {}, "8086:1592", 33);
    sys.device("0000:19:00.3", {}, "8086:1592", 33);  // shares the group

    KvmConfig cfg;
    cfg.helm_disk = "0000:3b:00.0";
    cfg.control_port = {.kind = ControlPortKind::pci, .bdf = "0000:19:00.1", .vlan = 0};
    const auto pci = helm_functions(cfg, sys.root(), "/run/hull/boards");
    BOOST_TEST_REQUIRE(pci.has_value());
    BOOST_TEST_REQUIRE(pci->size() == 2U);
    BOOST_TEST(pci->at(0).device_id == "ak-helm-disk");
    BOOST_TEST(pci->at(0).iommu_group == 31U);
    BOOST_TEST(pci->at(1).device_id == "ak-helm-control");
    BOOST_TEST(pci->at(1).bdf == "0000:19:00.1");
    BOOST_TEST(pci->at(1).iommu_group == 32U);
    BOOST_TEST(pci->at(1).socket.empty());

    // On a single-port host it is oar-net's control function.
    cfg.control_port = {.kind = ControlPortKind::oar_net_vlan, .bdf = {}, .vlan = 10};
    const auto vlan = helm_functions(cfg, sys.root(), "/run/hull/boards");
    BOOST_TEST_REQUIRE(vlan.has_value());
    BOOST_TEST_REQUIRE(vlan->size() == 2U);
    BOOST_TEST(vlan->at(1).socket == fs::path{"/run/hull/boards/oar-net/control.sock"});

    // A control port that shares its group would hand the guest more.
    cfg.control_port = {.kind = ControlPortKind::pci, .bdf = "0000:19:00.2", .vlan = 0};
    const auto shared = helm_functions(cfg, sys.root(), "/run/hull/boards");
    BOOST_TEST_REQUIRE(!shared.has_value());
    BOOST_TEST(shared.error().find("ak-helm-control") != std::string::npos);
    cfg.helm_disk = "0000:99:00.0";
    BOOST_TEST(!helm_functions(cfg, sys.root(), "/run/hull/boards").has_value());
}

BOOST_AUTO_TEST_SUITE_END()
#endif  // AK_CARDLESS_HOSTS

#if AK_HOST_STORAGE_VM
// storage-vm-nvme Requirement 19: a BlueField-2 host's storage VMs.
BOOST_AUTO_TEST_SUITE(bluefield2_storage_vms, *boost::unit_test::timeout(unit_timeout_seconds))

constexpr std::string_view bf2_head = R"(mailbox 15b3:a2d6
server-id mailbox
profile bluefield2
slot 0 port 0000:00:01.0 type nic_vf id 8086:1889
)";

BOOST_AUTO_TEST_CASE(storage_vms_parse_and_the_first_serves_the_target) {
    const auto cfg = parse_host_config(std::string{bf2_head} +
                                       "storage-vm 1 cpus 6-8 slot 9 functions 2\n"
                                       "storage-vm-drive 1 pci 0000:05:00.0\n"
                                       "storage-vm-net 1 pci 0000:06:00.1\n"
                                       "storage-vm 2 cpus 9-11 slot 10 functions 2\n"
                                       "storage-vm-net 2 pci 0000:06:00.2\n");
    BOOST_TEST_REQUIRE(cfg.has_value(), cfg.error().reason);
    BOOST_TEST(cfg->bluefield2);
    BOOST_TEST(!cfg->kvm.has_value());
    BOOST_TEST_REQUIRE(cfg->storage_vms.size() == 2U);
    BOOST_TEST(cfg->storage_vms[0].number == 1U);
    BOOST_TEST(cfg->storage_vms[0].target);
    BOOST_TEST(!cfg->storage_vms[1].target);
    BOOST_TEST(cfg->storage_vms[0].drives == std::vector<std::string>{"0000:05:00.0"});
    BOOST_TEST(cfg->storage_vms[1].net.bdf == "0000:06:00.2");
    // profile bluefield2 alone stays a plain card host.
    const auto plain = parse_host_config(bf2_head);
    BOOST_TEST_REQUIRE(plain.has_value(), plain.error().reason);
    BOOST_TEST(plain->storage_vms.empty());
}

BOOST_AUTO_TEST_CASE(storage_vms_keep_off_the_slot_lines) {
    const std::string vm = "storage-vm 1 cpus 6-8 slot 9 functions 2\n";
    BOOST_TEST(reason(std::string{bf2_head} + vm + "storage-vm-net 1 oar-net vlan 20\n") ==
               "on profile bluefield2 storage-vm-net is pci <bdf>, a host function of the card");
    BOOST_TEST(reason(std::string{bf2_head} + "storage-vm 1 cpus 6-8 slot 0 functions 2\n" +
                      "storage-vm-net 1 pci 0000:06:00.1\n") ==
               "a storage VM's slot is also a slot line's");
    BOOST_TEST(reason(std::string{bf2_head} + vm + "storage-vm-net 1 pci 0000:00:01.0\n") ==
               "a storage VM's function is also a slot line's port");
    BOOST_TEST(reason(std::string{bf2_head} + vm + "storage-vm-drive 1 pci 0000:00:01.0\n" +
                      "storage-vm-net 1 pci 0000:06:00.1\n") ==
               "a storage VM's function is also a slot line's port");
    BOOST_TEST(reason(std::string{bf2_head} + "profile bluefield2\n") == "second profile line");
    // host-model-profiles Requirement 7.2: the storage VMs' CPUs are
    // guest CPUs.
    const std::string vm_lines = vm + "storage-vm-net 1 pci 0000:06:00.1\n";
    BOOST_TEST(
        parse_host_config(std::string{bf2_head} + vm_lines + "guest-cpus 2-11\n").has_value());
    BOOST_TEST(reason(std::string{bf2_head} + vm_lines + "guest-cpus 2-7\n") ==
               "CPU 8 is a helm seat's or storage VM's but not in guest-cpus");
    // Without a profile, a host has no storage VMs.
    BOOST_TEST(reason(std::string{good_config} + vm + "storage-vm-net 1 pci 0000:06:00.1\n") ==
               "storage-vm lines need profile kvm or profile bluefield2");
}

BOOST_AUTO_TEST_SUITE_END()
#endif  // AK_HOST_STORAGE_VM

#if AK_DIRECT_DRIVES
// storage-vm-nvme Requirement 20.1: a slot of direct-attached drives.
BOOST_AUTO_TEST_SUITE(direct_drives, *boost::unit_test::timeout(unit_timeout_seconds))

constexpr std::string_view drive_line = "direct-drive 4 port 0000:00:04.0 id 144d:a80a\n";

BOOST_AUTO_TEST_CASE(a_direct_drive_line_is_a_slot_of_whole_drives) {
    const auto c = parse_host_config(std::string{good_config} + std::string{drive_line});
    BOOST_TEST_REQUIRE(c.has_value(), c.error().reason);
    BOOST_TEST_REQUIRE(c->slots.size() == 3U);
    BOOST_TEST(c->slots[2].slot == 4U);
    BOOST_TEST(c->slots[2].port == "0000:00:04.0");
    BOOST_TEST(c->slots[2].type == mb::DeviceType::nvme_drive);
    BOOST_TEST((c->slots[2].id == PciId{.vendor = 0x144d, .device = 0xa80a}));
    // A second port for the same slot numbers across both.
    const auto two = parse_host_config(std::string{good_config} + std::string{drive_line} +
                                       "direct-drive 4 port 0000:00:05.0 id 144d:a80a\n");
    BOOST_TEST_REQUIRE(two.has_value(), two.error().reason);
    BOOST_TEST(two->slots.size() == 4U);
}

BOOST_AUTO_TEST_CASE(a_direct_drive_line_is_checked) {
    const std::string head{good_config};
    BOOST_TEST(reason(head + "slot 4 port 0000:00:04.0 type nvme_drive id 144d:a80a\n") ==
               "a direct drive takes a direct-drive line");
    BOOST_TEST(reason(head + "direct-drive 4 port 0000:00:04.0\n") ==
               "direct-drive <n> port <bdf> id <vendor>:<device>");
    BOOST_TEST(reason(head + "direct-drive 255 port 0000:00:04.0 id 144d:a80a\n") ==
               "bad slot number");
    BOOST_TEST(reason(head + "direct-drive 4 port 00:04.0 id 144d:a80a\n") == "bad port address");
    BOOST_TEST(reason(head + "direct-drive 4 port 0000:00:04.0 id 144d\n") == "bad PCI ID");
    // Slot 1 is the block function's: one slot, one kind of function.
    BOOST_TEST(reason(head + "direct-drive 1 port 0000:00:04.0 id 144d:a80a\n") ==
               "a slot's lines name different functions");
    BOOST_TEST(reason(head + "direct-drive 4 port 0000:00:02.0 id 144d:a80a\n") ==
               "port listed twice");
}

BOOST_AUTO_TEST_CASE(discovery_numbers_the_drives_below_the_port) {
    FakeSysfs sys;
    sys.standard_host();
    sys.device("0000:00:04.0", {}, "8086:7a3b", 10);
    sys.device("0000:04:00.0", "0000:00:04.0", "144d:a80a", 11, false, "vfio-pci");
    const auto cfg = parse_host_config(std::string{good_config} + std::string{drive_line});
    BOOST_TEST_REQUIRE(cfg.has_value());
    const auto found = discover(*cfg, sys.root());
    BOOST_TEST_REQUIRE(found.has_value());
    BOOST_TEST_REQUIRE(found->functions.size() == 4U);
    const auto& d = found->functions[3];
    BOOST_TEST(d.bdf == "0000:04:00.0");
    BOOST_TEST(d.ref.slot == 4U);
    BOOST_TEST(d.ref.function == 0U);
    BOOST_TEST(d.ref.type == mb::DeviceType::nvme_drive);
    BOOST_TEST(check_direct_drives(*cfg, *found).has_value());
}

BOOST_AUTO_TEST_CASE(a_direct_drive_is_no_other_parts_function) {
    const auto cfg = parse_host_config(std::string{good_config} + std::string{drive_line});
    BOOST_TEST_REQUIRE(cfg.has_value());
    HostDiscovery found{.mailbox_bdf = "0000:04:00.0", .functions = {}};
    found.functions.push_back(
        InventoryEntry{.ref = {.slot = 4, .type = mb::DeviceType::nvme_drive, .function = 0},
                       .bdf = "0000:04:00.0"});
    const auto r = check_direct_drives(*cfg, found);
    BOOST_TEST_REQUIRE(!r.has_value());
    BOOST_TEST(r.error() == "direct drive 0000:04:00.0 is also another part's function");
}

#if AK_HOST_STORAGE_VM
BOOST_AUTO_TEST_CASE(a_storage_vm_drive_is_no_direct_drive) {
    const std::string bf2 =
        "mailbox 15b3:a2d6\nserver-id mailbox\nprofile bluefield2\n"
        "slot 0 port 0000:00:01.0 type nic_vf id 8086:1889\n"
        "storage-vm 1 cpus 6-8 slot 9 functions 2\n"
        "storage-vm-drive 1 pci 0000:05:00.0\n"
        "storage-vm-net 1 pci 0000:06:00.1\n";
    // The port itself, at parse time (the storage VM's own check sees it
    // first) ...
    BOOST_TEST(reason(bf2 + "direct-drive 4 port 0000:05:00.0 id 144d:a80a\n") ==
               "a storage VM's function is also a slot line's port");
    // ... and the drive found below another port, once discovered.
    const auto cfg = parse_host_config(bf2 + "direct-drive 4 port 0000:00:05.0 id 144d:a80a\n");
    BOOST_TEST_REQUIRE(cfg.has_value(), cfg.error().reason);
    HostDiscovery found{.mailbox_bdf = "0000:00:1f.0", .functions = {}};
    found.functions.push_back(
        InventoryEntry{.ref = {.slot = 4, .type = mb::DeviceType::nvme_drive, .function = 0},
                       .bdf = "0000:05:00.0"});
    BOOST_TEST(!check_direct_drives(*cfg, found).has_value());
}
#endif

#if AK_CARDLESS_HOSTS
// A khold or S3 service VM's drive and the helm disk keep data across
// reboots: neither can also be a direct drive, by port or once found.
BOOST_AUTO_TEST_CASE(a_service_vm_drive_or_the_helm_disk_is_no_direct_drive) {
    const std::string kvm =
        "server-id cmdline\nprofile kvm\n"
        "helm-guest cpus 0,48 memory 2048\n"
        "helm-control-port pci 0000:19:00.1\n"
        "helm-disk pci 0000:3b:00.0\n"
        "service-vm-drive pci 0000:41:00.0\n";
    BOOST_TEST_REQUIRE(reason(kvm) == "accepted");
    for (const auto* port : {"0000:41:00.0", "0000:3b:00.0", "0000:19:00.1"}) {
        BOOST_TEST_CONTEXT(port) {
            BOOST_TEST(reason(kvm + "direct-drive 4 port " + port + " id 144d:a80a\n") !=
                       "accepted");
        }
    }
    const auto cfg = parse_host_config(kvm + "direct-drive 4 port 0000:00:05.0 id 144d:a80a\n");
    BOOST_TEST_REQUIRE(cfg.has_value(), cfg.error().reason);
    for (const auto* bdf : {"0000:41:00.0", "0000:3b:00.0"}) {
        BOOST_TEST_CONTEXT(bdf) {
            HostDiscovery found{.mailbox_bdf = {}, .functions = {}};
            found.functions.push_back(InventoryEntry{
                .ref = {.slot = 4, .type = mb::DeviceType::nvme_drive, .function = 0}, .bdf = bdf});
            BOOST_TEST(!check_direct_drives(*cfg, found).has_value());
        }
    }
}
#endif

BOOST_AUTO_TEST_SUITE_END()
#endif  // AK_DIRECT_DRIVES
