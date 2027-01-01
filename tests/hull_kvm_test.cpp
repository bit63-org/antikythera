// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/helm-kvm-guests/ task 3: hull.conf's kvm lines, the cores
// and pages the profile holds back from tenants, a helm guest's Cloud
// Hypervisor configuration, the helm guest image check, and the helm
// supervisor's state machine with a fake launcher.

#define BOOST_TEST_MODULE hull_kvm_test
#include <boost/test/unit_test.hpp>

#include <sys/eventfd.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "ed25519_test_support.hpp"
#include "hull/ch_config.hpp"
#include "hull/helm_supervisor.hpp"
#include "hull/host_setup.hpp"
#include "hull/kvm_config.hpp"
#include "hull/measured_boot.hpp"
#include "hull/resource_allocator.hpp"
#include "proto/host_image.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace proto = ak::proto;
using ak::hull::CpuId;
using ak::hull::HelmEvent;
using ak::hull::HelmFenced;
using ak::hull::HelmFunction;
using ak::hull::HelmGuestVm;
using ak::hull::HelmImageError;
using ak::hull::HelmPromoted;
using ak::hull::HelmSeat;
using ak::hull::HelmSupervisor;
using ak::hull::KvmConfig;
using ak::hull::LaunchError;
using ak::hull::LaunchFailure;
using ak::hull::parse_host_config;
using ak::test::unit_timeout_seconds;
using State = proto::HelmGuestState;

BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<State>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<std::uint8_t>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(State)
BOOST_TEST_DONT_PRINT_LOG_VALUE(proto::HelmGroupChange)
BOOST_TEST_DONT_PRINT_LOG_VALUE(std::optional<HelmImageError>)
BOOST_TEST_DONT_PRINT_LOG_VALUE(HelmImageError)
BOOST_TEST_DONT_PRINT_LOG_VALUE(HelmSeat)

namespace {

// The design's example, with the line it replaces (`mailbox`) left out.
constexpr std::string_view design_example = R"(server-id cmdline
profile kvm
helm-guest cpus 0,48 standby-cpus 1,49/2,50 memory 2048 standby-memory 1024 max 3
helm-control-port pci 0000:19:00.1          # or: helm-control-port oar-net vlan 10
helm-disk pci 0000:3b:00.0                  # whole device, alone in its IOMMU group
board oar-net cpus 3-5 memory 4096 uplink pci 0000:19:00.0 driver vfio slot 8 functions 4
board oar-blk cpus 6-7 memory 6144 slot 9 functions 2 args --queue-depth 64
tpm-proxy /dev/tpmrm0 nv-range 0x01c10000-0x01c100ff
)";

constexpr std::string_view minimal = R"(server-id cmdline
profile kvm
helm-guest cpus 0,48 memory 2048
helm-control-port pci 0000:19:00.1
helm-disk pci 0000:3b:00.0
)";

auto kvm_of(std::string_view text) -> KvmConfig {
    const auto c = parse_host_config(text);
    BOOST_TEST_REQUIRE(c.has_value(), (c ? "" : c.error().reason));
    BOOST_TEST_REQUIRE(c->kvm.has_value());
    return *c->kvm;
}

// The reason the text is refused, and its line; "" if it is accepted.
auto refusal(std::string_view text) -> std::string {
    const auto c = parse_host_config(text);
    return c ? std::string{} : c.error().reason;
}

auto with(std::string_view extra) -> std::string {
    return std::string{minimal} + std::string{extra} + "\n";
}

}  // namespace

BOOST_AUTO_TEST_SUITE(config)

BOOST_AUTO_TEST_CASE(the_design_example_parses, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto k = kvm_of(design_example);
    BOOST_TEST(k.helm.active.cpus == (std::vector<CpuId>{0, 48}), boost::test_tools::per_element());
    BOOST_TEST(k.helm.active.memory_mib == 2048U);
    BOOST_TEST(k.helm.max() == 3);
    BOOST_TEST_REQUIRE(k.helm.standbys.size() == 2U);
    BOOST_TEST(k.helm.standbys[0].cpus == (std::vector<CpuId>{1, 49}),
               boost::test_tools::per_element());
    BOOST_TEST(k.helm.standbys[1].cpus == (std::vector<CpuId>{2, 50}),
               boost::test_tools::per_element());
    BOOST_TEST(k.helm.standbys[1].memory_mib == 1024U);
    BOOST_TEST(k.helm.image == fs::path{ak::hull::default_helm_guest_image});
    BOOST_TEST((k.control_port.kind == ak::hull::ControlPortKind::pci));
    BOOST_TEST(k.control_port.bdf == "0000:19:00.1");
    BOOST_TEST(k.helm_disk == "0000:3b:00.0");
    BOOST_TEST_REQUIRE(k.boards.size() == 2U);
    BOOST_TEST((k.boards[0].board == proto::SoftwareBoard::oar_net));
    BOOST_TEST(k.boards[0].uplink_bdf == "0000:19:00.0");
    BOOST_TEST((k.boards[0].driver == ak::hull::UplinkDriver::vfio));
    BOOST_TEST((k.boards[1].board == proto::SoftwareBoard::oar_blk));
    BOOST_TEST(k.boards[1].memory_mib == 6144U);
    BOOST_TEST(k.boards[0].slot == 8);
    BOOST_TEST(k.boards[0].functions == 4U);
    BOOST_TEST(k.boards[0].args.empty());
    BOOST_TEST(k.boards[1].args == (std::vector<std::string>{"--queue-depth", "64"}),
               boost::test_tools::per_element());
    const auto inv = ak::hull::kvm_board_inventory(k);
    BOOST_TEST_REQUIRE(inv.size() == 6U);
    BOOST_TEST((inv[3].ref ==
                ak::helm::mailbox::DeviceRef{
                    .slot = 8, .type = ak::helm::mailbox::DeviceType::nic_vf, .function = 3}));
    BOOST_TEST((inv[5].ref ==
                ak::helm::mailbox::DeviceRef{
                    .slot = 9, .type = ak::helm::mailbox::DeviceType::blk_fn, .function = 1}));
    BOOST_TEST((inv[5].kind == ak::hull::FunctionKind::vfio_user));
    BOOST_TEST(inv[5].board_function == 1U);
    // The text the inventory file carries round-trips.
    BOOST_TEST((ak::hull::parse_inventory(ak::hull::format_inventory(inv)).value() == inv));
    BOOST_TEST_REQUIRE(k.tpm.has_value());
    BOOST_TEST(k.tpm->device == fs::path{"/dev/tpmrm0"});
    BOOST_TEST(k.tpm->nv_first == 0x01c1'0000U);
    BOOST_TEST(k.tpm->nv_last == 0x01c1'00ffU);
}

BOOST_AUTO_TEST_CASE(defaults_and_options, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto k = kvm_of(minimal);
    BOOST_TEST(k.helm.max() == 1);
    BOOST_TEST(k.boards.empty());
    BOOST_TEST(!k.tpm.has_value());

    const auto v = kvm_of(R"(server-id cmdline
profile kvm
helm-guest memory 1024 cpus 7 image /helm/guest.img
helm-control-port oar-net vlan 10
helm-disk pci 0000:3b:00.0
board oar-net cpus 2-5 memory 4096 uplink pci 0000:19:00.0 driver xdp slot 8 functions 1
)");
    BOOST_TEST(v.helm.image == fs::path{"/helm/guest.img"});
    BOOST_TEST((v.control_port.kind == ak::hull::ControlPortKind::oar_net_vlan));
    BOOST_TEST(v.control_port.vlan == 10U);
    BOOST_TEST((v.boards.at(0).driver == ak::hull::UplinkDriver::xdp));
    // oar-net serves that control port (task 9).
    BOOST_TEST((v.boards.at(0).control_vlan == std::optional<std::uint16_t>{10}));
    // Boards come out in board order whatever the file's.
    const auto o =
        kvm_of(with("board oar-blk cpus 6 memory 64 slot 9 functions 1\n"
                    "board oar-net cpus 5 memory 64 uplink pci 0000:19:00.0 driver vfio slot 8 "
                    "functions 1"));
    BOOST_TEST((o.boards.at(0).board == proto::SoftwareBoard::oar_net));
}

BOOST_AUTO_TEST_CASE(kvm_replaces_the_mailbox_line,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(refusal(with("mailbox 1af4:1041")) == "profile kvm has no mailbox line");
    // Without kvm the mailbox is still required, and nothing else changes.
    BOOST_TEST(ak::hull::parse_host_config("server-id cmdline\n").has_value());  // mailbox table
    const auto plain = parse_host_config("mailbox 1af4:1041\nserver-id cmdline\n");
    BOOST_TEST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->kvm.has_value());
}

BOOST_AUTO_TEST_CASE(kvm_lines_need_profile_kvm, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(refusal("mailbox 1af4:1041\nserver-id cmdline\nhelm-disk pci 0000:3b:00.0\n")
                   .starts_with("helm-guest, helm-control-port"));
    BOOST_TEST(refusal("mailbox 1af4:1041\nserver-id cmdline\nprofile harbor\n") ==
               "hull.conf names only profile kvm");
    BOOST_TEST(refusal("server-id cmdline\nprofile kvm\n") ==
               "profile kvm needs helm-guest, helm-control-port and helm-disk");
    BOOST_TEST(refusal(with("profile kvm")) == "second profile line");
}

BOOST_AUTO_TEST_CASE(helm_guest_budgets, *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto guest = [](std::string_view line) {
        return refusal(std::string{"server-id cmdline\nprofile kvm\n"} + std::string{line} +
                       "\nhelm-control-port pci 0000:19:00.1\nhelm-disk pci 0000:3b:00.0\n");
    };
    BOOST_TEST(
        guest("helm-guest cpus 0 memory 1024 max 2 standby-cpus 1 standby-memory 512").empty());
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 max 3 standby-cpus 1 standby-memory 512") ==
               "standby-cpus needs one list per standby (max - 1)");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 max 2") ==
               "max 2 or 3 needs standby-cpus and standby-memory");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 standby-cpus 1 standby-memory 512") ==
               "standby-cpus and standby-memory need max 2 or 3");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 max 4") == "helm-guest max is 1 to 3");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 max 0") == "helm-guest max is 1 to 3");
    BOOST_TEST(guest("helm-guest cpus 0 memory") == "helm-guest takes <key> <value> pairs");
    BOOST_TEST(guest("helm-guest memory 1024") == "helm-guest needs cpus and memory");
    BOOST_TEST(guest("helm-guest cpus 0 memory 0") == "bad helm-guest memory");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1048577") == "bad helm-guest memory");
    BOOST_TEST(guest("helm-guest cpus 3,1 memory 1024") == "bad helm-guest cpus");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 cpus 1") ==
               "unknown or repeated helm-guest key");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 image relative.img") ==
               "helm-guest image is not an absolute normal path");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 image /a/../b.img") ==
               "helm-guest image is not an absolute normal path");
    BOOST_TEST(guest("helm-guest cpus 0 memory 1024 max 2 standby-cpus 1/ standby-memory 512") ==
               "bad helm-guest standby-cpus");
}

BOOST_AUTO_TEST_CASE(nothing_is_in_two_places, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(refusal(with("board oar-blk cpus 5 memory 64 slot 9 functions 1\n"
                            "board oar-net cpus 6 memory 64 uplink pci 0000:19:00.0 driver vfio "
                            "slot 9 functions 1")) == "two boards in one slot");
    BOOST_TEST(refusal(with("slot 9 port 0000:00:01.0 type gpu_whole id 10de:2236\n"
                            "board oar-blk cpus 5 memory 64 slot 9 functions 1")) ==
               "a board's slot is also a slot line's");
    BOOST_TEST(refusal(with("board oar-blk cpus 48 memory 64 slot 9 functions 1")) ==
               "a CPU is in two helm seats, boards or storage VMs");
    BOOST_TEST(refusal(R"(server-id cmdline
profile kvm
helm-guest cpus 0 memory 1024 max 2 standby-cpus 0 standby-memory 512
helm-control-port pci 0000:19:00.1
helm-disk pci 0000:3b:00.0
)") == "a CPU is in two helm seats, boards or storage VMs");
    BOOST_TEST(refusal(R"(server-id cmdline
profile kvm
helm-guest cpus 0 memory 1024
helm-control-port pci 0000:3b:00.0
helm-disk pci 0000:3b:00.0
)") == "helm-control-port and helm-disk name the same function");
    BOOST_TEST(refusal(with("board oar-net cpus 5 memory 64 uplink pci 0000:19:00.1 driver vfio "
                            "slot 8 functions 1")) ==
               "oar-net's uplink is also the control port or the helm disk");
    BOOST_TEST(refusal(with("board oar-blk cpus 5 memory 64 slot 9 functions 1\n"
                            "board oar-blk cpus 6 memory 64 slot 10 functions 1")) ==
               "board listed twice");
    BOOST_TEST(refusal(R"(server-id cmdline
profile kvm
helm-guest cpus 0 memory 1024
helm-control-port oar-net vlan 10
helm-disk pci 0000:3b:00.0
)") == "helm-control-port oar-net needs board oar-net");
}

BOOST_AUTO_TEST_CASE(each_line_is_strict, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::vector<std::pair<std::string_view, std::string_view>> cases{
        {"helm-control-port pci 0000:19:00.2", "second helm-control-port line"},
        {"helm-disk pci 0000:3b:00.0", "second helm-disk line"},
        {"helm-disk 0000:3b:00.0", "second helm-disk line"},
        {"board oar-gpu cpus 1 memory 1", "unknown board"},
        {"board oar-blk cpus 9 memory 64 uplink pci 0000:19:00.0 driver vfio",
         "a board line ends slot <n> functions <n> [args ARG...]"},
        {"board oar-blk cpus 9 memory 64",
         "a board line ends slot <n> functions <n> [args ARG...]"},
        {"board oar-blk cpus 9 memory 64 slot 9 functions 1 args",
         "a board line ends slot <n> functions <n> [args ARG...]"},
        {"board oar-blk cpus 9 memory 64 slot 255 functions 1", "bad board slot"},
        {"board oar-blk cpus 9 memory 64 slot 9 functions 0", "board functions is 1 to 64"},
        {"board oar-blk cpus 9 memory 64 slot 9 functions 65", "board functions is 1 to 64"},
        {"board oar-net cpus 9 memory 64",
         "board oar-net cpus <list> memory <MiB> uplink pci <bdf> driver vfio|xdp slot <n> "
         "functions <n> [args ...]"},
        {"board oar-net cpus 9 memory 64 uplink pci 0000:19:00.0 driver dpdk slot 8 functions 1",
         "oar-net uplink driver is vfio or xdp"},
        {"board oar-blk cpus 9-8 memory 64 slot 9 functions 1", "bad board cpus"},
        {"board oar-blk cpus 9 memory 0 slot 9 functions 1", "bad board memory"},
        {"tpm-proxy /dev/tpmrm0 nv-range 0x01000000-0x01ffffff", ""},
        {"tpm-proxy /dev/tpmrm0 nv-range 0x00ffffff-0x01000000",
         "tpm-proxy nv-range is NV index handles 0x01000000-0x01ffffff, first <= last"},
        {"tpm-proxy /dev/tpmrm0 nv-range 0x01000002-0x01000001",
         "tpm-proxy nv-range is NV index handles 0x01000000-0x01ffffff, first <= last"},
        {"tpm-proxy /dev/tpmrm0 nv-range 0x01C10000-0x01c100ff",
         "tpm-proxy nv-range is NV index handles 0x01000000-0x01ffffff, first <= last"},
        {"tpm-proxy /dev/tpmrm0 nv-range 0x01c10000", "bad tpm-proxy nv-range"},
        {"tpm-proxy tpmrm0 nv-range 0x01c10000-0x01c10001",
         "tpm-proxy device is not an absolute normal path"},
        {"tpm-proxy /dev/tpmrm0 0x01c10000-0x01c10001",
         "tpm-proxy <device> nv-range 0x<first>-0x<last>"},
    };
    for (const auto& [line, why] : cases) {
        BOOST_TEST_CONTEXT(line) {
            BOOST_TEST(refusal(with(line)) == why);
        }
    }
    const std::vector<std::pair<std::string_view, std::string_view>> ports{
        {"helm-control-port pci 0000:19:00.8", "bad helm-control-port address"},
        {"helm-control-port oar-net vlan 4095", "helm-control-port vlan is 1 to 4094"},
        {"helm-control-port oar-net vlan 0", "helm-control-port vlan is 1 to 4094"},
        {"helm-control-port usb 1",
         "helm-control-port pci <bdf> | helm-control-port oar-net vlan <n>"},
    };
    for (const auto& [line, why] : ports) {
        BOOST_TEST_CONTEXT(line) {
            BOOST_TEST(refusal(std::string{"server-id cmdline\nprofile kvm\n"
                                           "helm-guest cpus 0 memory 1024\n"
                                           "helm-disk pci 0000:3b:00.0\n"} +
                               std::string{line} + "\n") == why);
        }
    }
    // A refused kvm line reports its own line number.
    const auto c = parse_host_config(with("board oar-blk cpus 9 memory 0 slot 9 functions 1"));
    BOOST_TEST_REQUIRE(!c.has_value());
    BOOST_TEST(c.error().line == 6U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(budget)

BOOST_AUTO_TEST_CASE(the_profile_holds_back_its_cores_and_pages,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto k = kvm_of(design_example);
    BOOST_TEST(
        ak::hull::kvm_reserved_cpus(k) == (std::vector<CpuId>{0, 1, 2, 3, 4, 5, 6, 7, 48, 49, 50}),
        boost::test_tools::per_element());
    std::vector<CpuId> isolated;
    for (CpuId c = 0; c < 96; ++c) {
        isolated.push_back(c);
    }
    const auto tenants = ak::hull::kvm_tenant_cpus(isolated, k);
    BOOST_TEST(tenants.size() == 96U - 11U);
    for (const auto c : ak::hull::kvm_reserved_cpus(k)) {
        BOOST_TEST(!std::ranges::binary_search(tenants, c));
    }
    // 2048 MiB is 2 pages, each 1024 MiB standby 1.
    BOOST_TEST(ak::hull::kvm_helm_hugepages(k) == 4U);
    const auto seats = ak::hull::kvm_seats(k);
    BOOST_TEST_REQUIRE(seats.size() == 3U);
    BOOST_TEST(seats[0] == k.helm.active);
    BOOST_TEST(seats[2] == k.helm.standbys[1]);
}

BOOST_AUTO_TEST_CASE(tenants_never_get_a_core_with_a_held_back_thread,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    // Cores {0,4} {1,5} {2,6} {3,7}; helm takes thread 4 only, a board
    // thread 1 only. Neither core may go to a tenant, though half of each
    // is in the tenant set: the allocator hands out whole cores only.
    const auto topo = ak::hull::CpuTopology::from_cores({{0, 4}, {1, 5}, {2, 6}, {3, 7}}).value();
    const auto k = kvm_of(R"(server-id cmdline
profile kvm
helm-guest cpus 4 memory 1024
helm-control-port pci 0000:19:00.1
helm-disk pci 0000:3b:00.0
board oar-blk cpus 1 memory 64 slot 9 functions 1
)");
    const std::vector<CpuId> all{0, 1, 2, 3, 4, 5, 6, 7};
    const auto tenants = ak::hull::kvm_tenant_cpus(all, k);
    ak::hull::ResourceAllocator allocator{topo, tenants, 8 - ak::hull::kvm_helm_hugepages(k)};
    BOOST_TEST(allocator.guest_cores() == 2U);
    BOOST_TEST(allocator.total_hugepages() == 7U);
    const auto a = allocator.allocate(1, 4, 1024);
    BOOST_TEST_REQUIRE(a.has_value());
    BOOST_TEST(a->cpus == (std::vector<CpuId>{2, 3, 6, 7}), boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(helm_guest_vm_ids_are_apart,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(ak::hull::is_helm_guest_vm_id(ak::hull::helm_guest_vm_id(1)));
    BOOST_TEST(ak::hull::is_helm_guest_vm_id(ak::hull::helm_guest_vm_id(3)));
    BOOST_TEST(!ak::hull::is_helm_guest_vm_id(1));
    BOOST_TEST(!ak::hull::is_helm_guest_vm_id(0xFFFF'FFFF'FFFF'FEFFU));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(vm_config)

BOOST_AUTO_TEST_CASE(a_helm_guest_gets_a_vsock_and_prefaulted_memory,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const HelmSeat seat{.cpus = {0, 48}, .memory_mib = 2048};
    const auto a = ak::hull::helm_seat_allocation(2, seat);
    BOOST_TEST(a.vm_id == ak::hull::helm_guest_vm_id(2));
    BOOST_TEST(a.vcpus == 2U);
    BOOST_TEST(a.hugepages == 2U);
    const ak::hull::BootPayload payload{
        .firmware = {}, .kernel = "/.extra/helm-guest.img", .cmdline = {}, .initramfs = {}};
    const auto plain = ak::hull::vm_config_json(a, payload);
    BOOST_TEST(plain.find("vsock") == std::string::npos);
    BOOST_TEST(plain.find("prefault") == std::string::npos);
    const auto j = ak::hull::vm_config_json(
        a, payload,
        {.vsock = ak::hull::VsockDevice{.cid = 3, .socket = "/run/hull/vm-1/vsock"},
         .prefault = true,
         .tpm = "/run/hull/vm-1/tpm"});
    BOOST_TEST(j.find(R"("shared":false,"prefault":true})") != std::string::npos, j);
    BOOST_TEST(j.ends_with(R"(,"tpm":{"socket":"/run/hull/vm-1/tpm"})"
                           R"(,"vsock":{"cid":3,"socket":"/run/hull/vm-1/vsock"}})"),
               j);
    BOOST_TEST(j.find(R"("affinity":[{"vcpu":0,"host_cpus":[0]},{"vcpu":1,"host_cpus":[48]}])") !=
                   std::string::npos,
               j);
    // Without extras the configuration is exactly the tenant one.
    BOOST_TEST(ak::hull::vm_config_json(a, payload, {}) == plain);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(image)

namespace {

constexpr ak::hull::KeyId image_key_id = 7;

struct Signed {
    std::vector<std::byte> descriptor;
    std::vector<std::byte> image;
};

auto make_image(proto::HostImageKind kind = proto::HostImageKind::helm_guest) -> Signed {
    Signed s;
    for (int i = 0; i < 1000; ++i) {
        s.image.push_back(static_cast<std::byte>(i * 7));
    }
    proto::HostImage h;
    h.key_id = image_key_id;
    h.image_version = 3;
    h.size = s.image.size();
    h.kind = kind;
    h.digest = ak::hull::sha256(s.image).value();
    s.descriptor = proto::encode_host_image(h).value();
    const ak::test::TestSigner signer{ak::test::rfc_test1_secret};
    const auto sig = signer.sign(proto::host_image_signed_bytes(s.descriptor));
    proto::set_host_image_signature(s.descriptor, sig);
    return s;
}

auto keys() -> ak::hull::SignatureVerifier {
    const std::array k{ak::test::controller_key(image_key_id, ak::test::rfc_test1_public)};
    return ak::hull::SignatureVerifier::create(k).value();
}

auto error_of(const Signed& s) -> std::optional<HelmImageError> {
    const auto r = ak::hull::verify_helm_guest_image(s.descriptor, s.image, keys());
    return r ? std::nullopt : std::optional{r.error()};
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_signed_image_verifies, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto s = make_image();
    const auto r = ak::hull::verify_helm_guest_image(s.descriptor, s.image, keys());
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->image_version == 3U);
}

BOOST_AUTO_TEST_CASE(everything_else_is_refused, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(error_of(make_image(proto::HostImageKind::hull)) == HelmImageError::wrong_kind);
    auto s = make_image();
    s.descriptor.back() ^= std::byte{1};
    BOOST_TEST(error_of(s) == HelmImageError::bad_signature);
    s = make_image();
    s.image.push_back(std::byte{0});
    BOOST_TEST(error_of(s) == HelmImageError::wrong_size);
    s = make_image();
    s.image[10] ^= std::byte{1};
    BOOST_TEST(error_of(s) == HelmImageError::wrong_digest);
    s = make_image();
    s.descriptor.pop_back();
    BOOST_TEST(error_of(s) == HelmImageError::undecodable);
    // Signed by a key hull does not have.
    s = make_image();
    const std::array other{ak::test::controller_key(8, ak::test::rfc_test2_public)};
    const auto v = ak::hull::SignatureVerifier::create(other).value();
    const auto r = ak::hull::verify_helm_guest_image(s.descriptor, s.image, v);
    BOOST_TEST((!r && r.error() == HelmImageError::unknown_key));
}

BOOST_AUTO_TEST_CASE(load_reads_the_image_and_its_descriptor,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto dir = fs::temp_directory_path() / ("hull_kvm_test_" + std::to_string(::getpid()));
    fs::create_directories(dir);
    const auto s = make_image();
    auto write = [](const fs::path& p, const std::vector<std::byte>& b) {
        std::ofstream out{p, std::ios::binary};
        out.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
    };
    const auto img = dir / "helm-guest.raw";
    write(img, s.image);
    auto r = ak::hull::load_helm_guest_image(img, keys());
    BOOST_TEST((!r && r.error() == HelmImageError::unreadable));  // no descriptor yet
    write(dir / "helm-guest.raw.akhi.raw", s.descriptor);
    r = ak::hull::load_helm_guest_image(img, keys());
    BOOST_TEST(r.has_value());
    // Matched without the keys (hull-init's boot report, task 10c), and
    // caught when the image is not the descriptor's.
    BOOST_TEST(ak::hull::inspect_helm_guest_image(img).has_value());
    // A helm guest's descriptor is no storage VM's (hull-init checks each
    // storage VM image with its own kind).
    BOOST_TEST((ak::hull::inspect_host_image(ak::proto::HostImageKind::storage_vm, img).error() ==
                HelmImageError::wrong_kind));
    auto other = s.image;
    other.back() ^= std::byte{1};
    write(img, other);
    r = ak::hull::inspect_helm_guest_image(img);
    BOOST_TEST((!r && r.error() == HelmImageError::wrong_digest));
    other.push_back(std::byte{0});
    BOOST_TEST((ak::hull::match_helm_guest_image(s.descriptor, other).error() ==
                HelmImageError::wrong_size));
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(supervisor)

namespace {

// What happened to each fake guest, kept after it is gone.
struct GuestLog {
    std::vector<std::string> calls;
};

class FakeGuest final : public HelmGuestVm {
public:
    FakeGuest(std::uint8_t id, GuestLog& log)
        : _id{id}, _log{&log}, _fd{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)} {}
    FakeGuest(const FakeGuest&) = delete;
    auto operator=(const FakeGuest&) -> FakeGuest& = delete;
    FakeGuest(FakeGuest&&) = delete;
    auto operator=(FakeGuest&&) -> FakeGuest& = delete;
    ~FakeGuest() override {
        _log->calls.emplace_back("gone");
        ::close(_fd);
    }

    bool up{false};
    bool refuse_attach{false};

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _fd; }
    [[nodiscard]] auto booted() -> bool override { return up; }
    [[nodiscard]] auto attach(const HelmFunction& f) -> bool override {
        _log->calls.push_back("attach " + f.device_id);
        return !refuse_attach;
    }
    auto revoke(const HelmFunction& f) -> void override {
        _log->calls.push_back("revoke " + f.device_id);
    }
    [[nodiscard]] auto vsock_socket() const -> fs::path override {
        return "/run/hull/vm-" + std::to_string(_id) + "/vsock";
    }
    auto kill() -> void override { _log->calls.emplace_back("kill"); }
    [[nodiscard]] auto wait() -> std::expected<int, int> override {
        _log->calls.emplace_back("wait");
        return 0;
    }
    // The VMM exits by itself.
    auto exit_now() -> void { static_cast<void>(::eventfd_write(_fd, 1)); }

private:
    std::uint8_t _id;
    GuestLog* _log;
    int _fd;
};

class FakeLauncher final : public ak::hull::HelmGuestLauncher {
public:
    std::deque<GuestLog> history;            // every guest, in launch order
    std::map<std::uint8_t, GuestLog*> logs;  // the latest guest per seat
    std::map<std::uint8_t, FakeGuest*> live;
    std::vector<std::pair<std::uint8_t, HelmSeat>> launches;
    std::map<std::uint8_t, std::filesystem::path> images;  // each seat's latest image (empty: boot)
    int fail{0};                                           // refuse this many launches

    auto launch(std::uint8_t guest, const HelmSeat& seat, const std::filesystem::path& image)
        -> std::expected<std::unique_ptr<HelmGuestVm>, LaunchFailure> override {
        launches.emplace_back(guest, seat);
        images[guest] = image;
        if (fail > 0) {
            --fail;
            return std::unexpected(LaunchFailure{.error = LaunchError::jail, .detail = {}});
        }
        auto& log = history.emplace_back();
        logs[guest] = &log;
        auto g = std::make_unique<FakeGuest>(guest, log);
        live[guest] = g.get();
        return g;
    }
};

auto seats() -> std::vector<HelmSeat> {
    return {{.cpus = {0, 48}, .memory_mib = 2048},
            {.cpus = {1}, .memory_mib = 1024},
            {.cpus = {2}, .memory_mib = 1024}};
}

auto functions() -> std::vector<HelmFunction> {
    return {{.device_id = "ak-helm-ctl", .bdf = "0000:19:00.1", .iommu_group = 30},
            {.device_id = "ak-helm-disk", .bdf = "0000:3b:00.0", .iommu_group = 31}};
}

struct Harness {
    Harness()
        : supervisor{{.seats = seats(),
                      .functions = functions(),
                      .measured_image = digest(),
                      .retry = std::chrono::seconds{1}},
                     launcher} {
        supervisor.set_clock([this] { return now; });
    }
    static auto digest() -> proto::ImageDigest {
        proto::ImageDigest d{};
        d.fill(std::byte{0xAB});
        return d;
    }
    // Boots seat `id`'s guest and polls.
    auto up(std::uint8_t id) -> void {
        launcher.live.at(id)->up = true;
        supervisor.poll();
    }
    auto promoted() -> std::vector<HelmPromoted> {
        std::vector<HelmPromoted> out;
        for (auto& e : supervisor.take_events()) {
            if (auto* p = std::get_if<HelmPromoted>(&e)) {
                out.push_back(*p);
            }
        }
        return out;
    }

    FakeLauncher launcher;
    HelmSupervisor::Clock::time_point now{};
    HelmSupervisor supervisor;
};

}  // namespace

BOOST_AUTO_TEST_CASE(boot_starts_one_guest_and_makes_it_active,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(h.supervisor.size() == 1);
    BOOST_TEST(h.supervisor.poll());
    BOOST_TEST_REQUIRE(h.launcher.launches.size() == 1U);
    BOOST_TEST(h.launcher.launches[0].first == 1);
    BOOST_TEST(h.launcher.launches[0].second == seats()[0]);
    BOOST_TEST(h.supervisor.state(1) == State::starting);
    BOOST_TEST(!h.supervisor.active().has_value());
    // Booting holds nothing yet.
    BOOST_TEST(h.launcher.logs.at(1)->calls.empty());
    BOOST_TEST(!h.supervisor.poll());

    h.up(1);
    BOOST_TEST(h.supervisor.state(1) == State::active);
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{1});
    BOOST_TEST(h.launcher.logs.at(1)->calls ==
                   (std::vector<std::string>{"attach ak-helm-ctl", "attach ak-helm-disk"}),
               boost::test_tools::per_element());
    const auto p = h.promoted();
    BOOST_TEST_REQUIRE(p.size() == 1U);
    BOOST_TEST(p[0].guest == 1);
    BOOST_TEST(p[0].epoch == 1U);
    BOOST_TEST(p[0].vsock_socket == fs::path{"/run/hull/vm-1/vsock"});
    // The group is full: nothing else starts.
    BOOST_TEST(h.launcher.launches.size() == 1U);
    BOOST_TEST(h.supervisor.exit_fds().size() == 1U);

    const auto s = h.supervisor.status();
    BOOST_TEST(s.active == 1);
    BOOST_TEST(s.epoch == 1U);
    BOOST_TEST(s.failovers == 0U);
    BOOST_TEST(s.change == proto::HelmGroupChange::boot);
    BOOST_TEST_REQUIRE(s.guests.size() == 1U);
    BOOST_TEST(s.guests[0].state == State::active);
    BOOST_TEST((s.guests[0].image == Harness::digest()));
    BOOST_TEST((s.measured_image == Harness::digest()));
}

BOOST_AUTO_TEST_CASE(no_tenant_before_a_signed_command,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.supervisor.note_controller_signed();
    BOOST_TEST(!h.supervisor.tenants_allowed());  // no active guest yet
    h.supervisor.poll();
    BOOST_TEST(!h.supervisor.tenants_allowed());
    h.up(1);
    BOOST_TEST(h.supervisor.tenants_allowed());

    Harness fresh;
    fresh.supervisor.poll();
    fresh.up(1);
    BOOST_TEST(!fresh.supervisor.tenants_allowed());  // active, but nothing signed yet
    fresh.supervisor.note_controller_signed();
    BOOST_TEST(fresh.supervisor.tenants_allowed());
}

BOOST_AUTO_TEST_CASE(a_failed_active_is_fenced_before_anything_moves,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.supervisor.poll();
    h.up(1);
    (void)h.supervisor.take_events();

    // The VMM exits by itself.
    h.launcher.live.at(1)->exit_now();
    BOOST_TEST(h.supervisor.poll());
    // Killed (harmless), reaped, and only then its functions go back.
    BOOST_TEST(
        h.launcher.history.at(0).calls ==
            (std::vector<std::string>{"attach ak-helm-ctl", "attach ak-helm-disk", "kill", "wait",
                                      "revoke ak-helm-ctl", "revoke ak-helm-disk", "gone"}),
        boost::test_tools::per_element());
    const auto events = h.supervisor.take_events();
    BOOST_TEST_REQUIRE(!events.empty());
    const auto* f = std::get_if<HelmFenced>(events.data());
    BOOST_TEST_REQUIRE(f != nullptr);
    BOOST_TEST(f->guest == 1);
    BOOST_TEST(f->was_active);
    // No standby: the seat restarts in place, and it is a new guest.
    BOOST_TEST(h.launcher.launches.size() == 2U);
    BOOST_TEST(h.supervisor.state(1) == State::starting);
    BOOST_TEST(!h.supervisor.active().has_value());
    BOOST_TEST(!h.supervisor.tenants_allowed());

    h.up(1);
    const auto p = h.promoted();
    BOOST_TEST_REQUIRE(p.size() == 1U);
    BOOST_TEST(p[0].epoch == 2U);
    const auto s = h.supervisor.status();
    BOOST_TEST(s.change == proto::HelmGroupChange::restart);
    BOOST_TEST(s.failovers == 1U);
    BOOST_TEST(s.guests.at(0).restarts == 1U);
}

BOOST_AUTO_TEST_CASE(a_standby_takes_over_only_after_the_fence,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    BOOST_TEST(h.supervisor.resize(2));
    h.supervisor.poll();  // guest 1 and guest 2 start
    BOOST_TEST(h.launcher.launches.size() == 2U);
    h.launcher.live.at(2)->up = true;  // the standby boots first
    h.supervisor.poll();
    // Guest 2 booted while nothing was active, so it is the one promoted.
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{2});
    h.up(1);
    BOOST_TEST(h.supervisor.state(1) == State::standby);
    BOOST_TEST(h.launcher.logs.at(1)->calls.empty());  // a standby holds nothing
    (void)h.supervisor.take_events();

    // hull fences the active (task 5 does this on missed heartbeats).
    BOOST_TEST(h.supervisor.fence(2));
    BOOST_TEST(h.supervisor.state(2) == State::fenced);
    BOOST_TEST(!h.supervisor.fence(2));  // not running any more
    // The standby gets the grants on the next poll, after the reap.
    BOOST_TEST(h.launcher.logs.at(1)->calls.empty());
    h.supervisor.poll();
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{1});
    BOOST_TEST(h.launcher.logs.at(1)->calls ==
                   (std::vector<std::string>{"attach ak-helm-ctl", "attach ak-helm-disk"}),
               boost::test_tools::per_element());
    // ... and the freed seat gets a replacement standby.
    BOOST_TEST(h.launcher.launches.back().first == 2);
    BOOST_TEST(h.supervisor.state(2) == State::starting);
    const auto s = h.supervisor.status();
    BOOST_TEST(s.change == proto::HelmGroupChange::failover);
    BOOST_TEST(s.epoch == 2U);

    // Shrinking fences the standby, never the active.
    BOOST_TEST(h.supervisor.resize(1));
    BOOST_TEST(h.supervisor.state(2) == State::fenced);
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{1});
    BOOST_TEST(!h.supervisor.resize(0));
    BOOST_TEST(!h.supervisor.resize(4));
}

BOOST_AUTO_TEST_CASE(a_guest_that_cannot_take_its_devices_is_fenced,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.supervisor.poll();
    h.launcher.live.at(1)->refuse_attach = true;
    h.up(1);
    BOOST_TEST(h.supervisor.stats().grant_failures == 1U);
    // The half-done grant is given back after the reap, and a new guest
    // starts in the seat.
    BOOST_TEST(h.launcher.history.at(0).calls ==
                   (std::vector<std::string>{"attach ak-helm-ctl", "kill", "wait",
                                             "revoke ak-helm-ctl", "gone"}),
               boost::test_tools::per_element());
    BOOST_TEST(h.launcher.logs.at(1)->calls.empty());  // the new guest's log
    BOOST_TEST(h.launcher.launches.size() == 2U);
    BOOST_TEST(!h.supervisor.active().has_value());
    h.up(1);
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{1});
}

BOOST_AUTO_TEST_CASE(failed_launches_are_retried_after_a_pause,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    Harness h;
    h.launcher.fail = 1;
    BOOST_TEST(!h.supervisor.poll());
    BOOST_TEST(h.supervisor.stats().launch_failures == 1U);
    BOOST_TEST(!h.supervisor.poll());  // too soon
    BOOST_TEST(h.launcher.launches.size() == 1U);
    h.now += std::chrono::seconds{1};
    BOOST_TEST(h.supervisor.poll());
    BOOST_TEST(h.supervisor.state(1) == State::starting);
}

BOOST_AUTO_TEST_SUITE_END()

// helm-kvm-guests task 5: heartbeat loss and the helm_group command.
BOOST_AUTO_TEST_SUITE(failover)

BOOST_AUTO_TEST_CASE(missed_heartbeats_fence_the_active,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    using std::chrono::seconds;
    supervisor::Harness h;
    h.supervisor.poll();
    h.up(1);
    const auto t0 = h.now;
    // A new active guest has its 60 s grace.
    BOOST_TEST((h.supervisor.heartbeat_deadline() == std::optional{t0 + seconds{60}}));
    h.now = t0 + seconds{59};
    BOOST_TEST(!h.supervisor.check_heartbeats());
    h.now = t0 + seconds{50};
    h.supervisor.note_heartbeat();
    // Three 5 s heartbeats may be missed after the last one heard.
    BOOST_TEST((h.supervisor.heartbeat_deadline() == std::optional{t0 + seconds{65}}));
    h.now = t0 + seconds{64};
    BOOST_TEST(!h.supervisor.check_heartbeats());
    h.now = t0 + seconds{65};
    BOOST_TEST(h.supervisor.check_heartbeats());
    BOOST_TEST(h.supervisor.state(1) == State::fenced);
    BOOST_TEST(h.supervisor.stats().heartbeat_fences == 1U);
    BOOST_TEST(!h.supervisor.heartbeat_deadline().has_value());
    BOOST_TEST(!h.supervisor.check_heartbeats());
    // The seat restarts in place on the next poll.
    h.supervisor.poll();
    BOOST_TEST(h.supervisor.state(1) == State::starting);
}

BOOST_AUTO_TEST_CASE(helm_group_resizes_within_the_seats,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    namespace mb = ak::helm::mailbox;
    supervisor::Harness h;
    h.supervisor.poll();
    h.up(1);
    proto::HelmGroup g{.key_id = 1,
                       .server_id = 7,
                       .group_version = 5,
                       .guests = 3,
                       .flags = 0,
                       .standby_image = {},
                       .signature = {}};
    BOOST_TEST((h.supervisor.apply_group(g) == mb::Status::ok));
    BOOST_TEST(h.supervisor.size() == 3);
    h.supervisor.poll();
    BOOST_TEST(h.launcher.launches.size() == 3U);
    BOOST_TEST(h.supervisor.state(3) == State::starting);
    // Not newer.
    g.guests = 1;
    BOOST_TEST((h.supervisor.apply_group(g) == mb::Status::stale_sequence));
    g.group_version = 6;
    g.guests = 4;
    BOOST_TEST((h.supervisor.apply_group(g) == mb::Status::insufficient_resources));
    // A new image is taken and wanted until the agent stages it (task 5b).
    g.guests = 2;
    g.standby_image.fill(std::byte{0x11});
    BOOST_TEST((h.supervisor.apply_group(g) == mb::Status::ok));
    BOOST_TEST(h.supervisor.state(3) == State::fenced);  // shrunk away
    BOOST_TEST((h.supervisor.wanted_image() == std::optional{g.standby_image}));
    g.group_version = 7;
    g.standby_image = supervisor::Harness::digest();  // the image it already runs
    BOOST_TEST((h.supervisor.apply_group(g) == mb::Status::ok));
    BOOST_TEST(!h.supervisor.wanted_image().has_value());

    const auto s = h.supervisor.status({{.board = proto::SoftwareBoard::oar_net, .restarts = 2}});
    BOOST_TEST(s.group_version == 7U);
    BOOST_TEST(s.change == proto::HelmGroupChange::group);
    BOOST_TEST_REQUIRE(s.boards.size() == 1U);
    BOOST_TEST(s.boards[0].restarts == 2U);
    BOOST_TEST(h.supervisor.stats().groups_applied == 3U);
}

// Task 5b, design "Planned handover": a standby image hull does not hold
// is wanted until staged; standbys then move to it; with the handover
// flag the active guest is asked to hand over, fenced on its word (or
// after the timeout), and the standby on the new image takes over. From
// then on a restart in place keeps the new image.
namespace {

auto new_image() -> proto::ImageDigest {
    proto::ImageDigest d{};
    d.fill(std::byte{0x5C});
    return d;
}

auto handover_group(std::uint64_t version, const proto::ImageDigest& image) -> proto::HelmGroup {
    return {.key_id = 1,
            .server_id = 7,
            .group_version = version,
            .guests = 2,
            .flags = proto::helm_group_handover,
            .standby_image = image,
            .signature = {}};
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_planned_handover_moves_the_group_to_the_new_image,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    namespace mb = ak::helm::mailbox;
    supervisor::Harness h;
    h.supervisor.poll();
    h.up(1);
    (void)h.promoted();
    BOOST_TEST((h.supervisor.apply_group(handover_group(2, new_image())) == mb::Status::ok));
    BOOST_TEST((h.supervisor.wanted_image() == std::optional{new_image()}));
    // Not held yet: the standby boots on the image there is.
    h.supervisor.poll();
    BOOST_TEST_REQUIRE(h.launcher.launches.size() == 2U);
    BOOST_TEST(h.launcher.images.at(2).empty());
    h.up(2);
    BOOST_TEST(h.supervisor.state(2) == State::standby);
    BOOST_TEST(!h.supervisor.handover_asked().has_value());  // nothing on the new image yet
    // A handover nobody asked for is refused.
    BOOST_TEST((h.supervisor.handover_ready(new_image()) == mb::Status::conflict));

    // Staged: the standby on the old image makes way for one on the new.
    h.supervisor.stage_image(new_image(), "/run/hull/helm-images/5c.raw");
    BOOST_TEST(!h.supervisor.wanted_image().has_value());
    h.supervisor.poll();
    BOOST_TEST(h.supervisor.state(2) == State::starting);
    BOOST_TEST(h.launcher.images.at(2) == fs::path{"/run/hull/helm-images/5c.raw"});
    BOOST_TEST(h.supervisor.state(1) == State::active);  // untouched
    h.up(2);
    BOOST_TEST((h.supervisor.handover_asked() == std::optional{new_image()}));
    BOOST_TEST((h.supervisor.handover_ready(supervisor::Harness::digest()) ==
                mb::Status::conflict));  // not the image it hands to
    BOOST_TEST((h.supervisor.handover_ready(new_image()) == mb::Status::ok));
    BOOST_TEST(h.supervisor.state(1) == State::active);  // fenced at the poll, not in the answer

    h.supervisor.poll();
    BOOST_TEST(h.supervisor.state(1) != State::active);
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{2});
    BOOST_TEST(!h.supervisor.handover_asked().has_value());
    BOOST_TEST(h.supervisor.stats().handovers == 1U);
    BOOST_TEST(h.supervisor.stats().handover_timeouts == 0U);
    // The replacement standby boots the new image too.
    BOOST_TEST(h.launcher.images.at(1) == fs::path{"/run/hull/helm-images/5c.raw"});
    const auto s = h.supervisor.status();
    BOOST_TEST(s.change == proto::HelmGroupChange::handover);
    BOOST_TEST(s.failovers == 1U);
    BOOST_TEST((s.measured_image == supervisor::Harness::digest()));  // still the boot image
    for (const auto& guest : s.guests) {
        BOOST_TEST((guest.image == new_image()));
    }

    // A restart in place keeps the new image: no guest left at all.
    BOOST_TEST(h.supervisor.fence(1));
    BOOST_TEST(h.supervisor.fence(2));
    h.supervisor.poll();
    BOOST_TEST(h.launcher.images.at(1) == fs::path{"/run/hull/helm-images/5c.raw"});
}

BOOST_AUTO_TEST_CASE(a_silent_active_guest_is_stopped_after_the_handover_timeout,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    namespace mb = ak::helm::mailbox;
    using std::chrono::seconds;
    supervisor::Harness h;
    h.supervisor.poll();
    h.up(1);
    h.supervisor.stage_image(new_image(), "/run/hull/helm-images/5c.raw");
    BOOST_TEST((h.supervisor.apply_group(handover_group(2, new_image())) == mb::Status::ok));
    h.supervisor.poll();
    h.up(2);
    BOOST_TEST(h.supervisor.handover_asked().has_value());
    const auto asked = h.now;
    h.now = asked + seconds{9};
    h.supervisor.poll();
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{1});
    h.now = asked + seconds{10};
    h.supervisor.poll();
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{2});
    BOOST_TEST(h.supervisor.stats().handover_timeouts == 1U);

    // Rolled back the same way: a later group naming the boot image.
    BOOST_TEST((h.supervisor.apply_group(handover_group(3, supervisor::Harness::digest())) ==
                mb::Status::ok));
    h.supervisor.poll();  // the standby on the new image makes way
    h.up(1);
    BOOST_TEST(h.launcher.images.at(1).empty());  // the boot image
    BOOST_TEST((h.supervisor.handover_asked() == std::optional{supervisor::Harness::digest()}));
    BOOST_TEST((h.supervisor.handover_ready(supervisor::Harness::digest()) == mb::Status::ok));
    h.supervisor.poll();
    BOOST_TEST(h.supervisor.active() == std::optional<std::uint8_t>{1});
    BOOST_TEST(h.supervisor.stats().handovers == 2U);
}

// Task 11: before a power order the group stops: every guest fenced,
// nothing started or promoted again, no resize.
BOOST_AUTO_TEST_CASE(a_stopped_group_stays_down, *boost::unit_test::timeout(unit_timeout_seconds)) {
    supervisor::Harness h;
    h.supervisor.poll();
    h.up(1);
    BOOST_TEST(h.supervisor.resize(2));
    h.supervisor.poll();
    BOOST_TEST(h.launcher.launches.size() == 2U);
    BOOST_TEST(h.supervisor.stop() == 2U);
    BOOST_TEST(h.supervisor.stopped());
    BOOST_TEST(!h.supervisor.active().has_value());
    BOOST_TEST(h.supervisor.state(1) == State::fenced);
    BOOST_TEST(h.supervisor.state(2) == State::fenced);
    // The active guest's grants went back after its VMM was gone.
    BOOST_TEST(
        h.launcher.logs.at(1)->calls ==
            (std::vector<std::string>{"attach ak-helm-ctl", "attach ak-helm-disk", "kill", "wait",
                                      "revoke ak-helm-ctl", "revoke ak-helm-disk", "gone"}),
        boost::test_tools::per_element());
    BOOST_TEST(!h.supervisor.poll());
    BOOST_TEST(!h.supervisor.resize(1));
    BOOST_TEST(h.launcher.launches.size() == 2U);
    BOOST_TEST(h.supervisor.exit_fds().empty());
}

BOOST_AUTO_TEST_SUITE_END()

// .kiro/specs/storage-vm-nvme/ task 5: the storage VM lines.
// storage-vm lines: a cardless-only build refuses them (cardless_off_test).
#if AK_HOST_STORAGE_VM
BOOST_AUTO_TEST_SUITE(storage_vm_config)

namespace {

constexpr std::string_view net_board =
    "board oar-net cpus 3-5 memory 4096 uplink pci 0000:19:00.0 driver vfio slot 8 functions 4";

auto with_storage(std::string_view extra) -> std::string {
    return with(std::string{net_board} + "\n" + std::string{extra});
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_harbor_example_parses, *boost::unit_test::timeout(unit_timeout_seconds)) {
    // Lines may come in any order: drives and network before their VM.
    const auto k =
        kvm_of(with_storage("storage-vm-drive 1 pci 0000:00:05.0\n"
                            "storage-vm 1 cpus 6-8 slot 9 functions 16\n"
                            "storage-vm-drive 1 pci 0000:00:06.0\n"
                            "storage-vm-net 1 oar-net vlan 20"));
    BOOST_TEST_REQUIRE(k.storage_vms.size() == 1U);
    const auto& v = k.storage_vms[0];
    BOOST_TEST(v.number == 1);
    BOOST_TEST(v.cpus == (std::vector<CpuId>{6, 7, 8}), boost::test_tools::per_element());
    BOOST_TEST(v.memory_mib == ak::hull::default_storage_vm_memory_mib);
    BOOST_TEST(v.image == fs::path{ak::hull::default_storage_vm_image});
    BOOST_TEST(v.slot == 9);
    BOOST_TEST(v.functions == 16U);
    BOOST_TEST(v.drives == (std::vector<std::string>{"0000:00:05.0", "0000:00:06.0"}),
               boost::test_tools::per_element());
    BOOST_TEST((v.net.kind == ak::hull::StorageNetKind::oar_net_vlan));
    BOOST_TEST(v.net.vlan == 20U);
    BOOST_TEST(ak::hull::find_storage_vm(k, 1) == &v);
    BOOST_TEST(ak::hull::find_storage_vm(k, 2) == nullptr);

    // Its cores and pages are held back like helm's (Requirement 8).
    BOOST_TEST(ak::hull::kvm_reserved_cpus(k) == (std::vector<CpuId>{0, 3, 4, 5, 6, 7, 8, 48}),
               boost::test_tools::per_element());
    BOOST_TEST(ak::hull::kvm_storage_vm_hugepages(k) == 4U);

    // Its controllers are in the inventory, after the boards' functions,
    // and the inventory text round-trips.
    const auto inv = ak::hull::kvm_board_inventory(k);
    BOOST_TEST_REQUIRE(inv.size() == 4U + 16U);
    BOOST_TEST((inv[4].kind == ak::hull::FunctionKind::storage_vm));
    BOOST_TEST(inv[4].storage_vm == 1);
    BOOST_TEST((inv[19].ref ==
                ak::helm::mailbox::DeviceRef{
                    .slot = 9, .type = ak::helm::mailbox::DeviceType::blk_fn, .function = 15}));
    const auto text = ak::hull::format_inventory(inv);
    BOOST_TEST(text.find("9 blk_fn 15 vfio-user storage-vm 1\n") != std::string::npos);
    BOOST_TEST((ak::hull::parse_inventory(text).value() == inv));
}

// harbor/kvm.sh build --storage-vm's hull.conf (storage-vm-nvme task 13),
// as it writes it: kept here so a parser change cannot break the L1 smoke
// unnoticed.
BOOST_AUTO_TEST_CASE(harbors_storage_vm_conf_parses,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto k = kvm_of(R"(server-id cmdline
profile kvm
helm-guest cpus 1 memory 1024
helm-control-port pci 0000:00:03.0
helm-disk pci 0000:00:04.0
storage-vm 1 cpus 2,3,4 memory 2048 slot 4 functions 2 blank-drives format
storage-vm-drive 1 pci 0000:00:05.0
storage-vm-net 1 pci 0000:00:06.0 address 10.0.3.15/24 gateway 10.0.3.2
)");
    BOOST_TEST_REQUIRE(k.storage_vms.size() == 1U);
    const auto& v = k.storage_vms[0];
    // The latency comparison's blank drive gets a store; the default
    // (direct) interrupts are phase 2's.
    BOOST_TEST(v.format_blank_drives);
    BOOST_TEST(v.direct_interrupts);
    BOOST_TEST(v.cpus == (std::vector<CpuId>{2, 3, 4}), boost::test_tools::per_element());
    BOOST_TEST(v.memory_mib == 2048U);
    BOOST_TEST(v.drives == (std::vector<std::string>{"0000:00:05.0"}),
               boost::test_tools::per_element());
    BOOST_TEST((v.net.kind == ak::hull::StorageNetKind::pci));
    BOOST_TEST(v.net.bdf == "0000:00:06.0");
    // 2 GiB of 1 GiB pages, which kvm.sh adds to the helm guest's.
    BOOST_TEST(ak::hull::kvm_storage_vm_hugepages(k) == 2U);
}

BOOST_AUTO_TEST_CASE(several_storage_vms, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto k =
        kvm_of(with_storage("storage-vm 2 cpus 9-11 memory 3000 slot 10 functions 1 "
                            "image /vm/storage-2.img\n"
                            "storage-vm 1 cpus 6-8 slot 9 functions 2\n"
                            "storage-vm-net 1 oar-net vlan 20\n"
                            "storage-vm-net 2 pci 0000:19:00.3\n"
                            "storage-vm-drive 2 pci 0000:5e:00.0"));
    BOOST_TEST_REQUIRE(k.storage_vms.size() == 2U);
    BOOST_TEST(k.storage_vms[0].number == 1);  // by number
    BOOST_TEST(k.storage_vms[0].drives.empty());
    const auto& two = k.storage_vms[1];
    BOOST_TEST(two.memory_mib == 3000U);
    BOOST_TEST(two.image == fs::path{"/vm/storage-2.img"});
    BOOST_TEST((two.net.kind == ak::hull::StorageNetKind::pci));
    BOOST_TEST(two.net.bdf == "0000:19:00.3");
    // 4096 MiB is 4 pages, 3000 rounds up to 3.
    BOOST_TEST(ak::hull::kvm_storage_vm_hugepages(k) == 7U);
    // oar-net serves storage VM 1's port on its VLAN.
    const auto* net = &k.boards.at(0);
    BOOST_TEST_REQUIRE((net->board == ak::proto::SoftwareBoard::oar_net));
    BOOST_TEST((net->storage_vlans ==
                std::vector<ak::hull::BoardRule::StorageVlan>{{.number = 1, .vlan = 20}}));
    // Its storage VM serves the host's storage target (task 17); the
    // other storage VM, on a PCI function of its own, does not.
    BOOST_TEST(net->storage_target_port.value_or(0) == 1U);
    BOOST_TEST(k.storage_vms[0].target);
    BOOST_TEST(!k.storage_vms[1].target);
    BOOST_TEST(refusal(with_storage("storage-vm 1 cpus 6-8 slot 9 functions 2\n"
                                    "storage-vm 2 cpus 9-11 slot 10 functions 1\n"
                                    "storage-vm-net 1 oar-net vlan 20\n"
                                    "storage-vm-net 2 oar-net vlan 20")) ==
               "two storage VMs on one VLAN");
}

BOOST_AUTO_TEST_CASE(storage_vm_lines_are_strict,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::string net = "\nstorage-vm-net 1 oar-net vlan 20";
    const auto vm = [&](std::string_view line) {
        return refusal(with_storage(std::string{line} + net));
    };
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 2").empty());
    BOOST_TEST(vm("storage-vm 0 cpus 6-8 slot 9 functions 2") == "storage-vm number is 1 to 8");
    BOOST_TEST(vm("storage-vm 9 cpus 6-8 slot 9 functions 2") == "storage-vm number is 1 to 8");
    BOOST_TEST(vm("storage-vm 1 cpus 6-7 slot 9 functions 2") ==
               "storage-vm cpus is a list of at least three");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 0") == "storage-vm functions is 1 to 64");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 65") ==
               "storage-vm functions is 1 to 64");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 255 functions 2") == "storage-vm slot is 0 to 111");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 112 functions 2") == "storage-vm slot is 0 to 111");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 memory 0 slot 9 functions 2") == "bad storage-vm memory");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 2 image rel.img") ==
               "storage-vm image is not an absolute normal path");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 cpus 6-8 slot 9 functions 2") ==
               "unknown or repeated storage-vm key");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9") == "storage-vm needs cpus, slot and functions");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 2 interrupts relay").empty());
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 2 interrupts polled") ==
               "storage-vm interrupts is relay or direct");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 2 interrupts relay interrupts direct") ==
               "unknown or repeated storage-vm key");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 2 blank-drives erase") ==
               "storage-vm blank-drives is leave or format");
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 2 blank-drives leave").empty());
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions").starts_with("storage-vm <n> cpus"));
    BOOST_TEST(vm("storage-vm 1 cpus 6-8 slot 9 functions 2\nstorage-vm 1 cpus 9-11 slot 10 "
                  "functions 2") == "storage-vm listed twice");

    const std::string one = "storage-vm 1 cpus 6-8 slot 9 functions 2\n";
    BOOST_TEST(refusal(with_storage(one + "storage-vm-drive 1 pci 0000:00:05")) ==
               "bad storage-vm-drive address");
    BOOST_TEST(refusal(with_storage(one + "storage-vm-drive 1 0000:00:05.0")) ==
               "storage-vm-drive <n> pci <bdf>");
    BOOST_TEST(refusal(with_storage(one + "storage-vm-net 1 oar-net vlan 4095")) ==
               "storage-vm-net vlan is 1 to 4094");
    BOOST_TEST(refusal(with_storage(one + "storage-vm-net 1 oar-net vlan 20" + net)) ==
               "second storage-vm-net line for one storage VM");

    // Task 10: the storage network's addresses.
    const auto addr = [&](std::string_view tail) {
        return refusal(with_storage(one + "storage-vm-net 1 oar-net vlan 20 " + std::string{tail}));
    };
    BOOST_TEST(addr("address 10.0.0.5/24 gateway 10.0.0.1 address fd00::5/64").empty());
    BOOST_TEST(addr("address 10.0.0.5") == "storage-vm-net address is ADDR/LEN");
    BOOST_TEST(addr("address 10.0.0.5/24 address 10.0.0.6/24") ==
               "storage-vm-net: one address per family");
    BOOST_TEST(addr("gateway 10.0.0.1") ==
               "storage-vm-net gateway follows an address of its family");
    BOOST_TEST(addr("address fd00::5/64 gateway 10.0.0.1") ==
               "storage-vm-net gateway follows an address of its family");
    BOOST_TEST(addr("address 10.0.0.5/24 gateway 10.0.0.1 gateway 10.0.0.2") ==
               "storage-vm-net gateway follows an address of its family");
    BOOST_TEST(addr("address") == "storage-vm-net takes address <ADDR/LEN> [gateway <ADDR>] pairs");
    BOOST_TEST(addr("mtu 9000") ==
               "storage-vm-net takes address <ADDR/LEN> [gateway <ADDR>] pairs");
    const auto k = kvm_of(with_storage(one + "storage-vm-net 1 pci 0000:19:00.3 "
                                             "address 10.0.0.5/24 gateway 10.0.0.1"));
    BOOST_TEST_REQUIRE(k.storage_vms.at(0).net.ips.size() == 1U);
    BOOST_TEST(ak::proto::storage_vm_ip_text(k.storage_vms[0].net.ips[0]) == "10.0.0.5/24");
    BOOST_TEST(k.storage_vms[0].net.ips[0].gateway.has_value());
}

BOOST_AUTO_TEST_CASE(storage_vms_fit_with_the_rest,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::string net = "\nstorage-vm-net 1 oar-net vlan 20";
    // Requirement 1.1: oar-blk runs as a board or in storage VMs.
    BOOST_TEST(refusal(with_storage("board oar-blk cpus 9 memory 64 slot 10 functions 1\n"
                                    "storage-vm 1 cpus 6-8 slot 9 functions 2" +
                                    net)) == "a host runs board oar-blk or storage VMs, not both");
    BOOST_TEST(refusal(with_storage("storage-vm 1 cpus 6-8 slot 9 functions 2")) ==
               "every storage VM needs a storage-vm-net line");
    BOOST_TEST(refusal(with_storage("storage-vm-drive 2 pci 0000:00:05.0\n"
                                    "storage-vm 1 cpus 6-8 slot 9 functions 2" +
                                    net)) ==
               "storage-vm-drive names a storage VM with no storage-vm line");
    BOOST_TEST(refusal(with_storage("storage-vm-net 1 oar-net vlan 20")) ==
               "storage-vm-drive and storage-vm-net need their storage-vm line");
    BOOST_TEST(refusal(with_storage("storage-vm 1 cpus 5-7 slot 9 functions 2" + net)) ==
               "a CPU is in two helm seats, boards or storage VMs");
    BOOST_TEST(refusal(with_storage("storage-vm 1 cpus 6-8 slot 8 functions 2" + net)) ==
               "a storage VM's slot is another board's or storage VM's");
    BOOST_TEST(refusal(with_storage("storage-vm 1 cpus 6-8 slot 9 functions 2\n"
                                    "storage-vm-drive 1 pci 0000:3b:00.0" +
                                    net)) == "a storage-vm-drive names a function already in use");
    BOOST_TEST(refusal(with_storage("storage-vm 1 cpus 6-8 slot 9 functions 2\n"
                                    "storage-vm-drive 1 pci 0000:00:05.0\n"
                                    "storage-vm-net 1 pci 0000:00:05.0")) ==
               "a storage-vm-net names a function already in use");
    // A VLAN on oar-net needs oar-net, and not helm's own VLAN.
    BOOST_TEST(refusal(with("storage-vm 1 cpus 6-8 slot 9 functions 2" + net)) ==
               "storage-vm-net oar-net needs board oar-net");
    BOOST_TEST(refusal(R"(server-id cmdline
profile kvm
helm-guest cpus 0,48 memory 2048
helm-control-port oar-net vlan 20
helm-disk pci 0000:3b:00.0
board oar-net cpus 3-5 memory 4096 uplink pci 0000:19:00.0 driver vfio slot 8 functions 4
storage-vm 1 cpus 6-8 slot 9 functions 2
storage-vm-net 1 oar-net vlan 20
)") == "a storage VM's VLAN is helm's control VLAN");
    // Without kvm or bluefield2, a host has no storage VMs.
    BOOST_TEST(refusal("mailbox 1af4:1041\nserver-id cmdline\nstorage-vm 1 cpus 6-8 slot 9 "
                       "functions 2\nstorage-vm-net 1 pci 0000:00:06.0\n") ==
               "storage-vm lines need profile kvm or profile bluefield2");
}

BOOST_AUTO_TEST_CASE(storage_vm_inventory_lines_are_strict,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    // Inventory lines for storage VM controllers are blk_fn only.
    BOOST_TEST(!ak::hull::parse_inventory("9 nic_vf 0 vfio-user storage-vm 1\n").has_value());
    BOOST_TEST(!ak::hull::parse_inventory("9 blk_fn 0 vfio-user storage-vm 0\n").has_value());
    BOOST_TEST(!ak::hull::parse_inventory("9 blk_fn 0 vfio-user storage-vm 9\n").has_value());
    BOOST_TEST(!ak::hull::parse_inventory("9 blk_fn 0 vfio-user storage-vm 1\n"
                                          "9 blk_fn 0 vfio-user storage-vm 2\n")
                    .has_value());
}

BOOST_AUTO_TEST_SUITE_END()
#endif  // AK_HOST_STORAGE_VM
