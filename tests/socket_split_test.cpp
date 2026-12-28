// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/hull-host-agent/ task 12d: a mixed storage host's socket
// split, each check against a two-node host read from a fake sysfs.

#define BOOST_TEST_MODULE socket_split_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "hull/socket_split.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
using ak::hull::CpuId;
using ak::hull::CpuTopology;
using ak::hull::HostNuma;
using ak::hull::ServiceVmPlan;
using ak::hull::SplitCheck;
using ak::test::unit_timeout_seconds;
using Kind = ak::proto::ServiceKind;

BOOST_TEST_DONT_PRINT_LOG_VALUE(SplitCheck)

namespace {

constexpr auto strict = "console=ttyS0 intel_iommu=on iommu.strict=1 hugepagesz=1G";

auto put(const fs::path& p, const std::string& text) -> void {
    fs::create_directories(p.parent_path());
    std::ofstream{p} << text;
}

// Two nodes: node 0 CPUs 0-3 and 8-11, node 1 CPUs 4-7 and 12-15; core
// i is CPUs i and i+8. The drives are on node 1.
struct Host {
    Host() {
        fs::remove_all(sysfs);
        put(sysfs / "devices/system/node/node0/cpulist", "0-3,8-11\n");
        put(sysfs / "devices/system/node/node0/hugepages/hugepages-1048576kB/free_hugepages",
            "16\n");
        put(sysfs / "devices/system/node/node1/cpulist", "4-7,12-15\n");
        put(sysfs / "devices/system/node/node1/hugepages/hugepages-1048576kB/free_hugepages",
            "8\n");
        put(sysfs / "devices/system/node/possible", "0-1\n");  // not a node directory
        put(sysfs / "bus/pci/devices/0000:81:00.0/numa_node", "1\n");
        put(sysfs / "bus/pci/devices/0000:82:00.0/numa_node", "1\n");
        put(sysfs / "bus/pci/devices/0000:01:00.0/numa_node", "0\n");
        put(sysfs / "bus/pci/devices/0000:02:00.0/numa_node", "-1\n");
        put(cmdline, std::string{strict} + "\n");
        std::vector<std::vector<CpuId>> cores;
        for (CpuId i = 0; i < 8; ++i) {
            cores.push_back({i, i + 8});
        }
        topology.emplace(*CpuTopology::from_cores(std::move(cores)));
    }
    Host(const Host&) = delete;
    auto operator=(const Host&) -> Host& = delete;
    Host(Host&&) = delete;
    auto operator=(Host&&) -> Host& = delete;
    ~Host() { fs::remove_all(sysfs); }

    [[nodiscard]] auto load(const std::vector<std::string>& bdfs) const -> HostNuma {
        auto h = ak::hull::load_host_numa(sysfs, bdfs, cmdline);
        BOOST_TEST_REQUIRE(h.has_value(), (h ? std::string{} : h.error()));
        return *h;
    }

    fs::path sysfs{fs::temp_directory_path() / ("socket_split_" + std::to_string(::getpid()))};
    fs::path cmdline{sysfs / "cmdline"};
    std::optional<CpuTopology> topology;
};

auto plan(Kind s, std::vector<CpuId> cpus, std::uint32_t mib, std::vector<std::string> drives)
    -> ServiceVmPlan {
    ServiceVmPlan p;
    p.line.service = s;
    p.line.cpus = std::move(cpus);
    p.line.memory_mib = mib;
    for (std::size_t i = 0; i < drives.size(); ++i) {
        p.line.drives.push_back("SN-" + std::to_string(i));
        p.functions.push_back({.device_id = "d", .bdf = drives[i], .iommu_group = 0});
    }
    p.functions.push_back({.device_id = "net", .bdf = "0000:03:00.1", .iommu_group = 0});
    return p;
}

const std::vector<CpuId> all_tenant_cpus{1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15};

}  // namespace

BOOST_AUTO_TEST_SUITE(socket_split, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(reads_the_nodes_and_the_drives_nodes) {
    Host h;
    const auto n = h.load({"0000:81:00.0", "0000:02:00.0", "0000:09:00.0"});
    BOOST_REQUIRE(n.nodes.size() == 2U);
    BOOST_TEST(n.nodes[1].id == 1U);
    BOOST_TEST((n.nodes[1].cpus == std::vector<CpuId>{4, 5, 6, 7, 12, 13, 14, 15}));
    BOOST_TEST(n.nodes[0].free_1g_pages == 16U);
    BOOST_TEST(n.functions.at("0000:81:00.0") == 1);
    BOOST_TEST(n.functions.at("0000:02:00.0") == -1);
    BOOST_TEST(n.functions.at("0000:09:00.0") == -1);  // not there at all
    BOOST_TEST(n.cmdline == strict);
}

BOOST_AUTO_TEST_CASE(passes_and_gives_tenants_the_other_node) {
    Host h;
    const std::vector plans{plan(Kind::khold, {4, 12}, 4096, {"0000:81:00.0"}),
                            plan(Kind::s3_storage, {5, 13}, 2048, {"0000:82:00.0"})};
    const auto host = h.load({"0000:81:00.0", "0000:82:00.0"});
    const auto split = ak::hull::check_socket_split(host, *h.topology, plans, all_tenant_cpus);
    BOOST_TEST_REQUIRE(split.has_value(), (split ? std::string{} : split.error().detail));
    BOOST_TEST(split->service_node == 1U);
    BOOST_TEST((split->tenant_nodes == std::vector<std::uint32_t>{0}));
    BOOST_TEST((split->tenant_cpus == std::vector<CpuId>{1, 2, 3, 9, 10, 11}));
    BOOST_TEST(split->tenant_pages == 16U);
    BOOST_TEST(ak::hull::format_node_list(std::vector<std::uint32_t>{0, 2}) == "0,2");
}

BOOST_AUTO_TEST_CASE(each_check_refuses) {
    Host h;
    const auto check = [&](const std::vector<ServiceVmPlan>& plans,
                           const std::vector<std::string>& bdfs, SplitCheck want,
                           std::vector<CpuId> tenants = all_tenant_cpus) {
        const auto host = h.load(bdfs);
        const auto r = ak::hull::check_socket_split(host, *h.topology, plans, tenants);
        BOOST_TEST_REQUIRE(!r.has_value());
        BOOST_TEST(r.error().check == want, r.error().detail);
        BOOST_TEST(!r.error().detail.empty());
    };
    const auto good = [](std::vector<CpuId> cpus = {4, 12}, std::uint32_t mib = 4096) {
        return plan(Kind::khold, std::move(cpus), mib, {"0000:81:00.0"});
    };
    // Drives that report no node, or two nodes.
    check({plan(Kind::khold, {4, 12}, 1024, {"0000:02:00.0"})}, {"0000:02:00.0"},
          SplitCheck::drive_node);
    check({good(), plan(Kind::s3_storage, {1, 9}, 1024, {"0000:01:00.0"})},
          {"0000:81:00.0", "0000:01:00.0"}, SplitCheck::drive_node);
    // CPUs off the node, or half a core.
    check({good({1, 9})}, {"0000:81:00.0"}, SplitCheck::cores);
    check({good({4})}, {"0000:81:00.0"}, SplitCheck::cores);
    // More memory than node 1 has free.
    check({good({4, 12}, 9 * 1024)}, {"0000:81:00.0"}, SplitCheck::memory);
    // No tenant CPU off node 1.
    check({good()}, {"0000:81:00.0"}, SplitCheck::tenant_node, {5, 6, 13});
    // A lazy or passthrough IOMMU.
    put(h.cmdline, "intel_iommu=on iommu.strict=1 iommu=pt\n");
    check({good()}, {"0000:81:00.0"}, SplitCheck::iommu);
    // One node.
    fs::remove_all(h.sysfs / "devices/system/node/node1");
    check({good()}, {"0000:81:00.0"}, SplitCheck::numa_nodes);
}

BOOST_AUTO_TEST_CASE(strict_iommu_takes_the_last_word) {
    using ak::hull::strict_iommu;
    BOOST_TEST(strict_iommu("iommu.strict=1"));
    BOOST_TEST(strict_iommu("intel_iommu=on iommu.strict=1 pci=noats"));
    BOOST_TEST(!strict_iommu(""));
    BOOST_TEST(!strict_iommu("intel_iommu=on"));  // the default may be lazy
    BOOST_TEST(!strict_iommu("iommu.strict=1 iommu.strict=0"));
    BOOST_TEST(strict_iommu("iommu.strict=0 iommu.strict=1"));
    BOOST_TEST(!strict_iommu("iommu.strict=1 iommu.passthrough=1"));
    BOOST_TEST(strict_iommu("iommu=pt iommu.strict=1 iommu.passthrough=0"));
    BOOST_TEST(!strict_iommu("iommu.strict=1 amd_iommu=off"));
    BOOST_TEST(!strict_iommu("iommu.strict=1 iommu=off"));
}

BOOST_AUTO_TEST_SUITE_END()
