// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/host-model-profiles/ Requirement 7 (task 12): how hull-init
// sizes each NUMA node's 1 GiB page pool from the allow-list's hugepages
// line, the CPU mask it writes for workqueues and interrupts, and which
// CPUs are the host's, against a fake sysfs and procfs.

#define BOOST_TEST_MODULE host_reserve_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "hull/host_reserve.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
using namespace ak::hull;
using ak::test::unit_timeout_seconds;

namespace {

constexpr std::uint64_t gib = kib_per_hugepage;

auto count(std::uint32_t n) -> HugepageRule {
    return {.kind = HugepageRule::Kind::count, .value = n};
}
auto keep(std::uint32_t n) -> HugepageRule {
    return {.kind = HugepageRule::Kind::keep, .value = n};
}

auto slurp(const fs::path& p) -> std::string {
    std::ifstream in{p};
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

class FakeRoot {
public:
    FakeRoot() {
        const auto* tc = boost::unit_test::framework::current_test_case().p_name->c_str();
        _root = fs::temp_directory_path() /
                ("ak_host_reserve_test_" + std::to_string(::getpid()) + "_" + tc);
        fs::remove_all(_root);
        fs::create_directories(_root / "sys");
        fs::create_directories(_root / "proc");
    }
    FakeRoot(const FakeRoot&) = delete;
    auto operator=(const FakeRoot&) -> FakeRoot& = delete;
    FakeRoot(FakeRoot&&) = delete;
    auto operator=(FakeRoot&&) -> FakeRoot& = delete;
    ~FakeRoot() {
        std::error_code ec;
        fs::remove_all(_root, ec);
    }
    [[nodiscard]] auto sys() const -> fs::path { return _root / "sys"; }
    [[nodiscard]] auto proc() const -> fs::path { return _root / "proc"; }

    void write(const fs::path& p, const std::string& text) const {
        fs::create_directories(p.parent_path());
        std::ofstream{p} << text;
    }
    void node(unsigned n, std::uint64_t total_kib, std::uint64_t free_kib, unsigned pages) const {
        const auto dir = sys() / "devices/system/node" / ("node" + std::to_string(n));
        const auto id = std::to_string(n);
        write(dir / "meminfo", "Node " + id + " MemTotal:       " + std::to_string(total_kib) +
                                   " kB\nNode " + id +
                                   " MemFree:        " + std::to_string(free_kib) + " kB\nNode " +
                                   id + " MemUsed:        1 kB\n");
        write(dir / "hugepages/hugepages-1048576kB/nr_hugepages", std::to_string(pages) + "\n");
    }
    [[nodiscard]] auto pool(unsigned n) const -> std::string {
        return slurp(sys() / "devices/system/node" / ("node" + std::to_string(n)) /
                     "hugepages/hugepages-1048576kB/nr_hugepages");
    }

private:
    fs::path _root;
};

}  // namespace

BOOST_AUTO_TEST_SUITE(host_reserve, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(a_count_is_split_evenly_lowest_nodes_first) {
    const std::vector<NodeMemory> nodes{
        {.node = 1, .total_kib = 64 * gib, .free_kib = 60 * gib, .pages = 0},
        {.node = 0, .total_kib = 64 * gib, .free_kib = 60 * gib, .pages = 0},
        {.node = 2, .total_kib = 0, .free_kib = 0, .pages = 0},  // CPUs only
        {.node = 3, .total_kib = 64 * gib, .free_kib = 60 * gib, .pages = 0}};
    const auto plan = plan_hugepages(count(8), nodes);
    BOOST_TEST_REQUIRE(plan.has_value());
    BOOST_TEST(*plan == (std::vector<std::uint32_t>{3, 3, 0, 2}), boost::test_tools::per_element());
    const auto even = plan_hugepages(count(6), nodes);
    BOOST_TEST(*even == (std::vector<std::uint32_t>{2, 2, 0, 2}), boost::test_tools::per_element());
    const std::vector<NodeMemory> none{{.node = 0, .total_kib = 0, .free_kib = 0, .pages = 0}};
    BOOST_TEST(!plan_hugepages(count(1), none).has_value());
}

BOOST_AUTO_TEST_CASE(keep_leaves_each_node_its_share) {
    const std::vector<NodeMemory> nodes{
        // 10.5 GiB free + 2 pages already reserved = 12 whole GiB.
        {.node = 0, .total_kib = 16 * gib, .free_kib = (21 * gib) / 2, .pages = 2},
        {.node = 1, .total_kib = 16 * gib, .free_kib = 3 * gib, .pages = 0},
        {.node = 2, .total_kib = 0, .free_kib = 0, .pages = 0}};
    const auto plan = plan_hugepages(keep(4), nodes);
    BOOST_TEST_REQUIRE(plan.has_value());
    BOOST_TEST(*plan == (std::vector<std::uint32_t>{8, 0, 0}), boost::test_tools::per_element());
    const auto all = plan_hugepages(keep(0), nodes);
    BOOST_TEST(*all == (std::vector<std::uint32_t>{12, 3, 0}), boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(reserves_on_every_node) {
    FakeRoot f;
    f.node(0, 32 * gib, 30 * gib, 0);
    f.node(1, 32 * gib, 31 * gib, 1);
    f.write(f.sys() / "devices/system/node/possible", "0-1\n");  // not a node directory
    const auto nodes = load_node_memory(f.sys(), f.proc());
    BOOST_TEST_REQUIRE(nodes.has_value(), nodes.error().detail);
    BOOST_TEST_REQUIRE(nodes->size() == 2U);
    BOOST_TEST((*nodes)[1].pages == 1U);
    BOOST_TEST((*nodes)[1].free_kib == 31 * gib);

    const auto got = reserve_hugepages(count(7), f.sys(), f.proc());
    BOOST_TEST_REQUIRE(got.has_value(), got.error().detail);
    BOOST_TEST_REQUIRE(got->size() == 2U);
    BOOST_TEST((*got)[0].asked == 4U);
    BOOST_TEST((*got)[0].got == 4U);
    BOOST_TEST(f.pool(0) == "4\n");
    BOOST_TEST(f.pool(1) == "3\n");

    // keep counts the pages already reserved as free memory: the fake's
    // MemFree did not drop when they were (a kernel's would).
    const auto kept = reserve_hugepages(keep(2), f.sys(), f.proc());
    BOOST_TEST_REQUIRE(kept.has_value(), kept.error().detail);
    BOOST_TEST(f.pool(0) == "32\n");  // 30 free + 4 reserved - 2
    BOOST_TEST(f.pool(1) == "32\n");  // 31 free + 3 reserved - 2
}

BOOST_AUTO_TEST_CASE(without_numa_uses_the_global_pool) {
    FakeRoot f;
    f.write(f.proc() / "meminfo",
            "MemTotal:       16777216 kB\nMemFree:        15000000 kB\n"
            "MemAvailable:   15500000 kB\n");
    f.write(f.sys() / "kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages", "0\n");
    const auto got = reserve_hugepages(count(3), f.sys(), f.proc());
    BOOST_TEST_REQUIRE(got.has_value(), got.error().detail);
    BOOST_TEST(slurp(f.sys() / "kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages") == "3\n");
}

BOOST_AUTO_TEST_CASE(refuses_a_kernel_without_1g_pages) {
    FakeRoot f;
    f.write(f.proc() / "meminfo", "MemTotal: 1 kB\nMemFree: 1 kB\n");
    const auto none = reserve_hugepages(count(1), f.sys(), f.proc());
    BOOST_TEST_REQUIRE(!none.has_value());
    BOOST_TEST(none.error().detail.find("hugepagesz=1G") != std::string::npos);
    // A node whose pool is missing is refused too, not skipped.
    f.write(f.sys() / "devices/system/node/node0/meminfo", "Node 0 MemTotal: 1 kB\n");
    BOOST_TEST(!reserve_hugepages(count(1), f.sys(), f.proc()).has_value());
    // A meminfo that does not parse.
    f.node(0, 32 * gib, 30 * gib, 0);
    f.write(f.sys() / "devices/system/node/node0/meminfo", "Node 0 MemFree: lots\n");
    BOOST_TEST(!reserve_hugepages(count(1), f.sys(), f.proc()).has_value());
}

BOOST_AUTO_TEST_CASE(formats_the_kernel_cpu_mask) {
    BOOST_TEST(format_cpu_mask(std::vector<CpuId>{}) == "00000000");
    BOOST_TEST(format_cpu_mask(std::vector<CpuId>{0, 1, 2, 3}) == "0000000f");
    BOOST_TEST(format_cpu_mask(std::vector<CpuId>{0, 1, 6}) == "00000043");
    BOOST_TEST(format_cpu_mask(std::vector<CpuId>{31}) == "80000000");
    BOOST_TEST(format_cpu_mask(std::vector<CpuId>{32}) == "00000001,00000000");
    BOOST_TEST(format_cpu_mask(std::vector<CpuId>{0, 64}) == "00000001,00000000,00000001");
}

BOOST_AUTO_TEST_CASE(the_host_cpus_are_the_online_rest) {
    FakeRoot f;
    f.write(f.sys() / "devices/system/cpu/online", "0-15\n");
    f.write(f.sys() / "devices/system/cpu/isolated", "\n");
    const auto host = host_cpus(std::vector<CpuId>{2, 3, 4, 5, 6, 7, 10, 11}, f.sys());
    BOOST_TEST_REQUIRE(host.has_value(), host.error().detail);
    BOOST_TEST(*host == (std::vector<CpuId>{0, 1, 8, 9, 12, 13, 14, 15}),
               boost::test_tools::per_element());
    BOOST_TEST(!host_cpus(std::vector<CpuId>{2, 16}, f.sys()).has_value());  // 16 offline
    std::vector<CpuId> every(16);
    for (CpuId c = 0; c < 16; ++c) {
        every[c] = c;
    }
    BOOST_TEST(!host_cpus(every, f.sys()).has_value());  // nothing left for the host
    // isolcpus= on the command line must agree exactly, if it is there.
    f.write(f.sys() / "devices/system/cpu/isolated", "2-3\n");
    BOOST_TEST(host_cpus(std::vector<CpuId>{2, 3}, f.sys()).has_value());
    BOOST_TEST(!host_cpus(std::vector<CpuId>{2, 3, 4}, f.sys()).has_value());
}

BOOST_AUTO_TEST_CASE(confines_the_host_to_its_cpus) {
    FakeRoot f;
    const auto cg = f.sys() / "fs/cgroup";
    fs::create_directories(cg);
    fs::create_directories(f.sys() / "devices/virtual/workqueue");
    fs::create_directories(f.proc() / "irq");
    const std::vector<CpuId> host{0, 1, 8, 9};
    const auto c = confine_host(host, f.sys(), f.proc(), cg);
    BOOST_TEST_REQUIRE(c.has_value(), c.error().detail);
    BOOST_TEST(slurp(cg / "host/cpuset.cpus") == "0-1,8-9\n");
    BOOST_TEST(slurp(cg / "host/cgroup.procs") == std::to_string(::getpid()) + "\n");
    BOOST_TEST(slurp(f.sys() / "devices/virtual/workqueue/cpumask") == "00000303\n");
    BOOST_TEST(slurp(f.proc() / "irq/default_smp_affinity") == "00000303\n");
    // A second boot step would find the cgroup there already.
    BOOST_TEST(confine_host(host, f.sys(), f.proc(), cg).has_value());
    BOOST_TEST(!confine_host(std::vector<CpuId>{}, f.sys(), f.proc(), cg).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
