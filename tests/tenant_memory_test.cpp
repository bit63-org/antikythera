// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Tenant RAM as files (.kiro/specs/storage-vm-nvme/ task 5): zone sizes,
// file layout and modes, sharing with a storage VM's VMM, cleanup, and the
// Cloud Hypervisor memory configuration that uses the files.

#define BOOST_TEST_MODULE tenant_memory_test
#include <boost/test/unit_test.hpp>

#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "hull/ch_config.hpp"
#include "hull/resource_allocator.hpp"
#include "hull/tenant_memory.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
using ak::hull::MemoryZone;
using ak::test::unit_timeout_seconds;

namespace {

constexpr std::uint64_t gib = 1ULL << 30U;

struct TempDir {
    TempDir()
        : path{fs::temp_directory_path() / ("tenant_memory_test_" + std::to_string(::getpid()))} {
        fs::remove_all(path);
        fs::create_directories(path);
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    fs::path path;
};

auto mode_of(const fs::path& p) -> struct stat {
    struct stat st{};
    BOOST_REQUIRE(::lstat(p.c_str(), &st) == 0);
    return st;
}

}  // namespace

BOOST_AUTO_TEST_CASE(zones_are_powers_of_two_largest_first,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    using V = std::vector<std::uint64_t>;
    BOOST_TEST(ak::hull::power_of_two_zones(0).empty());
    BOOST_TEST((ak::hull::power_of_two_zones(8 * gib) == V{8 * gib}));
    BOOST_TEST((ak::hull::power_of_two_zones(12 * gib) == V{8 * gib, 4 * gib}));
    BOOST_TEST((ak::hull::power_of_two_zones(7 * gib) == V{4 * gib, 2 * gib, gib}));
}

BOOST_AUTO_TEST_CASE(a_plan_names_one_file_per_zone,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto zones = ak::hull::tenant_memory_plan("/run/hull/mem", 0x10, 12 * gib);
    BOOST_TEST_REQUIRE(zones.size() == 2U);
    BOOST_TEST(zones[0].id == "ak-mem0");
    BOOST_TEST(zones[0].file == fs::path{"/run/hull/mem/vm-16/zone-0"});
    BOOST_TEST(zones[0].size == 8 * gib);
    BOOST_TEST(zones[1].id == "ak-mem1");
    BOOST_TEST(zones[1].file == fs::path{"/run/hull/mem/vm-16/zone-1"});
    BOOST_TEST(zones[1].size == 4 * gib);
    const auto rule = ak::hull::memory_dir_rule("/run/hull/mem");
    BOOST_TEST(rule.path == fs::path{"/run/hull/mem"});
    BOOST_TEST((rule.access == ak::hull::PathAccess::read_write));
}

BOOST_AUTO_TEST_CASE(files_are_made_shared_and_removed,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const TempDir tmp;
    // Small sizes: the layout is the same, and a temp dir is no hugetlbfs.
    const std::vector<MemoryZone> zones{
        {.id = "ak-mem0", .file = tmp.path / "vm-16" / "zone-0", .size = 2U << 20U},
        {.id = "ak-mem1", .file = tmp.path / "vm-16" / "zone-1", .size = 1U << 20U}};
    const auto uid = ::getuid();
    const auto gid = ::getgid();
    BOOST_TEST_REQUIRE(ak::hull::create_tenant_memory(zones, uid, gid).has_value());
    BOOST_TEST((mode_of(tmp.path / "vm-16").st_mode & 07777U) == 0711U);
    for (const auto& z : zones) {
        const auto st = mode_of(z.file);
        BOOST_TEST(S_ISREG(st.st_mode));
        BOOST_TEST((st.st_mode & 07777U) == 0660U);
        BOOST_TEST(static_cast<std::uint64_t>(st.st_size) == z.size);
        // Allocated, not sparse: no VMM's first touch allocates (and is
        // charged for) the pages.
        BOOST_TEST(static_cast<std::uint64_t>(st.st_blocks) * 512U >= z.size);
        BOOST_TEST(st.st_uid == uid);
        BOOST_TEST(st.st_gid == gid);
    }
    // A second create for the same tenant is refused and leaves the
    // first one's files alone.
    BOOST_TEST(!ak::hull::create_tenant_memory(zones, uid, gid).has_value());
    BOOST_TEST(fs::exists(zones[1].file));
    // Sharing with the caller's own group is always allowed.
    BOOST_TEST(ak::hull::share_tenant_memory(zones, gid).has_value());
    ak::hull::remove_tenant_memory(zones);
    BOOST_TEST(!fs::exists(tmp.path / "vm-16"));
    // Gone already: harmless; sharing a missing file is an error.
    ak::hull::remove_tenant_memory(zones);
    BOOST_TEST(!ak::hull::share_tenant_memory(zones, gid).has_value());
}

BOOST_AUTO_TEST_CASE(a_failed_create_leaves_nothing,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const TempDir tmp;
    // The second file's name is a path through the first: open fails
    // after the first file exists.
    const std::vector<MemoryZone> zones{
        {.id = "ak-mem0", .file = tmp.path / "vm-1" / "zone-0", .size = 1U << 20U},
        {.id = "ak-mem1", .file = tmp.path / "vm-1" / "zone-0" / "x", .size = 1U << 20U}};
    BOOST_TEST(!ak::hull::create_tenant_memory(zones, ::getuid(), ::getgid()).has_value());
    BOOST_TEST(!fs::exists(tmp.path / "vm-1"));
}

BOOST_AUTO_TEST_CASE(zones_put_all_ram_in_shared_files,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const ak::hull::Allocation a{.vm_id = 0x10, .vcpus = 1, .cpus = {4}, .hugepages = 12};
    const ak::hull::BootPayload payload{
        .firmware = {}, .kernel = "/k", .cmdline = {}, .initramfs = {}};
    const auto zones = ak::hull::tenant_memory_plan("/run/hull/mem", 0x10, 12 * gib);
    const auto j = ak::hull::vm_config_json(a, payload, {.prefault = true, .memory_zones = zones});
    BOOST_TEST(j.find(R"("memory":{"size":0,"shared":true,"zones":[)"
                      R"({"id":"ak-mem0","size":8589934592,"file":"/run/hull/mem/vm-16/zone-0",)"
                      R"("shared":true,"hugepages":true,"hugepage_size":1073741824,)"
                      R"("prefault":true},)"
                      R"({"id":"ak-mem1","size":4294967296,"file":"/run/hull/mem/vm-16/zone-1",)"
                      R"("shared":true,"hugepages":true,"hugepage_size":1073741824,)"
                      R"("prefault":true}]})") != std::string::npos,
               j);
    BOOST_TEST(j.find("platform") == std::string::npos, j);
    // A storage VM: windows go on segments past 0.
    const auto s = ak::hull::vm_config_json(a, payload, {.pci_segments = 3});
    BOOST_TEST(s.find(R"(,"platform":{"num_pci_segments":3},)") != std::string::npos, s);
}
