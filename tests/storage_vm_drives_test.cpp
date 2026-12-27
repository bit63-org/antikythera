// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 6: the storage VM finding its NVMe
// drives in sysfs, handing them to vfio-pci and to SPDK.

#define BOOST_TEST_MODULE storage_vm_drives_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "oar/blk/storage_vm_drives.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace blk = ak::oar::blk;
using ak::test::unit_timeout_seconds;

namespace {

struct Sysfs {
    fs::path root{fs::temp_directory_path() /
                  ("ak-svm-drives-" + std::to_string(::getpid()) + "-" +
                   std::to_string(reinterpret_cast<std::uintptr_t>(this)))};
    fs::path devices{root / "devices"};
    fs::path probe{root / "drivers_probe"};

    Sysfs() {
        fs::create_directories(devices);
        std::ofstream{probe}.close();
        fs::create_directories(root / "drivers" / "vfio-pci");
        fs::create_directories(root / "drivers" / "virtio-pci");
    }
    Sysfs(const Sysfs&) = delete;
    auto operator=(const Sysfs&) -> Sysfs& = delete;
    Sysfs(Sysfs&&) = delete;
    auto operator=(Sysfs&&) -> Sysfs& = delete;
    ~Sysfs() { fs::remove_all(root); }

    auto device(const std::string& bdf, const std::string& cls) const -> void {
        const auto d = devices / bdf;
        fs::create_directories(d);
        std::ofstream{d / "class"} << cls << "\n";
        std::ofstream{d / "driver_override"}.close();
    }
    auto bind(const std::string& bdf, const std::string& driver) const -> void {
        fs::create_directory_symlink(root / "drivers" / driver, devices / bdf / "driver");
    }
};

auto slurp(const fs::path& p) -> std::string {
    std::ifstream in{p};
    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

}  // namespace

BOOST_AUTO_TEST_CASE(finds_nvme_functions_in_address_order,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const Sysfs s;
    s.device("0000:00:05.0", "0x010802");
    s.device("0000:00:04.0", "0x010802");
    s.device("0000:00:03.0", "0x020000");  // virtio-net
    s.device("0000:00:06.0", "0x010601");  // AHCI: not NVMe
    s.device("0001:00:01.0", "0x050000");  // a window
    BOOST_TEST((blk::find_nvme_drives(s.devices) ==
                std::vector<std::string>{"0000:00:04.0", "0000:00:05.0"}));
    BOOST_TEST(blk::find_nvme_drives(s.root / "missing").empty());
}

BOOST_AUTO_TEST_CASE(binds_only_unbound_drives, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const Sysfs s;
    s.device("0000:00:04.0", "0x010802");
    const auto d = s.devices / "0000:00:04.0";
    BOOST_TEST(blk::bind_to_vfio(s.devices, s.probe, "0000:00:04.0").has_value());
    BOOST_TEST(slurp(d / "driver_override") == "vfio-pci");
    BOOST_TEST(slurp(s.probe) == "0000:00:04.0");
    // Bound already: nothing is written.
    s.bind("0000:00:04.0", "vfio-pci");
    std::ofstream{s.probe}.close();
    BOOST_TEST(blk::bind_to_vfio(s.devices, s.probe, "0000:00:04.0").has_value());
    BOOST_TEST(slurp(s.probe).empty());
    // Another driver's: refused.
    s.device("0000:00:05.0", "0x010802");
    s.bind("0000:00:05.0", "virtio-pci");
    const auto r = blk::bind_to_vfio(s.devices, s.probe, "0000:00:05.0");
    BOOST_TEST_REQUIRE(!r.has_value());
    BOOST_TEST(r.error() == "0000:00:05.0: bound to virtio-pci, not taken");
    BOOST_TEST(slurp(s.devices / "0000:00:05.0" / "driver_override").empty());
    // No such function.
    BOOST_TEST(!blk::bind_to_vfio(s.devices, s.probe, "0000:00:09.0").has_value());
}

BOOST_AUTO_TEST_CASE(spdk_attaches_each_drive, *boost::unit_test::timeout(unit_timeout_seconds)) {
    BOOST_TEST(blk::drive_bdev(1) == "nvme1n1");
    BOOST_TEST(blk::spdk_drive_config({}) ==
               R"({"subsystems": [{"subsystem": "bdev", "config": []}]})"
               "\n");
    BOOST_TEST(
        blk::spdk_drive_config({"0000:00:04.0", "0000:00:05.0"}) ==
        R"({"subsystems": [{"subsystem": "bdev", "config": [)"
        R"({"method": "bdev_nvme_attach_controller", "params": {"name": "nvme0", "trtype": "PCIe", "traddr": "0000:00:04.0"}},)"
        "\n      "
        R"({"method": "bdev_nvme_attach_controller", "params": {"name": "nvme1", "trtype": "PCIe", "traddr": "0000:00:05.0"}}]}]})"
        "\n");
}
