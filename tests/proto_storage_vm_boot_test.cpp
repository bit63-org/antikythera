// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 6: the command line hull boots a
// storage VM with, and the storage VM's strict reading of it.

#define BOOST_TEST_MODULE proto_storage_vm_boot_test
#include <boost/test/unit_test.hpp>

#include <optional>
#include <string>

#include <sys/socket.h>

#include "proto/storage_vm_boot.hpp"
#include "test_support.hpp"

namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;

namespace {

auto error_of(const std::string& line) -> std::string {
    const auto r = proto::parse_storage_vm_cmdline(line);
    return r ? std::string{} : r.error();
}

}  // namespace

BOOST_AUTO_TEST_CASE(round_trips, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const proto::StorageVmBoot boot{.number = 8,
                                    .slot = 111,
                                    .functions = 64,
                                    .queues = 4,
                                    .server_id = std::nullopt,
                                    .ips = {}};
    const auto line = proto::format_storage_vm_cmdline(boot, 8192);
    BOOST_TEST(line == "ak.storage_vm=8 ak.slot=111 ak.functions=64 ak.queues=4 hugepages=2048");
    // The image's own line comes first; the kernel's tokens are ignored.
    const auto r =
        proto::parse_storage_vm_cmdline("console=ttyS0 panic=10 rdinit=/init " + line + "\n");
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((*r == boot));
    const auto plain = proto::parse_storage_vm_cmdline("ak.storage_vm=1 ak.slot=0 ak.functions=1");
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->queues.has_value());
}

BOOST_AUTO_TEST_CASE(refuses_what_it_does_not_know,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::string ok = " ak.slot=4 ak.functions=2";
    BOOST_TEST(error_of("ak.storage_vm=1" + ok).empty());
    BOOST_TEST(error_of("ak.storage_vm=0" + ok) == "ak.storage_vm is 1 to 8");
    BOOST_TEST(error_of("ak.storage_vm=9" + ok) == "ak.storage_vm is 1 to 8");
    BOOST_TEST(error_of("ak.storage_vm=01" + ok) == "ak.storage_vm is 1 to 8");
    BOOST_TEST(error_of("ak.storage_vm=+1" + ok) == "ak.storage_vm is 1 to 8");
    BOOST_TEST(error_of("ak.storage_vm=" + ok) == "ak.storage_vm is 1 to 8");
    BOOST_TEST(error_of("ak.storage_vm" + ok) == "ak.storage_vm: no value");
    BOOST_TEST(error_of("ak.storage_vm=1 ak.slot=112 ak.functions=2") == "ak.slot is 0 to 111");
    BOOST_TEST(error_of("ak.storage_vm=1 ak.slot=4 ak.functions=65") == "ak.functions is 1 to 64");
    BOOST_TEST(error_of("ak.storage_vm=1 ak.slot=4 ak.functions=0") == "ak.functions is 1 to 64");
    BOOST_TEST(error_of("ak.storage_vm=1" + ok + " ak.queues=0") == "ak.queues is 1 to 64");
    BOOST_TEST(error_of("ak.storage_vm=1" + ok + " ak.storage_vm=2") ==
               "ak.storage_vm: unknown or repeated");
    BOOST_TEST(error_of("ak.storage_vm=1" + ok + " ak.drive=0000:00:04.0") ==
               "ak.drive: unknown or repeated");
    BOOST_TEST(error_of("ak.storage_vm=1 ak.slot=4") ==
               "ak.storage_vm, ak.slot and ak.functions are required");
    BOOST_TEST(error_of("") == "ak.storage_vm, ak.slot and ak.functions are required");
}

BOOST_AUTO_TEST_CASE(sideband_addresses_are_a_boards,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto a = proto::storage_vm_sideband_address(4);
    BOOST_TEST(a.addr == 0x14);
    BOOST_TEST(a.eid == 20);
    BOOST_TEST(a.helm_addr == 0x08);
    BOOST_TEST(a.helm_eid == 8);
    // The highest slot still fits a bus address (at most 0x7F).
    BOOST_TEST(proto::storage_vm_sideband_address(proto::max_storage_vm_slot).addr == 0x7F);
}

// Task 10: the storage network's settings, from hull.conf through hull.
BOOST_AUTO_TEST_CASE(network_settings_round_trip,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    auto v4 = proto::parse_storage_vm_ip("10.20.0.7/24");
    auto v6 = proto::parse_storage_vm_ip("fd00:5::7/64");
    BOOST_REQUIRE(v4 && v6);
    BOOST_TEST(v4->family == AF_INET);
    BOOST_TEST(v6->prefix == 64);
    BOOST_REQUIRE(proto::set_storage_vm_gateway(*v4, "10.20.0.1"));
    BOOST_TEST(!proto::set_storage_vm_gateway(*v6, "10.20.0.1"));  // wrong family
    const proto::StorageVmBoot boot{.number = 1,
                                    .slot = 3,
                                    .functions = 8,
                                    .queues = std::nullopt,
                                    .server_id = 18446744073709551615ULL,
                                    .ips = {*v4, *v6}};
    const auto line = proto::format_storage_vm_cmdline(boot, 4096);
    BOOST_TEST(line ==
               "ak.storage_vm=1 ak.slot=3 ak.functions=8 ak.server_id=18446744073709551615 "
               "ak.ip=10.20.0.7/24 ak.ip=fd00:5::7/64 ak.gw=10.20.0.1 hugepages=1024");
    const auto r = proto::parse_storage_vm_cmdline(line);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((*r == boot));
    // A gateway may come before its address.
    const auto early = proto::parse_storage_vm_cmdline(
        "ak.gw=fd00:5::1 ak.storage_vm=1 ak.slot=3 ak.functions=8 "
        "ak.ip=fd00:5::7/64");
    BOOST_REQUIRE(early.has_value());
    BOOST_TEST(early->ips.at(0).gateway.has_value());
}

BOOST_AUTO_TEST_CASE(refuses_bad_network_settings,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const std::string ok = "ak.storage_vm=1 ak.slot=4 ak.functions=2 ";
    BOOST_TEST(error_of(ok + "ak.server_id=0") == "ak.server_id is a decimal number, not 0");
    BOOST_TEST(error_of(ok + "ak.server_id=0x10") == "ak.server_id is a decimal number, not 0");
    BOOST_TEST(error_of(ok + "ak.server_id=18446744073709551616") ==
               "ak.server_id is a decimal number, not 0");
    BOOST_TEST(error_of(ok + "ak.server_id=1 ak.server_id=2") ==
               "ak.server_id: unknown or repeated");
    BOOST_TEST(error_of(ok + "ak.ip=10.0.0.1") == "ak.ip=10.0.0.1: not ADDR/LEN");
    BOOST_TEST(error_of(ok + "ak.ip=10.0.0.1/33") == "ak.ip=10.0.0.1/33: not ADDR/LEN");
    BOOST_TEST(error_of(ok + "ak.ip=10.0.0.1/0") == "ak.ip=10.0.0.1/0: not ADDR/LEN");
    BOOST_TEST(error_of(ok + "ak.ip=10.0.0.1/024") == "ak.ip=10.0.0.1/024: not ADDR/LEN");
    BOOST_TEST(error_of(ok + "ak.ip=host/24") == "ak.ip=host/24: not ADDR/LEN");
    BOOST_TEST(error_of(ok + "ak.ip=10.0.0.1/24 ak.ip=10.0.0.2/24") == "ak.ip: one per family");
    BOOST_TEST(error_of(ok + "ak.gw=10.0.0.9") == "ak.gw without an ak.ip of its family");
    BOOST_TEST(error_of(ok + "ak.ip=fd00::1/64 ak.gw=10.0.0.9") ==
               "ak.gw without an ak.ip of its family");
    BOOST_TEST(error_of(ok + "ak.ip=10.0.0.1/24 ak.gw=10.0.0.9 ak.gw=10.0.0.8") ==
               "ak.gw=10.0.0.8: bad or repeated");
}

// harbor's and the bench's blank drives (hull.conf `blank-drives format`).
BOOST_AUTO_TEST_CASE(format_blank_round_trips, *boost::unit_test::timeout(unit_timeout_seconds)) {
    const proto::StorageVmBoot boot{.number = 1,
                                    .slot = 4,
                                    .functions = 2,
                                    .queues = std::nullopt,
                                    .server_id = std::nullopt,
                                    .ips = {},
                                    .format_blank = true};
    const auto line = proto::format_storage_vm_cmdline(boot, 2048);
    BOOST_TEST(line == "ak.storage_vm=1 ak.slot=4 ak.functions=2 ak.format_blank=1 hugepages=512");
    const auto r = proto::parse_storage_vm_cmdline(line);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((*r == boot));
    const std::string ok = "ak.storage_vm=1 ak.slot=4 ak.functions=2 ";
    BOOST_TEST(error_of(ok + "ak.format_blank=0") == "ak.format_blank is 1");
    BOOST_TEST(error_of(ok + "ak.format_blank=yes") == "ak.format_blank is 1");
    BOOST_TEST(error_of(ok + "ak.format_blank=1 ak.format_blank=1") ==
               "ak.format_blank: unknown or repeated");
    // Without it, a blank drive stays unassigned.
    const auto plain = proto::parse_storage_vm_cmdline(ok);
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->format_blank);
}

// Task 17: the storage VM hull names to serve the host's storage target.
BOOST_AUTO_TEST_CASE(storage_target_flag_round_trips,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    proto::StorageVmBoot boot{.number = 2, .slot = 5, .functions = 4};
    BOOST_TEST(proto::format_storage_vm_cmdline(boot, 4096).find("ak.target") == std::string::npos);
    boot.target = true;
    const auto line = proto::format_storage_vm_cmdline(boot, 4096);
    BOOST_TEST(line == "ak.storage_vm=2 ak.slot=5 ak.functions=4 ak.target=1 hugepages=1024");
    const auto r = proto::parse_storage_vm_cmdline(line);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((*r == boot));
    const std::string ok = "ak.storage_vm=1 ak.slot=4 ak.functions=2 ";
    BOOST_TEST(error_of(ok + "ak.target=0") == "ak.target is 1");
    BOOST_TEST(error_of(ok + "ak.target=yes") == "ak.target is 1");
    BOOST_TEST(error_of(ok + "ak.target=1 ak.target=1") == "ak.target: unknown or repeated");
}

// Requirement 19: a BlueField-2 host's storage VM, whose sideband carries
// helm's Ethernet sideband frames.
BOOST_AUTO_TEST_CASE(ether_sideband_flag_round_trips,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    proto::StorageVmBoot boot{.number = 2, .slot = 5, .functions = 4};
    BOOST_TEST(proto::format_storage_vm_cmdline(boot, 4096).find("ak.sideband") ==
               std::string::npos);
    boot.ether_sideband = true;
    boot.target = true;
    const auto line = proto::format_storage_vm_cmdline(boot, 4096);
    BOOST_TEST(line ==
               "ak.storage_vm=2 ak.slot=5 ak.functions=4 ak.target=1 ak.sideband=ether "
               "hugepages=1024");
    const auto r = proto::parse_storage_vm_cmdline(line);
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST((*r == boot));
    const std::string ok = "ak.storage_vm=1 ak.slot=4 ak.functions=2 ";
    BOOST_TEST(error_of(ok + "ak.sideband=vsock") == "ak.sideband is ether");
    BOOST_TEST(error_of(ok + "ak.sideband=ether ak.sideband=ether") ==
               "ak.sideband: unknown or repeated");
}
