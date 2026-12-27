// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 6: the command line hull boots a
// storage VM with, and the storage VM's strict reading of it.

#define BOOST_TEST_MODULE proto_storage_vm_boot_test
#include <boost/test/unit_test.hpp>

#include <string>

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
    const proto::StorageVmBoot boot{.number = 8, .slot = 111, .functions = 64, .queues = 4};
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
