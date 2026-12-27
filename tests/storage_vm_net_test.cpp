// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/storage-vm-nvme/ task 10: the storage VM's network function
// as ak-storage-vm --boot sets it up. Finding the interface runs on a fake
// sysfs; configuring it runs as root in a network namespace of its own,
// on loopback (the only interface a fresh namespace has), and is skipped
// otherwise.

#define BOOST_TEST_MODULE storage_vm_net_test
#include <boost/test/unit_test.hpp>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <sched.h>
#include <sys/socket.h>
#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

#include "oar/blk/storage_vm_net.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace blk = ak::oar::blk;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;

namespace {

auto interface(const fs::path& sysfs, const std::string& name, int type) -> void {
    fs::create_directories(sysfs / "class/net" / name);
    std::ofstream{sysfs / "class/net" / name / "type"} << type << '\n';
}

auto addresses_on(const std::string& ifname) -> std::set<std::string> {
    std::set<std::string> out;
    ifaddrs* list = nullptr;
    BOOST_REQUIRE(::getifaddrs(&list) == 0);
    for (auto* a = list; a != nullptr; a = a->ifa_next) {
        if (a->ifa_addr == nullptr || ifname != a->ifa_name) {
            continue;
        }
        char buf[INET6_ADDRSTRLEN] = {};
        const int family = a->ifa_addr->sa_family;
        if (family == AF_INET) {
            ::inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(a->ifa_addr)->sin_addr, buf,
                        sizeof(buf));
        } else if (family == AF_INET6) {
            ::inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(a->ifa_addr)->sin6_addr, buf,
                        sizeof(buf));
        } else {
            continue;
        }
        out.insert(buf);
    }
    ::freeifaddrs(list);
    return out;
}

// /proc/net/route's default route: its gateway, in that file's hex.
auto default_gateway_hex() -> std::string {
    std::ifstream in{"/proc/net/route"};
    std::string iface, dest, gw, line;
    std::getline(in, line);  // header
    while (in >> iface >> dest >> gw) {
        std::getline(in, line);
        if (dest == "00000000") {
            return gw;
        }
    }
    return {};
}

}  // namespace

BOOST_AUTO_TEST_CASE(finds_the_one_ethernet_interface,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    const auto dir = fs::temp_directory_path() / ("ak-sv-net-" + std::to_string(::getpid()));
    BOOST_TEST(!blk::storage_interface(dir).has_value());  // none
    interface(dir, "lo", 772);
    interface(dir, "sit0", 776);
    BOOST_TEST(!blk::storage_interface(dir).has_value());
    interface(dir, "eth0", 1);
    BOOST_TEST(blk::storage_interface(dir).value_or("") == "eth0");
    interface(dir, "eth1", 1);
    BOOST_TEST(!blk::storage_interface(dir).has_value());  // which one?
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(configures_addresses_and_routes,
                     *boost::unit_test::timeout(unit_timeout_seconds)) {
    if (::geteuid() != 0 || ::unshare(CLONE_NEWNET) != 0) {
        BOOST_TEST_MESSAGE("needs root and a network namespace: skipped");
        return;
    }
    auto v4 = proto::parse_storage_vm_ip("10.9.0.1/24");
    BOOST_REQUIRE(v4 && proto::set_storage_vm_gateway(*v4, "10.9.0.2"));
    std::vector<proto::StorageVmIp> ips{*v4};
    BOOST_REQUIRE(blk::configure_storage_network("lo", ips).has_value());
    BOOST_TEST(addresses_on("lo").contains("10.9.0.1"));
    BOOST_TEST(default_gateway_hex() == "0200090A");  // 10.9.0.2, little-endian
    // Again, as after a restart: what is there counts as set.
    BOOST_TEST(blk::configure_storage_network("lo", ips).has_value());

    // IPv6 where the kernel has it.
    if (const int s = ::socket(AF_INET6, SOCK_DGRAM, 0); s >= 0) {
        ::close(s);
        auto v6 = proto::parse_storage_vm_ip("fd00:9::1/64");
        BOOST_REQUIRE(v6 && proto::set_storage_vm_gateway(*v6, "fd00:9::2"));
        const std::vector<proto::StorageVmIp> both{*v4, *v6};
        BOOST_REQUIRE(blk::configure_storage_network("lo", both).has_value());
        BOOST_TEST(addresses_on("lo").contains("fd00:9::1"));
    }

    const auto missing = blk::configure_storage_network("eth9", ips);
    BOOST_TEST_REQUIRE(!missing.has_value());
    BOOST_TEST(missing.error() == "eth9: no such interface");
}
