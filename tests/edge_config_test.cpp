// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/vpc-internet-gateways/ task 6: the edge role's operator
// file.

#define BOOST_TEST_MODULE edge_config_test
#include <boost/test/unit_test.hpp>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>

#include <unistd.h>

#include "edge_packets.hpp"
#include "oar/net/edge/edge_config.hpp"
#include "test_support.hpp"

namespace edge = ak::oar::net::edge;
namespace ep = ak::test::edge;
using ak::test::unit_timeout_seconds;

namespace {

constexpr std::string_view full = R"(# edge e1, on-link
interface   eth1
outside4 192.168.77.2/24
outside6 2001:db8:77::2/64
mode on-link
next-hop4 192.168.77.1
next-hop6 2001:db8:77::1
mtu 1500
lan-edge fd00::e2
lan-edge fd00::e1
lan-edge fd00::e2
bogon 100.64.0.0/10
bogon 2001:db8:dead::/48
inbound-rate 10000 20000
capacity 2097152
gateway-mac 02:47:00:00:00:09
io xdp
queue 3
)";

auto error_of(std::string_view text) -> std::string {
    auto c = edge::parse_edge_config(text);
    BOOST_REQUIRE(!c.has_value());
    return c.error();
}

constexpr std::string_view minimal = "interface eth1\noutside4 192.0.2.7/24\nnext-hop4 192.0.2.1\n";

}  // namespace

BOOST_AUTO_TEST_SUITE(edge_config, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(every_setting) {
    auto c = edge::parse_edge_config(full);
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? "" : c.error()));
    BOOST_TEST(c->interface == "eth1");
    BOOST_TEST((c->outside4 == ep::ip4(192, 168, 77, 2)));
    BOOST_TEST(c->prefix4 == 24);
    BOOST_REQUIRE(c->outside6.has_value());
    BOOST_TEST(c->prefix6 == 64);
    BOOST_TEST((c->mode == edge::EdgeMode::on_link));
    BOOST_TEST((c->next_hop4 == ep::ip4(192, 168, 77, 1)));
    BOOST_TEST(c->next_hop6.has_value());
    BOOST_TEST(c->mtu == 1500U);
    BOOST_REQUIRE(c->lan_edges.size() == 2U);  // sorted, the repeat dropped
    BOOST_TEST(std::to_integer<int>(c->lan_edges[0][15]) == 0xE1);
    BOOST_REQUIRE(c->bogons4.size() == 1U);
    BOOST_TEST(c->bogons4[0].length == 10);
    BOOST_REQUIRE(c->bogons6.size() == 1U);
    BOOST_TEST(c->bogons6[0].length == 48);
    BOOST_TEST(c->inbound.rate == 10000U);
    BOOST_TEST(c->inbound.burst == 20000U);
    BOOST_TEST(c->capacity == 2097152U);
    BOOST_TEST(std::to_integer<int>(c->gateway_mac[5]) == 9);
    BOOST_TEST((c->io == edge::EdgeIo::xdp));
    BOOST_TEST(c->queue == 3U);
}

BOOST_AUTO_TEST_CASE(defaults) {
    auto c = edge::parse_edge_config(minimal);
    BOOST_REQUIRE_MESSAGE(c.has_value(), (c ? "" : c.error()));
    BOOST_TEST((c->mode == edge::EdgeMode::routed));
    BOOST_TEST(c->mtu == 1500U);
    BOOST_TEST(!c->outside6.has_value());
    BOOST_TEST(c->inbound.rate == 0U);
    BOOST_TEST(c->capacity == ak::oar::net::default_edge_capacity);
    BOOST_TEST((c->io == edge::EdgeIo::automatic));
    BOOST_TEST(c->queue == 0U);
    // No trailing newline is fine too.
    BOOST_TEST(edge::parse_edge_config(minimal.substr(0, minimal.size() - 1)).has_value());
}

BOOST_AUTO_TEST_CASE(errors_name_the_line) {
    BOOST_TEST(error_of(std::string{minimal} + "colour blue\n") ==
               "line 4: colour: unknown setting");
    BOOST_TEST(error_of(std::string{minimal} + "interface eth2\n") ==
               "line 4: interface: set twice");
    BOOST_TEST(error_of(std::string{minimal} + "mtu 1279\n") == "line 4: mtu: expected 1280-9000");
    BOOST_TEST(error_of(std::string{minimal} + "mtu 9001\n").starts_with("line 4: mtu"));
    BOOST_TEST(error_of(std::string{minimal} + "mode bridged\n") ==
               "line 4: mode: expected routed or on-link");
    BOOST_TEST(error_of(std::string{minimal} + "inbound-rate 5\n") ==
               "line 4: inbound-rate: takes two values");
    BOOST_TEST(error_of(std::string{minimal} + "inbound-rate 0 5\n").starts_with("line 4"));
    BOOST_TEST(error_of(std::string{minimal} + "gateway-mac 03:00:00:00:00:01\n") ==
               "line 4: gateway-mac: expected a unicast MAC");
    BOOST_TEST(error_of(std::string{minimal} + "io dpdk\n") ==
               "line 4: io: expected auto, packet or xdp");
    BOOST_TEST(error_of(std::string{minimal} + "queue 64\n") == "line 4: queue: expected 0-63");
    BOOST_TEST(error_of(std::string{minimal} + "bogon 10.0.0.0/33\n").starts_with("line 4"));
    BOOST_TEST(error_of(std::string{minimal} + "bogon 10.0.0.0\n").starts_with("line 4"));
    BOOST_TEST(error_of("interface eth1\noutside4 224.0.0.1/24\nnext-hop4 192.0.2.1\n") ==
               "line 2: outside4: expected a unicast A.B.C.D/LEN");
    BOOST_TEST(error_of("interface eth1\noutside4 192.0.2.7\nnext-hop4 192.0.2.1\n")
                   .starts_with("line 2"));
    BOOST_TEST(error_of("interface a-name-far-too-long\n").starts_with("line 1"));
}

BOOST_AUTO_TEST_CASE(whole_file_rules) {
    BOOST_TEST(error_of("outside4 192.0.2.7/24\nnext-hop4 192.0.2.1\n") == "interface is required");
    BOOST_TEST(error_of("interface eth1\noutside4 192.0.2.7/24\n") ==
               "outside4 and next-hop4 are required");
    BOOST_TEST(error_of(std::string{minimal} + "outside6 2001:db8::2/64\n") ==
               "outside6 and next-hop6 go together");
    BOOST_TEST(error_of("interface eth1\noutside4 192.0.2.7/24\nnext-hop4 192.0.2.7\n") ==
               "the next hop is the role's own address");
    BOOST_TEST(error_of(std::string{minimal} + "lan-edge fd00::1\n") ==
               "lan-edge is for on-link mode");
}

BOOST_AUTO_TEST_CASE(loads_a_file) {
    const auto path = std::filesystem::temp_directory_path() /
                      ("edge_config_test_" + std::to_string(::getpid()) + ".conf");
    {
        std::ofstream out{path};
        out << full;
    }
    auto c = edge::load_edge_config(path.string());
    std::filesystem::remove(path);
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->interface == "eth1");
    auto missing = edge::load_edge_config(path.string());
    BOOST_REQUIRE(!missing.has_value());
    BOOST_TEST(missing.error().ends_with(": cannot open"));
}

BOOST_AUTO_TEST_SUITE_END()
