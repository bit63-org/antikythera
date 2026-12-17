// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The veth pair the AF_XDP tests run on (vpc-internet-gateways task 16):
// akx0 for the code under test, akx1 for a PacketSocketPort playing the
// wire, in a private network namespace so nothing leaks into the host's.

#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <string>

#include <sched.h>
#include <unistd.h>

#include "oar/net/xdp.hpp"

namespace ak::test::xdp {

inline constexpr const char* port_if = "akx0";
inline constexpr const char* peer_if = "akx1";

// Once per process; false (with a message) where it cannot run: a build
// without AF_XDP, or not root.
inline auto veth() -> bool {
    static const bool ready = [] {
        if (!oar::net::xdp_built) {
            BOOST_TEST_MESSAGE("skipped: built without AF_XDP");
            return false;
        }
        if (::geteuid() != 0 || ::unshare(CLONE_NEWNET) != 0) {
            BOOST_TEST_MESSAGE("skipped: needs root for a network namespace");
            return false;
        }
        const std::string add =
            std::string{"ip link add "} + port_if + " type veth peer name " + peer_if;
        if (std::system(add.c_str()) != 0) {  // NOLINT(concurrency-mt-unsafe,cert-env33-c)
            BOOST_TEST_MESSAGE("skipped: could not create a veth pair");
            return false;
        }
        // No IPv6 on the pair, before it comes up: the kernel's own router
        // solicitations and MLD reports would reach the port and upset the
        // frame counts. Kernels without IPv6 have nothing to turn off.
        for (const char* name : {port_if, peer_if}) {
            const std::string off =
                std::string{"sysctl -qw net.ipv6.conf."} + name + ".disable_ipv6=1 2>/dev/null";
            static_cast<void>(
                std::system(off.c_str()));  // NOLINT(concurrency-mt-unsafe,cert-env33-c)
        }
        const std::string up =
            std::string{"ip link set "} + port_if + " up && ip link set " + peer_if + " up";
        if (std::system(up.c_str()) != 0) {  // NOLINT(concurrency-mt-unsafe,cert-env33-c)
            BOOST_TEST_MESSAGE("skipped: could not bring the veth pair up");
            return false;
        }
        return true;
    }();
    return ready;
}

}  // namespace ak::test::xdp
