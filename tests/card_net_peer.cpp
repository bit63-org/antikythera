// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-card-init's link and address set-up (card/net_setup.hpp) on real
// interfaces: tests/card_net_netns.sh makes a veth pair in a network
// namespace and runs this as root with an init.conf naming one end by its
// MAC.
//
//   card_net_peer INIT_CONF
//
// Exit 0 when every link and address was set, 1 otherwise (each problem
// printed), 2 for usage or a configuration that does not parse.

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>

#include "card/init_config.hpp"
#include "card/net_setup.hpp"

auto main(int argc, char** argv) -> int {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s INIT_CONF\n", argv[0]);
        return 2;
    }
    std::ifstream in{argv[1]};
    const std::string text{std::istreambuf_iterator<char>{in}, {}};
    const auto config = ak::card::parse_init_config(text);
    if (!config) {
        std::fprintf(stderr, "%s:%zu: %s\n", argv[1], config.error().line,
                     std::string{ak::card::to_string(config.error().error)}.c_str());
        return 2;
    }
    const auto problems = ak::card::configure_network(*config, "/sys", std::chrono::seconds{1});
    for (const auto& p : problems) {
        std::fprintf(stderr, "card_net_peer: %s\n", p.c_str());
    }
    return problems.empty() ? 0 : 1;
}
