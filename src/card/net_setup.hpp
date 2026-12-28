// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The card's links and addresses (init.conf's `link` and `address`,
// card/init_config.hpp), set by ak-card-init before anything starts:
// loopback up; each `link` interface, found by its MAC under
// <sysfs>/class/net, renamed and brought up; each `address` given its
// IPv4 address and, with `via`, the default route. ioctl only (SIOCSIFNAME,
// SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFFLAGS, SIOCADDRT): the image has no
// ip(8) and the card needs nothing rtnetlink alone can do.
//
// Each step is tried and every failure is returned, so init can log them
// all; a card that cannot reach its controller still runs helm, which
// keeps the host parked until it can.

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

#include "card/init_config.hpp"

namespace ak::card {

[[nodiscard]] auto configure_network(const InitConfig& config,
                                     const std::filesystem::path& sysfs = "/sys",
                                     std::chrono::milliseconds wait = std::chrono::seconds{5})
    -> std::vector<std::string>;

// How many of the config's `link` MACs no interface under
// <sysfs>/class/net has yet (init.conf's hotplug-wait waits for 0).
[[nodiscard]] auto missing_links(const InitConfig& config,
                                 const std::filesystem::path& sysfs = "/sys") -> std::size_t;

}  // namespace ak::card
