// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The parts of ak-card-init that do not need to be PID 1 (.kiro/specs/
// bluefield2-control-card/ task 5): the cgroup v2 set-up for an
// InitConfig and the restart back-off. init_main.cpp forks, execs and
// reaps around them.

#include <chrono>
#include <expected>
#include <filesystem>
#include <string>

#include "card/init_config.hpp"

namespace ak::card {

// The controllers the budgets use, enabled in the root's
// cgroup.subtree_control.
inline constexpr std::string_view card_controllers = "+cpu +cpuset +memory +pids";

// Writes card_controllers to ROOT/cgroup.subtree_control, then for each
// budget creates ROOT/NAME and writes the limits it sets (cpuset.cpus,
// cpuset.mems, memory.min, memory.max with memory.oom.group, cpu.weight,
// pids.max). Every write is checked; the first failure is returned with
// the file it was for.
[[nodiscard]] auto apply_budgets(const std::filesystem::path& root, const InitConfig& config)
    -> std::expected<void, std::string>;

// The cgroup.procs file a program's process joins.
[[nodiscard]] auto procs_file(const std::filesystem::path& root, const Program& p)
    -> std::filesystem::path;

struct Backoff {
    std::chrono::milliseconds initial{1000};
    std::chrono::milliseconds max{30'000};
    // A run at least this long resets the back-off: the service was up.
    std::chrono::milliseconds healthy{60'000};
};

// How long to wait before restarting a service that ran for RAN after
// waiting PREVIOUS (zero for its first start): initial after a healthy
// run or a first exit, otherwise double, at most max.
[[nodiscard]] auto next_restart_delay(const Backoff& b, std::chrono::milliseconds previous,
                                      std::chrono::milliseconds ran) noexcept
    -> std::chrono::milliseconds;

}  // namespace ak::card
