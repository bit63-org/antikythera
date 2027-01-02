// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// harbor's fault agent inside the bluefield2 card VM (.kiro/specs/
// bluefield2-control-card/ task 11): the faults that start inside the
// card, which harbor cannot cause from outside the VM. Only harbor's card
// image carries it (harbor/bf2/build.sh adds it as an init.conf service);
// a production image never does, since it answers anyone who reaches its
// port.
//
// One command per TCP connection, one line each way:
//
//   kill SERVICE SIGNAL   sends SIGNAL (term, kill, segv or abrt) to every
//                         process in the service's cgroup: a crash, as
//                         init and helm see one
//   hog SERVICE           starts a process in the service's cgroup that
//                         takes memory until the cgroup's limit kills it,
//                         and with memory.oom.group the service with it
//                         (Requirement 6.3: a role killed for memory)
//   load CGROUP SECONDS   starts one process per CPU of the cgroup's
//                         cpuset, each pinned to its CPU and in the
//                         cgroup, spinning for SECONDS (at most 3600): the
//                         data roles saturated, for task 11's load test
//                         (Requirement 6.7). CGROUP is one of init.conf's
//                         cgroups, whether or not a service runs in it
//   roles                 init's role status file, on one line
//   proc FILE             one of the kernel's counters, on one line:
//                         interrupts, softirqs, net-dev (/proc/net/dev) or
//                         softnet (/proc/net/softnet_stat), for a failed
//                         case's job log (what the card's network stack
//                         did while a frame waited)
//
// The answer is `ok ...` or `error REASON`. SERVICE is a name of init's
// role status file (/run/ak-card/roles), which names its cgroup.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ak::harbor {

struct AgentKill {
    std::string service;
    int signal{0};
};
struct AgentHog {
    std::string service;
};
struct AgentLoad {
    std::string cgroup;
    std::uint32_t seconds{0};
};
struct AgentRoles {};
struct AgentProc {
    std::string file;  // relative to AgentPaths::proc_root
};
using AgentCommand = std::variant<AgentKill, AgentHog, AgentLoad, AgentRoles, AgentProc>;

inline constexpr std::uint32_t max_load_seconds = 3600;

inline constexpr std::size_t max_agent_line = 128;

// One command line, without its newline (a trailing '\r' is allowed).
[[nodiscard]] auto parse_agent_command(std::string_view line)
    -> std::expected<AgentCommand, std::string>;

// A cgroup's cpuset list (`cpuset.cpus.effective`: "2-5", "0,3-4"), in
// order; an error for anything else or a CPU past 1023.
[[nodiscard]] auto parse_cpu_list(std::string_view text)
    -> std::expected<std::vector<unsigned>, std::string>;

struct AgentPaths {
    std::filesystem::path roles{"/run/ak-card/roles"};
    std::filesystem::path cgroup_root{"/sys/fs/cgroup"};
    std::filesystem::path proc_root{"/proc"};
};

// Runs `command` and returns the answer line, without its newline.
[[nodiscard]] auto run_agent_command(const AgentCommand& command, const AgentPaths& paths)
    -> std::string;

}  // namespace ak::harbor
