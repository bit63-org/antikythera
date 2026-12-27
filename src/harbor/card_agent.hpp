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
//   roles                 init's role status file, on one line
//
// The answer is `ok ...` or `error REASON`. SERVICE is a name of init's
// role status file (/run/ak-card/roles), which names its cgroup.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <variant>

namespace ak::harbor {

struct AgentKill {
    std::string service;
    int signal{0};
};
struct AgentHog {
    std::string service;
};
struct AgentRoles {};
using AgentCommand = std::variant<AgentKill, AgentHog, AgentRoles>;

inline constexpr std::size_t max_agent_line = 128;

// One command line, without its newline (a trailing '\r' is allowed).
[[nodiscard]] auto parse_agent_command(std::string_view line)
    -> std::expected<AgentCommand, std::string>;

struct AgentPaths {
    std::filesystem::path roles{"/run/ak-card/roles"};
    std::filesystem::path cgroup_root{"/sys/fs/cgroup"};
};

// Runs `command` and returns the answer line, without its newline.
[[nodiscard]] auto run_agent_command(const AgentCommand& command, const AgentPaths& paths)
    -> std::string;

}  // namespace ak::harbor
