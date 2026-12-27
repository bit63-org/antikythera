// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "harbor/card_agent.hpp"

#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>
#include <sstream>
#include <vector>

#include "helm/card_status.hpp"

namespace ak::harbor {
namespace {

constexpr std::size_t max_service_name = 32;
// The hog's step: small enough that the cgroup's limit is met within one
// step of where it is, large enough to get there quickly.
constexpr std::size_t hog_step = std::size_t{64} << 20;

auto valid_service(std::string_view s) -> bool {
    return !s.empty() && s.size() <= max_service_name && std::ranges::all_of(s, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    });
}

auto words_of(std::string_view line) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    while (!line.empty()) {
        const auto start = line.find_first_not_of(' ');
        if (start == std::string_view::npos) {
            break;
        }
        line.remove_prefix(start);
        const auto end = std::min(line.find(' '), line.size());
        out.push_back(line.substr(0, end));
        line.remove_prefix(end);
    }
    return out;
}

auto signal_named(std::string_view name) -> std::optional<int> {
    if (name == "term") {
        return SIGTERM;
    }
    if (name == "kill") {
        return SIGKILL;
    }
    if (name == "segv") {
        return SIGSEGV;
    }
    if (name == "abrt") {
        return SIGABRT;
    }
    return std::nullopt;
}

auto read_text(const std::filesystem::path& p) -> std::optional<std::string> {
    std::ifstream in{p, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

// The cgroup directory of `service`, from init's role status file.
auto cgroup_of(const std::string& service, const AgentPaths& paths)
    -> std::expected<std::filesystem::path, std::string> {
    const auto text = read_text(paths.roles);
    if (!text) {
        return std::unexpected("cannot read " + paths.roles.string());
    }
    auto roles = helm::parse_init_status(*text);
    if (!roles) {
        return std::unexpected(std::string{"role status: "} +
                               std::string{helm::to_string(roles.error())});
    }
    const auto it = std::ranges::find(*roles, service, &helm::InitRoleStatus::name);
    if (it == roles->end()) {
        return std::unexpected("no service " + service);
    }
    return paths.cgroup_root / it->cgroup;
}

auto pids_in(const std::filesystem::path& cgroup) -> std::vector<pid_t> {
    std::vector<pid_t> out;
    std::ifstream in{cgroup / "cgroup.procs"};
    for (long pid = 0; in >> pid;) {
        if (pid > 0) {
            out.push_back(static_cast<pid_t>(pid));
        }
    }
    return out;
}

[[noreturn]] auto hog_forever(const std::filesystem::path& cgroup) -> void {
    {
        std::ofstream procs{cgroup / "cgroup.procs"};
        procs << ::getpid() << '\n';
        procs.flush();
        if (!procs) {
            std::_Exit(1);
        }
    }
    for (;;) {
        void* p =
            ::mmap(nullptr, hog_step, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            ::pause();
            continue;
        }
        std::memset(p, 0xA5, hog_step);  // touched, so charged to the cgroup
    }
}

}  // namespace

auto parse_agent_command(std::string_view line) -> std::expected<AgentCommand, std::string> {
    if (line.ends_with('\r')) {
        line.remove_suffix(1);
    }
    if (line.size() > max_agent_line) {
        return std::unexpected("line too long");
    }
    if (!std::ranges::all_of(line, [](char c) { return c >= ' ' && c <= '~'; })) {
        return std::unexpected("not printable ASCII");
    }
    const auto w = words_of(line);
    if (w.empty()) {
        return std::unexpected("empty command");
    }
    if (w[0] == "roles") {
        if (w.size() != 1) {
            return std::unexpected("roles takes nothing");
        }
        return AgentRoles{};
    }
    if (w[0] == "kill") {
        if (w.size() != 3) {
            return std::unexpected("want kill SERVICE SIGNAL");
        }
        if (!valid_service(w[1])) {
            return std::unexpected("bad service name");
        }
        const auto sig = signal_named(w[2]);
        if (!sig) {
            return std::unexpected("SIGNAL is term, kill, segv or abrt");
        }
        return AgentKill{.service = std::string{w[1]}, .signal = *sig};
    }
    if (w[0] == "hog") {
        if (w.size() != 2) {
            return std::unexpected("want hog SERVICE");
        }
        if (!valid_service(w[1])) {
            return std::unexpected("bad service name");
        }
        return AgentHog{.service = std::string{w[1]}};
    }
    return std::unexpected("unknown command");
}

auto run_agent_command(const AgentCommand& command, const AgentPaths& paths) -> std::string {
    if (std::holds_alternative<AgentRoles>(command)) {
        auto text = read_text(paths.roles);
        if (!text) {
            return "error cannot read " + paths.roles.string();
        }
        std::ranges::replace(*text, '\n', ';');
        return "ok " + *text;
    }
    if (const auto* k = std::get_if<AgentKill>(&command)) {
        auto cgroup = cgroup_of(k->service, paths);
        if (!cgroup) {
            return "error " + cgroup.error();
        }
        const auto pids = pids_in(*cgroup);
        if (pids.empty()) {
            return "error " + k->service + " runs no process";
        }
        std::size_t sent = 0;
        for (const auto pid : pids) {
            if (::kill(pid, k->signal) == 0) {
                ++sent;
            }
        }
        return "ok signalled " + std::to_string(sent) + " of " + std::to_string(pids.size());
    }
    const auto& h = std::get<AgentHog>(command);
    auto cgroup = cgroup_of(h.service, paths);
    if (!cgroup) {
        return "error " + cgroup.error();
    }
    const pid_t pid = ::fork();
    if (pid < 0) {
        return std::string{"error fork: "} + std::strerror(errno);
    }
    if (pid == 0) {
        hog_forever(*cgroup);
    }
    return "ok hog " + std::to_string(pid);
}

}  // namespace ak::harbor
