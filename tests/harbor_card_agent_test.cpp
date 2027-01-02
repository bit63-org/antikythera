// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE harbor_card_agent
#include <boost/test/unit_test.hpp>

#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <variant>
#include <vector>

#include "harbor/card_agent.hpp"

namespace harbor = ak::harbor;

namespace {

constexpr unsigned timeout_seconds = 30;

auto error_of(std::string_view line) -> std::string {
    auto c = harbor::parse_agent_command(line);
    BOOST_REQUIRE_MESSAGE(!c.has_value(), std::string{line} + " parsed");
    return c.error();
}

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::string tmpl = (std::filesystem::temp_directory_path() / "ak-agent-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() { std::filesystem::remove_all(path); }
};

// A card's role status file and cgroup tree in a temporary directory.
struct Card {
    TempDir dir;
    harbor::AgentPaths paths{.roles = dir.path / "roles", .cgroup_root = dir.path / "cg"};

    Card() {
        std::filesystem::create_directories(paths.cgroup_root / "oar-net");
        std::filesystem::create_directories(paths.cgroup_root / "helm");
        std::ofstream{paths.roles} << "role helm helm 0\nrole oar-net oar-net 2\n";
        std::ofstream{paths.cgroup_root / "helm" / "cgroup.procs"};
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(card_agent, *boost::unit_test::timeout(timeout_seconds))

BOOST_AUTO_TEST_CASE(commands_parse) {
    auto k = harbor::parse_agent_command("kill oar-net segv\r");
    BOOST_REQUIRE(k.has_value());
    BOOST_TEST(std::get<harbor::AgentKill>(*k).service == "oar-net");
    BOOST_TEST(std::get<harbor::AgentKill>(*k).signal == SIGSEGV);
    auto h = harbor::parse_agent_command("hog oar-blk");
    BOOST_REQUIRE(h.has_value());
    BOOST_TEST(std::get<harbor::AgentHog>(*h).service == "oar-blk");
    BOOST_TEST(std::holds_alternative<harbor::AgentRoles>(*harbor::parse_agent_command("roles")));
    auto l = harbor::parse_agent_command("load oar-blk 120");
    BOOST_REQUIRE(l.has_value());
    BOOST_TEST(std::get<harbor::AgentLoad>(*l).cgroup == "oar-blk");
    BOOST_TEST(std::get<harbor::AgentLoad>(*l).seconds == 120U);
}

BOOST_AUTO_TEST_CASE(proc_names_only_its_counters) {
    const auto c = harbor::parse_agent_command("proc net-dev");
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(std::get<harbor::AgentProc>(*c).file == "net/dev");
    BOOST_TEST(std::get<harbor::AgentProc>(*harbor::parse_agent_command("proc softnet")).file ==
               "net/softnet_stat");
    BOOST_TEST(!harbor::parse_agent_command("proc self/mem").has_value());
    BOOST_TEST(!harbor::parse_agent_command("proc ../etc/shadow").has_value());
    BOOST_TEST(!harbor::parse_agent_command("proc").has_value());
}

BOOST_AUTO_TEST_CASE(proc_answers_on_one_line) {
    Card card;
    card.paths.proc_root = card.dir.path / "proc";
    std::filesystem::create_directories(card.paths.proc_root / "net");
    std::ofstream{card.paths.proc_root / "net" / "dev"}
        << "Inter-|   Receive\n  pf0hpf:    1234      5    0\n";
    const auto answer =
        harbor::run_agent_command(*harbor::parse_agent_command("proc net-dev"), card.paths);
    BOOST_TEST(answer == "ok Inter-| Receive;pf0hpf: 1234 5 0;");
    BOOST_TEST(harbor::run_agent_command(*harbor::parse_agent_command("proc softirqs"), card.paths)
                   .starts_with("error cannot read "));
}

BOOST_AUTO_TEST_CASE(cpu_lists_parse) {
    BOOST_TEST((*harbor::parse_cpu_list("2-5\n") == std::vector<unsigned>{2, 3, 4, 5}));
    BOOST_TEST((*harbor::parse_cpu_list("0,3-4,7") == std::vector<unsigned>{0, 3, 4, 7}));
    BOOST_TEST((*harbor::parse_cpu_list("6") == std::vector<unsigned>{6}));
    for (const auto* bad : {"", "\n", "5-2", "1,,2", "a", "1-", "-1", "1024", "0-99999"}) {
        BOOST_TEST(!harbor::parse_cpu_list(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_CASE(mistakes_are_named) {
    BOOST_TEST(error_of("") == "empty command");
    BOOST_TEST(error_of("reboot") == "unknown command");
    BOOST_TEST(error_of("kill helm") == "want kill SERVICE SIGNAL");
    BOOST_TEST(error_of("kill helm hup") == "SIGNAL is term, kill, segv or abrt");
    BOOST_TEST(error_of("kill ../etc kill") == "bad service name");
    BOOST_TEST(error_of("hog Helm") == "bad service name");
    BOOST_TEST(error_of("roles now") == "roles takes nothing");
    BOOST_TEST(error_of("load oar-net") == "want load CGROUP SECONDS");
    BOOST_TEST(error_of("load .. 10") == "bad cgroup name");
    BOOST_TEST(error_of("load oar-net 0") == "SECONDS is 1 to 3600");
    BOOST_TEST(error_of("load oar-net 3601") == "SECONDS is 1 to 3600");
    BOOST_TEST(error_of("load oar-net 5s") == "SECONDS is 1 to 3600");
    BOOST_TEST(error_of("kill helm\tkill") == "not printable ASCII");
    BOOST_TEST(error_of(std::string(200, 'a')) == "line too long");
}

BOOST_AUTO_TEST_CASE(kill_signals_the_services_processes) {
    Card card;
    const pid_t child = ::fork();
    BOOST_REQUIRE(child >= 0);
    if (child == 0) {
        ::pause();
        std::_Exit(0);
    }
    std::ofstream{card.paths.cgroup_root / "oar-net" / "cgroup.procs"} << child << '\n';
    const auto reply = harbor::run_agent_command(
        harbor::AgentKill{.service = "oar-net", .signal = SIGKILL}, card.paths);
    BOOST_TEST(reply == "ok signalled 1 of 1");
    int status = 0;
    BOOST_REQUIRE(::waitpid(child, &status, 0) == child);
    BOOST_TEST(WIFSIGNALED(status));
    BOOST_TEST(WTERMSIG(status) == SIGKILL);
}

BOOST_AUTO_TEST_CASE(unknown_and_idle_services_are_errors) {
    Card card;
    BOOST_TEST(harbor::run_agent_command(harbor::AgentKill{.service = "oar-blk", .signal = SIGTERM},
                                         card.paths) == "error no service oar-blk");
    BOOST_TEST(harbor::run_agent_command(harbor::AgentKill{.service = "helm", .signal = SIGTERM},
                                         card.paths) == "error helm runs no process");
    BOOST_TEST(harbor::run_agent_command(harbor::AgentRoles{}, card.paths) ==
               "ok role helm helm 0;role oar-net oar-net 2;");
}

BOOST_AUTO_TEST_CASE(a_hog_joins_the_services_cgroup) {
    Card card;
    // A plain directory stands in for the cgroup: the hog writes its pid
    // to cgroup.procs and takes memory until killed.
    const auto reply =
        harbor::run_agent_command(harbor::AgentHog{.service = "oar-net"}, card.paths);
    BOOST_REQUIRE(reply.starts_with("ok hog "));
    const pid_t pid = std::stoi(reply.substr(7));
    const auto procs = card.paths.cgroup_root / "oar-net" / "cgroup.procs";
    std::string text;
    for (int i = 0; i < 100 && text.empty(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
        std::ifstream in{procs};
        std::getline(in, text);
    }
    BOOST_TEST(text == std::to_string(pid));
    BOOST_REQUIRE(::kill(pid, SIGKILL) == 0);
    int status = 0;
    BOOST_REQUIRE(::waitpid(pid, &status, 0) == pid);
}

BOOST_AUTO_TEST_CASE(load_spins_in_the_cgroup_until_its_time_is_up) {
    Card card;
    BOOST_TEST(harbor::run_agent_command(harbor::AgentLoad{.cgroup = "oar-blk", .seconds = 1},
                                         card.paths) == "error no cgroup oar-blk");
    // One CPU, so one spinner, which writes its pid where the kernel's
    // cgroup.procs would be and ends at its alarm.
    std::ofstream{card.paths.cgroup_root / "oar-net" / "cpuset.cpus.effective"} << "0\n";
    const auto reply =
        harbor::run_agent_command(harbor::AgentLoad{.cgroup = "oar-net", .seconds = 1}, card.paths);
    BOOST_TEST(reply == "ok load 1 of 1 cpus for 1 s");
    int status = 0;
    const pid_t pid = ::waitpid(-1, &status, 0);
    BOOST_REQUIRE(pid > 0);
    BOOST_TEST(WIFSIGNALED(status));
    BOOST_TEST(WTERMSIG(status) == SIGALRM);
    std::ifstream in{card.paths.cgroup_root / "oar-net" / "cgroup.procs"};
    std::string text;
    std::getline(in, text);
    BOOST_TEST(text == std::to_string(pid));
}

BOOST_AUTO_TEST_SUITE_END()
