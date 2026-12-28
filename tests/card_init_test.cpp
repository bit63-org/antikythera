// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 5: the card image's init
// (card/init_config.hpp, card/supervisor.hpp, ak-card-init) and its
// packer (ak-card-pack). The configuration's rules, the cgroup writes
// against a scratch directory, the restart back-off, and both programs
// run for real: init with --no-mount --once over a scratch cgroup root,
// the packer over scratch parts.
//
// Arguments after "--": --init PATH --pack PATH.

#define BOOST_TEST_MODULE card_init_test
#include <boost/test/unit_test.hpp>

#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "card/init_config.hpp"
#include "card/net_setup.hpp"
#include "card/partitions.hpp"
#include "card/supervisor.hpp"
#include "proto/card_image.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace card = ak::card;
using ak::test::unit_timeout_seconds;
using card::InitConfigError;
using std::chrono::milliseconds;

namespace {

auto arg(std::string_view name) -> std::string {
    const auto& suite = boost::unit_test::framework::master_test_suite();
    for (int i = 1; i + 1 < suite.argc; ++i) {
        if (suite.argv[i] == name) {
            return suite.argv[i + 1];
        }
    }
    return {};
}

auto error_of(std::string_view text) -> card::InitConfigProblem {
    auto c = card::parse_init_config(text);
    BOOST_REQUIRE(!c);
    return c.error();
}

struct Scratch {
    fs::path dir;
    Scratch() {
        std::string tmpl = (fs::temp_directory_path() / "card_init_test.XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        dir = tmpl;
    }
    ~Scratch() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    Scratch(const Scratch&) = delete;
    auto operator=(const Scratch&) -> Scratch& = delete;
    [[nodiscard]] auto write(const std::string& name, std::string_view text,
                             fs::perms mode = fs::perms::owner_read | fs::perms::owner_write) const
        -> fs::path {
        const auto p = dir / name;
        std::ofstream{p} << text;
        fs::permissions(p, mode);
        return p;
    }
};

auto slurp(const fs::path& p) -> std::string {
    std::ifstream in{p};
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

auto run(const std::vector<std::string>& argv) -> int {
    const pid_t pid = ::fork();
    if (pid == 0) {
        std::vector<char*> args;
        for (const auto& a : argv) {
            args.push_back(const_cast<char*>(a.c_str()));
        }
        args.push_back(nullptr);
        ::execv(args[0], args.data());
        ::_exit(127);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

constexpr std::string_view card_conf = R"(# the card's budget (design "Sharing the card")
cgroup system cpus=0-1 memory-min=2G pids=4096
cgroup oar-net cpus=2-5 memory-max=1G weight=50
cgroup oar-blk	cpus=6-7 mems=0
oneshot restrict system /usr/sbin/ak-card-restrict --apply
service helm system /usr/bin/ak-helm --config /etc/ak/helm.conf
service oar-net oar-net /usr/bin/ak-oar-net
)";

}  // namespace

BOOST_AUTO_TEST_SUITE(config, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_card_layout_parses) {
    const auto c = card::parse_init_config(card_conf).value();
    BOOST_TEST_REQUIRE(c.cgroups.size() == 3U);
    BOOST_TEST(c.cgroups[0].name == "system");
    BOOST_TEST(c.cgroups[0].cpus == "0-1");
    BOOST_TEST(*c.cgroups[0].memory_min == (std::uint64_t{2} << 30));
    BOOST_TEST(!c.cgroups[0].memory_max);
    BOOST_TEST(*c.cgroups[0].pids_max == 4096U);
    BOOST_TEST(c.cgroups[1].cpus == "2-5");
    BOOST_TEST(*c.cgroups[1].memory_max == (std::uint64_t{1} << 30));
    BOOST_TEST(*c.cgroups[1].cpu_weight == 50U);
    BOOST_TEST(!c.cgroups[0].cpu_weight);
    BOOST_TEST(c.cgroups[2].mems == "0");
    BOOST_TEST_REQUIRE(c.programs.size() == 3U);
    BOOST_TEST((c.programs[0].kind == card::RunKind::oneshot));
    BOOST_TEST(c.programs[0].argv.size() == 2U);
    BOOST_TEST(c.programs[1].name == "helm");
    BOOST_TEST(c.programs[1].argv[2] == "/etc/ak/helm.conf");
    BOOST_TEST(c.programs[2].cgroup == "oar-net");
}

BOOST_AUTO_TEST_CASE(cpu_lists_are_made_canonical) {
    const auto c = card::parse_init_config("cgroup a cpus=0,1,2,3,6\n").value();
    BOOST_TEST(c.cgroups[0].cpus == "0-3,6");
    BOOST_TEST((error_of("cgroup a cpus=3,0\n").error == InitConfigError::bad_cpus));
}

BOOST_AUTO_TEST_CASE(sizes) {
    BOOST_TEST(*card::parse_size("4096") == 4096U);
    BOOST_TEST(*card::parse_size("3K") == 3072U);
    BOOST_TEST(*card::parse_size("512M") == (std::uint64_t{512} << 20));
    for (const auto* bad : {"", "0", "G", "1T", "-1", "+1", "1.5G", "17179869184G", "1 G"}) {
        BOOST_TEST(!card::parse_size(bad), bad);
    }
}

BOOST_AUTO_TEST_CASE(every_rule_names_its_line) {
    struct Case {
        std::string_view text;
        std::size_t line;
        InitConfigError error;
    };
    const Case cases[] = {
        {"cgroup a\nmount /x\n", 2, InitConfigError::unknown_directive},
        {"cgroup\n", 1, InitConfigError::missing_field},
        {"cgroup a\nservice x a\n", 2, InitConfigError::missing_field},
        {"cgroup A\n", 1, InitConfigError::bad_name},
        {"cgroup a\ncgroup a\n", 2, InitConfigError::duplicate_name},
        {"cgroup a\nservice x a /p\nservice x a /q\n", 3, InitConfigError::duplicate_name},
        {"service x a /p\n", 1, InitConfigError::unknown_cgroup},
        {"cgroup a\nservice x a bin/p\n", 2, InitConfigError::bad_path},
        {"cgroup a\nservice x a /usr/../p\n", 2, InitConfigError::bad_path},
        {"cgroup a\nservice x a /usr//p\n", 2, InitConfigError::bad_path},
        {"cgroup a cpus\n", 1, InitConfigError::bad_option},
        {"cgroup a nice=10\n", 1, InitConfigError::bad_option},
        {"cgroup a weight=0\n", 1, InitConfigError::bad_count},
        {"cgroup a weight=10001\n", 1, InitConfigError::bad_count},
        {"cgroup a weight=1 weight=2\n", 1, InitConfigError::bad_option},
        {"cgroup a cpus=0 cpus=1\n", 1, InitConfigError::bad_option},
        {"cgroup a cpus=1-0\n", 1, InitConfigError::bad_cpus},
        {"cgroup a cpus=\n", 1, InitConfigError::bad_cpus},
        {"cgroup a memory-min=0\n", 1, InitConfigError::bad_size},
        {"cgroup a memory-max=1X\n", 1, InitConfigError::bad_size},
        {"cgroup a memory=1G\n", 1, InitConfigError::bad_option},
        {"cgroup a pids=0\n", 1, InitConfigError::bad_count},
        {"cgroup a pids=4194305\n", 1, InitConfigError::bad_count},
        {"cgroup a\nconsole s a /bin/sh\nconsole t a /bin/sh\n", 3,
         InitConfigError::second_console},
    };
    for (const auto& c : cases) {
        const auto p = error_of(c.text);
        BOOST_TEST(p.line == c.line, c.text);
        BOOST_TEST((p.error == c.error), c.text);
        BOOST_TEST(!card::to_string(p.error).empty());
    }
}

BOOST_AUTO_TEST_CASE(limits) {
    std::string many;
    for (std::size_t i = 0; i <= card::max_init_cgroups; ++i) {
        many += "cgroup c" + std::to_string(i) + "\n";
    }
    BOOST_TEST((error_of(many).error == InitConfigError::too_many));
    BOOST_TEST((error_of(std::string(card::max_init_config_size + 1, '#')).error ==
                InitConfigError::too_large));
    BOOST_TEST((error_of("cgroup " + std::string(card::max_init_name + 1, 'a')).error ==
                InitConfigError::bad_name));
}

// Task 9: what each card of the placement starts.
BOOST_AUTO_TEST_CASE(roles_pick_the_services_of_a_part) {
    const auto c = card::parse_init_config(
                       "cgroup a\noneshot restrict a /bin/r\nservice helm a /bin/h\n"
                       "service oar-net a /bin/n\nroles control helm\nroles data oar-net\n")
                       .value();
    BOOST_TEST_REQUIRE(c.roles.size() == 2U);
    const auto& restrict = c.programs[0];
    const auto& helm = c.programs[1];
    const auto& net = c.programs[2];
    BOOST_TEST(card::starts_in(c, "control", helm));
    BOOST_TEST(!card::starts_in(c, "control", net));
    BOOST_TEST(!card::starts_in(c, "data", helm));
    BOOST_TEST(card::starts_in(c, "data", net));
    BOOST_TEST(card::starts_in(c, "data", restrict));  // oneshots always run
    BOOST_TEST(card::starts_in(c, "combined", helm));  // no line: everything
    BOOST_TEST(card::starts_in(c, "combined", net));
    const auto err = [](std::string_view text) {
        return card::parse_init_config(text).error().error;
    };
    BOOST_TEST((err("cgroup a\nservice h a /h\nroles split h\n") == InitConfigError::unknown_part));
    BOOST_TEST((err("cgroup a\nservice h a /h\nroles data h\nroles data h\n") ==
                InitConfigError::unknown_part));
    BOOST_TEST((err("cgroup a\nroles data h\nservice h a /h\n") ==
                InitConfigError::unknown_program));  // declared below
    BOOST_TEST(
        (err("cgroup a\noneshot h a /h\nroles data h\n") == InitConfigError::unknown_program));
    BOOST_TEST(
        (err("cgroup a\nservice h a /h\nroles data h h\n") == InitConfigError::duplicate_name));
    BOOST_TEST((err("cgroup a\nservice h a /h\nroles\n") == InitConfigError::missing_field));
    // A part may start no service at all.
    const auto none = card::parse_init_config("cgroup a\nservice h a /h\nroles data\n").value();
    BOOST_TEST(!card::starts_in(none, "data", none.programs[0]));
}

// The links and the out-of-band address, set before anything starts.
BOOST_AUTO_TEST_CASE(links_and_addresses_parse) {
    const auto c = card::parse_init_config(
        "link 52:54:BF:00:00:01 oob0\nlink 52:54:bf:00:00:10 pf0hpf\n"
        "address oob0 10.0.2.15/24 via 10.0.2.2\naddress eth3 192.168.1.4/32\n");
    BOOST_REQUIRE(c.has_value());
    BOOST_REQUIRE(c->links.size() == 2U);
    BOOST_TEST((c->links[0].mac == std::array<std::uint8_t, 6>{0x52, 0x54, 0xbf, 0, 0, 1}));
    BOOST_TEST(c->links[1].name == "pf0hpf");
    BOOST_REQUIRE(c->addresses.size() == 2U);
    BOOST_TEST(c->addresses[0].interface == "oob0");
    BOOST_TEST((c->addresses[0].address == std::array<std::uint8_t, 4>{10, 0, 2, 15}));
    BOOST_TEST(c->addresses[0].prefix == 24U);
    BOOST_TEST((*c->addresses[0].gateway == std::array<std::uint8_t, 4>{10, 0, 2, 2}));
    BOOST_TEST(!c->addresses[1].gateway.has_value());

    for (const auto* bad :
         {"link 52:54:bf:00:00 oob0\n", "link 52:54:bf:00:00:0g oob0\n",
          "link 52:54:bf:00:00:01 Oob0\n", "link 52:54:bf:00:00:01 sixteen-chars-xx\n",
          "link 52:54:bf:00:00:01 a\nlink 52:54:bf:00:00:01 b\n",
          "link 52:54:bf:00:00:01 a\nlink 52:54:bf:00:00:02 a\n", "address a 10.0.2.15\n",
          "address a 10.0.2.15/0\n", "address a 10.0.2.15/33\n", "address a 10.0.2/24\n",
          "address a 10.0.2.256/24\n", "address a 10.0.02.1/24\n",
          "address a 10.0.2.1/24\naddress a 10.0.2.2/24\n", "address a 10.0.2.1/24 to 10.0.2.2\n",
          "address a 10.0.2.1/24 via 10.0.2.2\naddress b 10.0.3.1/24 via 10.0.3.2\n"}) {
        BOOST_TEST((error_of(bad).error == InitConfigError::bad_address), bad);
    }
    BOOST_TEST((error_of("link 52:54:bf:00:00:01\n").error == InitConfigError::missing_field));
    BOOST_TEST((error_of("address a 10.0.2.1/24 via\n").error == InitConfigError::missing_field));
}

// A kvm helm guest's disk and control port are hot-plugged at promotion.
BOOST_AUTO_TEST_CASE(hotplug_wait_names_the_partition_it_waits_for) {
    BOOST_TEST(!card::parse_init_config("cgroup a\n")->hotplug_partition.has_value());
    const auto c = card::parse_init_config("hotplug-wait ak-helm-state\n");
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->hotplug_partition.value() == "ak-helm-state");
    BOOST_TEST((error_of("hotplug-wait\n").error == InitConfigError::missing_field));
    BOOST_TEST((error_of("hotplug-wait a b\n").error == InitConfigError::missing_field));
    BOOST_TEST((error_of("hotplug-wait Ak-State\n").error == InitConfigError::bad_name));
    BOOST_TEST(
        (error_of("hotplug-wait a\nhotplug-wait b\n").error == InitConfigError::duplicate_name));
}

BOOST_AUTO_TEST_CASE(missing_links_counts_the_macs_not_yet_there) {
    const auto sysfs = fs::temp_directory_path() / ("ak-card-net-" + std::to_string(::getpid()));
    fs::remove_all(sysfs);
    const auto c =
        card::parse_init_config("link 52:54:00:4b:00:03 ctl0\nlink 52:54:00:4b:00:04 ctl1\n")
            .value();
    BOOST_TEST(card::missing_links(c, sysfs) == 2U);  // no class/net at all
    fs::create_directories(sysfs / "class/net/eth0");
    std::ofstream{sysfs / "class/net/eth0/address"} << "52:54:00:4b:00:03\n";
    BOOST_TEST(card::missing_links(c, sysfs) == 1U);
    fs::create_directories(sysfs / "class/net/eth1");
    std::ofstream{sysfs / "class/net/eth1/address"} << "52:54:00:4b:00:04\n";
    BOOST_TEST(card::missing_links(c, sysfs) == 0U);
    fs::remove_all(sysfs);
}

BOOST_AUTO_TEST_CASE(comments_blank_lines_and_crlf) {
    const auto c = card::parse_init_config("\n  # x\r\ncgroup a # trailing\r\n\t\n").value();
    BOOST_TEST(c.cgroups.size() == 1U);
    BOOST_TEST(c.programs.empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(partitions, *boost::unit_test::timeout(unit_timeout_seconds))

// The card has no udev: init links the partitions by GPT name itself.
BOOST_AUTO_TEST_CASE(partitions_are_linked_by_name) {
    Scratch s;
    auto add = [&](const std::string& dev, std::string_view uevent) {
        fs::create_directories(s.dir / "sys" / dev);
        std::ofstream{s.dir / "sys" / dev / "uevent"} << uevent;
    };
    add("vda", "DEVNAME=vda\nDEVTYPE=disk\n");
    add("vda4", "MAJOR=253\nDEVNAME=vda4\nDEVTYPE=partition\nPARTNAME=ak-store\n");
    add("vda5", "DEVNAME=vda5\nPARTNAME=ak-state\n");
    add("vdb1", "DEVNAME=vdb1\nPARTNAME=../evil\n");
    add("sda1", "DEVNAME=sda1\nPARTNAME=ak-cache\n");
    add("sdb1", "DEVNAME=sdb1\nPARTNAME=ak-cache\n");
    const auto parts = card::list_partitions(s.dir / "sys");
    BOOST_TEST(parts.size() == 4U);  // not the disk, not the unsafe name

    const auto dev = s.dir / "dev";
    const auto problems = card::link_partitions(parts, dev);
    BOOST_REQUIRE(problems.size() == 2U);  // ak-cache twice
    BOOST_TEST(problems[0].find("ak-cache is on two devices") != std::string::npos);
    const auto by = dev / "disk" / "by-partlabel";
    BOOST_TEST(fs::read_symlink(by / "ak-store") == fs::path{"../../vda4"});
    BOOST_TEST(!fs::exists(fs::symlink_status(by / "ak-cache")));
    // Again: the links are already right, and a wrong one is replaced.
    fs::remove(by / "ak-state");
    fs::create_symlink("../../sda1", by / "ak-state");
    BOOST_TEST(card::link_partitions(parts, dev).size() == 2U);
    BOOST_TEST(fs::read_symlink(by / "ak-state") == fs::path{"../../vda5"});

    BOOST_TEST(card::find_partition(parts, "ak-state", "/dev").value() == fs::path{"/dev/vda5"});
    BOOST_TEST(!card::find_partition(parts, "ak-cache", "/dev").has_value());
    BOOST_TEST(!card::find_partition(parts, "ak-esp", "/dev").has_value());
    BOOST_TEST(card::mount_state({}, s.dir / "state", dev).value().find("not on exactly one") !=
               std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(supervisor, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(budgets_are_written_to_the_cgroup_files) {
    Scratch s;
    const auto c = card::parse_init_config(card_conf).value();
    BOOST_TEST_REQUIRE(card::apply_budgets(s.dir, c).has_value());
    BOOST_TEST(slurp(s.dir / "cgroup.subtree_control") == card::card_controllers);
    BOOST_TEST(slurp(s.dir / "system" / "cpuset.cpus") == "0-1");
    BOOST_TEST(slurp(s.dir / "system" / "memory.min") == "2147483648");
    BOOST_TEST(!fs::exists(s.dir / "system" / "memory.max"));
    BOOST_TEST(slurp(s.dir / "oar-net" / "memory.max") == "1073741824");
    // Over its limit a role dies whole, and only it (Requirement 6.3).
    BOOST_TEST(slurp(s.dir / "oar-net" / "memory.oom.group") == "1");
    BOOST_TEST(!fs::exists(s.dir / "system" / "memory.oom.group"));
    BOOST_TEST(slurp(s.dir / "oar-net" / "cpu.weight") == "50");
    BOOST_TEST(!fs::exists(s.dir / "system" / "cpu.weight"));
    BOOST_TEST(slurp(s.dir / "system" / "pids.max") == "4096");
    BOOST_TEST(!fs::exists(s.dir / "system" / "cpuset.mems"));
    BOOST_TEST(slurp(s.dir / "oar-blk" / "cpuset.mems") == "0");
    BOOST_TEST(card::procs_file(s.dir, c.programs[1]) == s.dir / "system" / "cgroup.procs");
}

BOOST_AUTO_TEST_CASE(a_failed_write_is_reported) {
    const auto c = card::parse_init_config(card_conf).value();
    const auto r = card::apply_budgets("/nonexistent/card_init_test", c);
    BOOST_TEST_REQUIRE(!r);
    BOOST_TEST(r.error().find("cgroup.subtree_control") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(restart_back_off) {
    const card::Backoff b;
    BOOST_TEST(card::next_restart_delay(b, milliseconds{0}, milliseconds{5}).count() == 1000);
    BOOST_TEST(card::next_restart_delay(b, milliseconds{1000}, milliseconds{5}).count() == 2000);
    BOOST_TEST(card::next_restart_delay(b, milliseconds{16'000}, milliseconds{5}).count() ==
               30'000);
    BOOST_TEST(card::next_restart_delay(b, milliseconds{30'000}, milliseconds{5}).count() ==
               30'000);
    BOOST_TEST(card::next_restart_delay(b, milliseconds{30'000}, milliseconds{60'000}).count() ==
               1000);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(programs, *boost::unit_test::timeout(unit_timeout_seconds))

// init with --no-mount --once over a scratch cgroup root: the oneshot
// runs before the services, every program joins its cgroup, and a
// failing service makes the status 1.
BOOST_AUTO_TEST_CASE(init_runs_oneshots_then_services_in_their_cgroups) {
    const auto init = arg("--init");
    BOOST_TEST_REQUIRE(!init.empty());
    Scratch s;
    const auto exec = fs::perms::owner_all;
    const auto out = s.dir / "order";
    const auto first =
        s.write("first.sh", "#!/bin/sh\necho oneshot >>" + out.string() + "\n", exec);
    const auto second = s.write(
        "second.sh",
        "#!/bin/sh\ngrep -q oneshot " + out.string() + " && echo service >>" + out.string() + "\n",
        exec);
    const auto failing = s.write("fail.sh", "#!/bin/sh\nexit 3\n", exec);
    const auto cg = s.dir / "cg";
    fs::create_directory(cg);
    const auto good =
        s.write("good.conf", "cgroup system cpus=0\ncgroup roles\noneshot restrict system " +
                                 first.string() + "\nservice helm roles " + second.string() + "\n");
    const auto status = s.dir / "run" / "roles";
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", good.string(), "--cgroup-root",
                    cg.string(), "--status", status.string()}) == 0);
    // The role status helm reads: services only, none restarted.
    BOOST_TEST(slurp(status) == "role helm roles 0\n");
    BOOST_TEST(slurp(out) == "oneshot\nservice\n");
    BOOST_TEST(slurp(cg / "system" / "cpuset.cpus") == "0");
    // Each child wrote "0" (itself) to its cgroup.procs before exec.
    BOOST_TEST(slurp(cg / "system" / "cgroup.procs") == "0");
    BOOST_TEST(slurp(cg / "roles" / "cgroup.procs") == "0");

    const auto bad =
        s.write("bad.conf", "cgroup roles\nservice x roles " + failing.string() + "\n");
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", bad.string(), "--cgroup-root",
                    cg.string(), "--status", status.string()}) == 1);
    const auto broken = s.write("broken.conf", "cgroup roles\nservice x roles relative\n");
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", broken.string(), "--cgroup-root",
                    cg.string(), "--status", status.string()}) == 1);
}

// host-model-profiles task 8: an ak-provisioning partition of zeros is a
// card without a profile, and init runs as before; a profile in a build
// with no image keys compiled in (this test build) stops init before
// anything starts.
BOOST_AUTO_TEST_CASE(init_reads_the_cards_model_profile_partition) {
    const auto init = arg("--init");
    BOOST_TEST_REQUIRE(!init.empty());
    Scratch s;
    const auto out = s.dir / "ran";
    const auto svc =
        s.write("svc.sh", "#!/bin/sh\necho ran >>" + out.string() + "\n", fs::perms::owner_all);
    const auto conf =
        s.write("init.conf", "cgroup roles\nservice helm roles " + svc.string() + "\n");
    const auto cg = s.dir / "cg";
    fs::create_directory(cg);
    const auto empty = s.write("empty.raw", std::string(4096, '\0'));
    const auto status = s.dir / "run" / "model-profile";
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", conf.string(), "--cgroup-root",
                    cg.string(), "--status", (s.dir / "roles").string(), "--provisioning",
                    empty.string(), "--profile-status", status.string()}) == 0);
    BOOST_TEST(slurp(out) == "ran\n");
    BOOST_TEST(!fs::exists(status));

    std::string junk(4096, '\0');
    junk.replace(0, 4, "AKMP");
    const auto profile = s.write("profile.raw", junk);
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", conf.string(), "--cgroup-root",
                    cg.string(), "--status", (s.dir / "roles").string(), "--provisioning",
                    profile.string(), "--profile-status", status.string()}) == 1);
    BOOST_TEST(slurp(out) == "ran\n");  // nothing started the second time
}

// A data card's init starts only the data roles, and says so in the role
// status helm's counterpart never reads (there is no helm on it).
BOOST_AUTO_TEST_CASE(a_data_card_starts_only_its_roles) {
    const auto init = arg("--init");
    BOOST_TEST_REQUIRE(!init.empty());
    Scratch s;
    const auto exec = fs::perms::owner_all;
    const auto out = s.dir / "ran";
    const auto helm = s.write("helm.sh", "#!/bin/sh\necho helm >>" + out.string() + "\n", exec);
    const auto net = s.write("net.sh", "#!/bin/sh\necho oar-net >>" + out.string() + "\n", exec);
    const auto cg = s.dir / "cg";
    fs::create_directory(cg);
    const auto conf =
        s.write("c.conf", "cgroup a\nservice helm a " + helm.string() + "\nservice oar-net a " +
                              net.string() + "\nroles control helm\nroles data oar-net\n");
    const auto status = s.dir / "roles";
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", conf.string(), "--cgroup-root",
                    cg.string(), "--status", status.string(), "--placement", "data"}) == 0);
    BOOST_TEST(slurp(out) == "oar-net\n");
    BOOST_TEST(slurp(status) == "role oar-net a 0\n");
    // Without --placement: the part helm set in AkPlacement...
    const auto efi = s.dir / "efivars";
    fs::create_directory(efi);
    (void)s.write("efivars/AkPlacement-3c5e1a7d-8b42-4f6e-a1d9-5b0c7e2f9a14",
                  std::string{"\x07\0\0\0control", 11});
    fs::remove(out);
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", conf.string(), "--cgroup-root",
                    cg.string(), "--status", status.string(), "--efivars", efi.string()}) == 0);
    BOOST_TEST(slurp(out) == "helm\n");
    // ...and without one, combined: everything.
    fs::remove(efi / "AkPlacement-3c5e1a7d-8b42-4f6e-a1d9-5b0c7e2f9a14");
    fs::remove(out);
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", conf.string(), "--cgroup-root",
                    cg.string(), "--status", status.string(), "--efivars", efi.string()}) == 0);
    BOOST_TEST(slurp(out).size() == std::string{"helm\noar-net\n"}.size());
    BOOST_TEST(run({init, "--no-mount", "--once", "--config", conf.string(), "--cgroup-root",
                    cg.string(), "--placement", "split"}) == 1);
}

// Without --once a service that exits is restarted after the back-off,
// alone, and the role status counts it (Requirements 6.3, 6.5).
BOOST_AUTO_TEST_CASE(init_restarts_a_dead_service_and_counts_it) {
    const auto init = arg("--init");
    BOOST_TEST_REQUIRE(!init.empty());
    Scratch s;
    const auto exec = fs::perms::owner_all;
    const auto runs = s.dir / "runs";
    const auto dies = s.write("dies.sh", "#!/bin/sh\necho x >>" + runs.string() + "\n", exec);
    const auto stays = s.write("stays.sh", "#!/bin/sh\nexec sleep 5\n", exec);
    const auto cg = s.dir / "cg";
    fs::create_directory(cg);
    const auto conf = s.write("c.conf", "cgroup a\ncgroup b\nservice oar-net a " + dies.string() +
                                            "\nservice helm b " + stays.string() + "\n");
    const auto status = s.dir / "roles";
    const std::vector<std::string> argv{init,          "--no-mount",    "--config",
                                        conf.string(), "--cgroup-root", cg.string(),
                                        "--status",    status.string()};
    const pid_t pid = ::fork();
    if (pid == 0) {
        std::vector<char*> args;
        for (const auto& a : argv) {
            args.push_back(const_cast<char*>(a.c_str()));
        }
        args.push_back(nullptr);
        ::setpgid(0, 0);  // so the kill below takes init's children too
        ::execv(args[0], args.data());
        ::_exit(127);
    }
    // First start, then restarts after 1 s and 2 s more.
    std::this_thread::sleep_for(std::chrono::milliseconds{3500});
    ::kill(-pid, SIGKILL);
    int st = 0;
    ::waitpid(pid, &st, 0);
    BOOST_TEST(slurp(runs) == "x\nx\nx\n");
    BOOST_TEST(slurp(status) == "role oar-net a 2\nrole helm b 0\n");
}

BOOST_AUTO_TEST_CASE(pack_writes_an_image_that_splits_back) {
    const auto pack = arg("--pack");
    BOOST_TEST_REQUIRE(!pack.empty());
    Scratch s;
    const auto a = s.write("a.efi", "AAA");
    const auto b = s.write("b.efi", "BBBBB");
    const auto root = s.write("root.img", std::string(2 * 4096, 'r'));
    const auto out = s.dir / "card.img";
    const std::string hash(64, 'a');
    BOOST_TEST(
        run({pack, "--uki-a", a.string(), "--uki-b", b.string(), "--root", root.string(),
             "--hash-offset", "4096", "--root-hash", hash, "--debug", "--out", out.string()}) == 0);
    const auto text = slurp(out);
    const std::span bytes{reinterpret_cast<const std::byte*>(text.data()), text.size()};
    const auto img = ak::proto::decode_card_image(bytes).value();
    BOOST_TEST(img.header.debug());
    BOOST_TEST(img.uki_a.size() == 3U);
    BOOST_TEST(img.uki_b.size() == 5U);
    BOOST_TEST((img.header.root_hash[0] == std::byte{0xAA}));
    // A hash tree offset off a block boundary is refused, and nothing is
    // left at --out.
    const auto out2 = s.dir / "bad.img";
    BOOST_TEST(run({pack, "--uki-a", a.string(), "--uki-b", b.string(), "--root", root.string(),
                    "--hash-offset", "100", "--root-hash", hash, "--out", out2.string()}) == 1);
    BOOST_TEST(!fs::exists(out2));
    BOOST_TEST(run({pack, "--uki-a", a.string(), "--uki-b", b.string(), "--root", root.string(),
                    "--hash-offset", "4096", "--root-hash", "XY", "--out", out2.string()}) == 1);
}

BOOST_AUTO_TEST_SUITE_END()
