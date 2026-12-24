// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 8: helm's card_status
// (Requirements 6.3-6.6) read from scratch copies of the files the card
// has (init's role status, cgroups, /proc, the eMMC's sysfs, thermal
// zones), and the card watchdog petted from a regular file.

#define BOOST_TEST_MODULE card_status_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "helm/card_status.hpp"
#include "test_support.hpp"

namespace fs = std::filesystem;
namespace helm = ak::helm;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using helm::CardStatusError;
using namespace std::chrono_literals;

namespace {

struct Scratch {
    fs::path dir;
    Scratch() {
        std::string tmpl = (fs::temp_directory_path() / "card_status_test.XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        dir = tmpl;
    }
    ~Scratch() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    Scratch(const Scratch&) = delete;
    auto operator=(const Scratch&) -> Scratch& = delete;
    [[nodiscard]] auto path(const fs::path& rel) const -> fs::path { return dir / rel; }
    auto write(const fs::path& rel, std::string_view text) const -> void {
        const auto p = dir / rel;
        fs::create_directories(p.parent_path());
        std::ofstream{p, std::ios::trunc} << text;
    }
};

auto slurp(const fs::path& p) -> std::string {
    std::ifstream in{p};
    std::ostringstream s;
    s << in.rdbuf();
    return s.str();
}

struct Reports final : helm::ReportSink {
    std::vector<proto::CardStatus> sent;
    auto report(proto::ReportBody body) -> void override {
        auto* status = std::get_if<proto::CardStatus>(&body);
        BOOST_REQUIRE(status != nullptr);
        BOOST_TEST(proto::detail::check_body(*status).has_value());
        sent.push_back(std::move(*status));
    }
};

auto stat(std::uint64_t busy0, std::uint64_t idle0, std::uint64_t busy1, std::uint64_t idle1)
    -> std::string {
    return "cpu  9 9 9 9 9 9 9 9 0 0\n"
           "cpu0 " +
           std::to_string(busy0) + " 0 0 " + std::to_string(idle0) + " 0 0 0 0 0 0\n" + "cpu1 " +
           std::to_string(busy1) + " 0 0 " + std::to_string(idle1) + " 0 0 0 0 0 0\n" +
           "intr 1 2 3\nctxt 5\n";
}

// A card: helm and oar-net running, slot B with A to fall back to.
struct Card {
    Scratch s;
    helm::CardStatusConfig::Clock::time_point t{};
    std::optional<helm::CardSlotStatus> slots{
        helm::CardSlotStatus{.running = proto::CardSlot::b, .fallback = proto::CardSlot::a}};
    Reports reports;
    std::optional<helm::CardStatusReporter> reporter;

    Card() {
        s.write("run/roles", "role helm helm 0\nrole oar-net oar-net 1\nrole other x 9\n");
        s.write("cg/helm/memory.current", "314572800\n");
        s.write("cg/helm/memory.max", "max\n");
        s.write("cg/oar-net/memory.current", "3221225472\n");
        s.write("cg/oar-net/memory.max", "4294967296\n");
        s.write("cg/system/memory.current", "1048576\n");
        s.write("cg/system/memory.max", "max\n");
        s.write("proc/uptime", "86400.52 600000.10\n");
        s.write("proc/stat", stat(100, 900, 500, 500));
        s.write("emmc/life_time", "0x02 0x01\n");
        s.write("emmc/pre_eol_info", "0x01\n");
        s.write("thermal/0/temp", "71500\n");
        s.write("thermal/1/temp", "80250\n");
        reporter.emplace(
            helm::CardStatusConfig{
                .proc = s.dir / "proc",
                .cgroup_root = s.dir / "cg",
                .init_status = s.dir / "run/roles",
                .emmc_device = s.dir / "emmc",
                .sensors = {{.sensor = proto::CardSensor::soc, .temp = s.dir / "thermal/0/temp"},
                            {.sensor = proto::CardSensor::nic, .temp = s.dir / "thermal/1/temp"}},
                .capacity = {.guest_nics = 16, .volumes = 32, .packets_per_s = 0, .iops = 0},
                .interval = 60s,
                .check = 5s,
                .slots = [this] { return slots; },
                .clock = [this] { return t; }},
            reports);
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(parsers, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(init_role_status_round_trips_and_is_strict) {
    const std::vector<helm::InitRoleStatus> roles{
        {.name = "helm", .cgroup = "helm", .restarts = 0},
        {.name = "oar-net", .cgroup = "n", .restarts = 7}};
    const auto text = helm::encode_init_status(roles);
    BOOST_TEST(text == "role helm helm 0\nrole oar-net n 7\n");
    BOOST_TEST((helm::parse_init_status(text).value() == roles));
    BOOST_TEST(helm::parse_init_status("").value().empty());
    BOOST_TEST((helm::parse_init_status("role helm helm 0").error() == CardStatusError::bad_line));
    BOOST_TEST(
        (helm::parse_init_status("role helm helm 0 x\n").error() == CardStatusError::bad_line));
    BOOST_TEST((helm::parse_init_status("svc helm helm 0\n").error() == CardStatusError::bad_line));
    BOOST_TEST(
        (helm::parse_init_status("role  helm helm 0\n").error() == CardStatusError::bad_line));
    BOOST_TEST(
        (helm::parse_init_status("role helm helm 01\n").error() == CardStatusError::bad_line));
    BOOST_TEST((helm::parse_init_status("role Helm h 0\n").error() == CardStatusError::bad_name));
    BOOST_TEST((helm::parse_init_status("role helm h -1\n").error() == CardStatusError::bad_count));
    BOOST_TEST((helm::parse_init_status("role helm h 4294967296\n").error() ==
                CardStatusError::bad_count));
    BOOST_TEST((helm::parse_init_status("role a h 0\nrole a h 1\n").error() ==
                CardStatusError::duplicate));
    std::string many;
    for (int i = 0; i <= 32; ++i) {
        many += "role r" + std::to_string(i) + " c 0\n";
    }
    BOOST_TEST((helm::parse_init_status(many).error() == CardStatusError::too_many));
    BOOST_TEST(
        (helm::parse_init_status(std::string(helm::max_init_status_size + 1, '\n')).error() ==
         CardStatusError::too_large));
}

BOOST_AUTO_TEST_CASE(sysfs_and_proc_values) {
    BOOST_TEST(
        ((helm::parse_emmc_life("0x02 0x0b\n") == std::pair<std::uint8_t, std::uint8_t>{2, 11})));
    BOOST_TEST(!helm::parse_emmc_life("0x00 0x01\n"));  // 0: not defined by the eMMC
    BOOST_TEST(!helm::parse_emmc_life("0x0c 0x01\n"));
    BOOST_TEST(!helm::parse_emmc_life("2 1\n"));
    BOOST_TEST((helm::parse_emmc_pre_eol("0x03\n") == std::optional<std::uint8_t>{3}));
    BOOST_TEST(!helm::parse_emmc_pre_eol("0x04\n"));
    BOOST_TEST((helm::parse_millidegrees("71580\n") == std::optional<std::int16_t>{715}));
    BOOST_TEST((helm::parse_millidegrees("-5000\n") == std::optional<std::int16_t>{-50}));
    BOOST_TEST(!helm::parse_millidegrees("4000000\n"));
    BOOST_TEST(!helm::parse_millidegrees("hot\n"));
    BOOST_TEST(
        (helm::parse_uptime("86400.52 600000.10\n") == std::optional<std::uint64_t>{86'400}));
    BOOST_TEST((helm::card_role_for("oar-blk") == std::optional{proto::CardRole::oar_blk}));
    BOOST_TEST((helm::card_role_for("virtio-net") ==
                std::optional{proto::CardRole::virtio_net_controller}));
    BOOST_TEST(!helm::card_role_for("restrict"));
}

BOOST_AUTO_TEST_CASE(per_core_load) {
    const auto before = helm::parse_proc_stat(stat(100, 900, 500, 500)).value();
    BOOST_TEST_REQUIRE(before.size() == 2U);
    BOOST_TEST(before[0].busy == 100U);
    BOOST_TEST(before[0].total == 1000U);
    const auto after = helm::parse_proc_stat(stat(150, 950, 600, 500)).value();
    BOOST_TEST((helm::core_loads(before, after) == (std::vector<std::uint16_t>{500, 1000})));
    BOOST_TEST((helm::core_loads({}, before) == (std::vector<std::uint16_t>{100, 500})));
    BOOST_TEST((helm::core_loads(after, before) == (std::vector<std::uint16_t>{0, 0})));
    BOOST_TEST(!helm::parse_proc_stat("cpu  1 2 3 4 5 6 7 8\n"));             // no cores
    BOOST_TEST(!helm::parse_proc_stat("cpu1 1 2 3 4 5 6 7 8\n"));             // core 0 missing
    BOOST_TEST(!helm::parse_proc_stat("cpu0 1 2 3 4 5 6 x 8\n"));             // not a number
    BOOST_TEST(helm::parse_proc_stat("cpu0 1 2 3 4 5 6 7 8\n").has_value());  // old kernels
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(reporter, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(the_first_poll_reports_the_whole_card) {
    Card c;
    c.reporter->poll();
    BOOST_TEST_REQUIRE(c.reports.sent.size() == 1U);
    const auto& s = c.reports.sent.front();
    BOOST_TEST((s.running_slot == proto::CardSlot::b));
    BOOST_TEST((s.fallback_slot == proto::CardSlot::a));
    BOOST_TEST(s.emmc_life_a == 2U);
    BOOST_TEST(s.emmc_life_b == 1U);
    BOOST_TEST(s.emmc_pre_eol == 1U);
    BOOST_TEST(s.uptime_s == 86'400U);
    BOOST_TEST(s.capacity.guest_nics == 16U);
    BOOST_TEST_REQUIRE(s.roles.size() == 3U);  // helm, oar-net, system; "other" is no role
    BOOST_TEST((s.roles[0] == proto::CardRoleStatus{.role = proto::CardRole::helm,
                                                    .restarts = 0,
                                                    .memory_bytes = 300ULL << 20,
                                                    .memory_limit = 0}));
    BOOST_TEST(s.roles[1].restarts == 1U);
    BOOST_TEST(s.roles[1].memory_limit == 4ULL << 30);
    BOOST_TEST((s.roles[2].role == proto::CardRole::system));
    BOOST_TEST_REQUIRE(s.temperatures.size() == 2U);
    BOOST_TEST(s.temperatures[0].decidegrees == 715);
    BOOST_TEST(s.temperatures[1].decidegrees == 802);
    BOOST_TEST((s.core_loads == (std::vector<std::uint16_t>{100, 500})));
}

BOOST_AUTO_TEST_CASE(quiet_cards_report_once_a_minute_and_changes_at_once) {
    Card c;
    c.reporter->poll();
    c.t += 30s;
    c.s.write("proc/stat", stat(150, 950, 600, 500));
    c.reporter->poll();
    BOOST_TEST(c.reports.sent.size() == 1U);  // temperatures and load alone wait
    c.t += 30s;
    c.reporter->poll();
    BOOST_TEST_REQUIRE(c.reports.sent.size() == 2U);
    // Load is over the time since the last report.
    BOOST_TEST((c.reports.sent[1].core_loads == (std::vector<std::uint16_t>{500, 1000})));

    // oar-net dies and is restarted: reported at the next check.
    c.s.write("run/roles", "role helm helm 0\nrole oar-net oar-net 2\n");
    c.t += 1s;
    c.reporter->poll();
    BOOST_TEST(c.reports.sent.size() == 2U);  // checks are 5 s apart
    c.t += 4s;
    c.reporter->poll();
    BOOST_TEST_REQUIRE(c.reports.sent.size() == 3U);
    BOOST_TEST(c.reports.sent[2].roles[1].restarts == 2U);
    BOOST_TEST(c.reporter->stats().on_change == 1U);

    // A slot change and eMMC wear count the same way.
    c.slots->fallback.reset();
    c.t += 5s;
    c.reporter->poll();
    BOOST_TEST_REQUIRE(c.reports.sent.size() == 4U);
    BOOST_TEST(!c.reports.sent[3].fallback_slot.has_value());
    c.s.write("emmc/life_time", "0x03 0x01\n");
    c.t += 5s;
    c.reporter->poll();
    BOOST_TEST_REQUIRE(c.reports.sent.size() == 5U);
    BOOST_TEST(c.reports.sent[4].emmc_life_a == 3U);
}

BOOST_AUTO_TEST_CASE(missing_pieces_are_reported_as_unread_not_guessed) {
    Card c;
    fs::remove(c.s.dir / "emmc/life_time");
    fs::remove(c.s.dir / "thermal/1/temp");
    c.s.write("run/roles", "garbage\n");
    c.s.write("proc/stat", "nothing\n");
    c.reporter->poll();
    BOOST_TEST_REQUIRE(c.reports.sent.size() == 1U);
    const auto& s = c.reports.sent.front();
    BOOST_TEST(s.emmc_life_a == 0U);
    BOOST_TEST(s.temperatures.size() == 1U);
    BOOST_TEST(s.roles.size() == 1U);  // only the system cgroup
    BOOST_TEST((s.core_loads == (std::vector<std::uint16_t>{0})));
    BOOST_TEST(c.reporter->stats().status_unread == 1U);
    BOOST_TEST(c.reporter->stats().sensors_unread == 1U);
    BOOST_TEST(c.reporter->stats().loads_unread == 1U);

    // Without the slots there is nothing to report.
    Card d;
    d.slots.reset();
    d.reporter->poll();
    BOOST_TEST(d.reports.sent.empty());
    BOOST_TEST(d.reporter->stats().slots_unread == 1U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(watchdog, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(petted_at_most_every_interval) {
    Scratch s;
    s.write("watchdog", "");
    const auto dev = s.path("watchdog");
    auto w = helm::CardWatchdog::open(dev, 30s, 5s).value();
    const helm::CardWatchdog::Clock::time_point t0{};
    BOOST_TEST(w.pet(t0));
    BOOST_TEST(w.pet(t0 + 4s));
    BOOST_TEST(w.pet(t0 + 5s));
    BOOST_TEST(w.pets() == 2U);
    auto moved = std::move(w);
    BOOST_TEST(moved.pet(t0 + 11s));
    BOOST_TEST(slurp(dev) == "kkk");  // never the magic close 'V'
    BOOST_TEST(!helm::CardWatchdog::open(s.dir / "none").has_value());
}

BOOST_AUTO_TEST_SUITE_END()
