// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 2 (Requirements 1 and 2):
// helm's checks of the BlueField card it runs on. The parsers over the
// card tools' output, the bluefield2 checks and host restriction through
// a scripted CommandRunner, harbor's file stand-ins, and the gate that
// decides whether helm serves the host and may run oar-blk.

#define BOOST_TEST_MODULE card_checks_test
#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "helm/card_checks.hpp"
#include "helm/host_power.hpp"
#include "proto/report.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using helm::CardCheckError;

namespace {

constexpr std::string_view device = "/dev/mst/mt41686_pciconf0";

constexpr std::string_view mlxconfig_dpu = R"(
Device #1:
----------

Device type:        BlueField2
Name:               MBF2M345A-HECO_Ax
Device:             /dev/mst/mt41686_pciconf0

Configurations:                                      Next Boot
        INTERNAL_CPU_MODEL                          EMBEDDED_CPU(1)
)";

constexpr std::string_view privhost_restricted = R"(Host configurations
-------------------
level                         : RESTRICTED

Port functions status:
-----------------------
disable_rshim                 : TRUE
disable_tracer                : TRUE
disable_port_owner            : TRUE
disable_counter_rd            : TRUE
)";

constexpr std::string_view privhost_default = R"(Host configurations
-------------------
level                         : PRIVILEGED

Port functions status:
-----------------------
disable_rshim                 : FALSE
disable_tracer                : FALSE
disable_port_owner            : FALSE
disable_counter_rd            : FALSE
)";

constexpr std::string_view flint_q = R"(Image type:            FS4
FW Version:            24.35.1012
FW Release Date:       28.10.2022
Product Version:       24.35.1012
Description:           UID                GuidsNumber
Base GUID:             b8cef60300a1b2c4        8
PSID:                  MT_0000000765
Security Attributes:   secure-fw
)";

constexpr std::string_view mlxvpd_out = R"(  VPD-KEYWORD    DESCRIPTION             VALUE
  -----------    -----------             -----
Read Only Section:

  PN             Part Number             MBF2M345A-HECOT
  EC             Revision                A5
  V2             N/A                     MBF2M345A-HECOT
  SN             Serial Number           MT2133X00001
  ID             Board Id                BlueField-2 DPU 25GbE Dual-Port SFP56
)";

constexpr std::string_view bfver_out = R"(
-bfb image version-
BlueField OS 4.2.0

-ATF version-
ATF: v2.2(release):4.2.0-21-g8b2e7b3

-UEFI version-
UEFI: 4.2.0-37-g1d2d5e1
)";

constexpr std::string_view arm_cpuinfo = R"(processor	: 0
BogoMIPS	: 400.00
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid
CPU implementer	: 0x41

processor	: 1
BogoMIPS	: 400.00
Features	: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid
CPU implementer	: 0x41
)";

auto join(const std::vector<std::string>& argv) -> std::string {
    std::string s;
    for (const auto& a : argv) {
        if (!s.empty()) {
            s += ' ';
        }
        s += a;
    }
    return s;
}

// Answers each command line from a script; anything unscripted fails as
// a missing tool would.
class ScriptedRunner final : public helm::CommandRunner {
public:
    auto on(std::string argv, std::string output, int exit_code = 0) -> ScriptedRunner& {
        _script[std::move(argv)] = {.exit_code = exit_code, .output = std::move(output)};
        return *this;
    }
    auto run(const std::vector<std::string>& argv,
             const std::vector<std::pair<std::string, std::string>>& /*env*/,
             std::chrono::milliseconds /*timeout*/)
        -> std::expected<helm::ToolResult, helm::PowerError> override {
        calls.push_back(join(argv));
        const auto it = _script.find(calls.back());
        if (it == _script.end()) {
            return std::unexpected(helm::PowerError::tool_failed);
        }
        return it->second;
    }
    std::vector<std::string> calls;

private:
    std::map<std::string, helm::ToolResult> _script;
};

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::string templ =
            (std::filesystem::temp_directory_path() / "card-checks-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(templ.data()) != nullptr);
        path = templ;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    [[nodiscard]] auto write(std::string_view name, std::string_view text) const
        -> std::filesystem::path {
        const auto p = path / name;
        std::ofstream{p, std::ios::binary} << text;
        return p;
    }
};

auto dev(std::string_view rest) -> std::string {
    return std::string{rest.substr(0, rest.find(' '))} + " -d " + std::string{device} +
           std::string{rest.substr(rest.find(' '))};
}

// A card that passes every check, scripted for the bluefield2 tools.
auto good_card(ScriptedRunner& r) -> void {
    r.on(dev("mlxconfig q INTERNAL_CPU_MODEL"), std::string{mlxconfig_dpu})
        .on(dev("flint q"), std::string{flint_q})
        .on("mlxvpd -d " + std::string{device}, std::string{mlxvpd_out})
        .on("bfver", std::string{bfver_out})
        .on(dev("mlxprivhost r --disable_rshim --disable_tracer --disable_counter_rd "
                "--disable_port_owner"),
            "")
        .on(dev("mlxprivhost q"), std::string{privhost_restricted});
}

auto facts(proto::CardMode mode, bool crypto) -> helm::CardFacts {
    return {.mode = mode,
            .crypto = crypto,
            .model = proto::identity_text("MBF2M345A-HECOT"),
            .psid = proto::identity_text("MT_0000000765"),
            .serial = proto::identity_text("MT2133X00001"),
            .nic_firmware = proto::identity_text("24.35.1012"),
            .atf = {},
            .uefi = {}};
}

auto gate(std::optional<helm::CardFacts> f, proto::HostRestriction r) -> helm::CardGate {
    return {.facts = std::move(f), .facts_error = std::nullopt, .restriction = r, .firmware = {}};
}

}  // namespace

BOOST_AUTO_TEST_SUITE(card_checks, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(cpuinfo_needs_aes_pmull_and_sha2_on_every_core) {
    BOOST_TEST(helm::has_arm_crypto(arm_cpuinfo));
    // One core without pmull: not every core has them.
    std::string one_short{arm_cpuinfo};
    one_short.replace(one_short.rfind("pmull"), 5, "xxxxx");
    BOOST_TEST(!helm::has_arm_crypto(one_short));
    // sha1 is not sha2, and an x86 cpuinfo has "flags", no Features.
    BOOST_TEST(!helm::has_arm_crypto("Features\t: fp asimd aes pmull sha1\n"));
    BOOST_TEST(!helm::has_arm_crypto("flags\t\t: fpu aes sha_ni pclmulqdq\n"));
    BOOST_TEST(!helm::has_arm_crypto(""));
}

BOOST_AUTO_TEST_CASE(the_cpu_model_gives_the_mode) {
    BOOST_TEST((helm::parse_cpu_model(mlxconfig_dpu) == proto::CardMode::dpu));
    BOOST_TEST((helm::parse_cpu_model("  INTERNAL_CPU_MODEL   SEPARATED_HOST(0)\n") ==
                proto::CardMode::nic));
    BOOST_TEST((helm::parse_cpu_model("Device type: BlueField2\n") ==
                std::unexpected(CardCheckError::bad_output)));
}

BOOST_AUTO_TEST_CASE(privhost_is_restricted_only_with_every_field) {
    BOOST_TEST((helm::parse_privhost(privhost_restricted) == proto::HostRestriction::restricted));
    BOOST_TEST((helm::parse_privhost(privhost_default) == proto::HostRestriction::unrestricted));
    // RESTRICTED with one port function still on is not restricted.
    std::string tracer_on{privhost_restricted};
    tracer_on.replace(tracer_on.find("TRUE", tracer_on.find("disable_tracer")), 4, "FALSE");
    BOOST_TEST((helm::parse_privhost(tracer_on) == proto::HostRestriction::unrestricted));
    // A field missing: what the card says cannot be told.
    std::string no_owner{privhost_restricted};
    no_owner.erase(no_owner.find("disable_port_owner"));
    BOOST_TEST((helm::parse_privhost(no_owner) == proto::HostRestriction::unknown));
    BOOST_TEST((helm::parse_privhost("") == proto::HostRestriction::unknown));
}

BOOST_AUTO_TEST_CASE(fields_are_read_from_flint_vpd_and_bfver) {
    BOOST_TEST(helm::colon_field(flint_q, "PSID").value_or("") == "MT_0000000765");
    BOOST_TEST(helm::colon_field(flint_q, "FW Version").value_or("") == "24.35.1012");
    BOOST_TEST(!helm::colon_field(flint_q, "Nothing").has_value());
    // The value keeps the colons after the first.
    BOOST_TEST(helm::colon_field(bfver_out, "ATF").value_or("") ==
               "v2.2(release):4.2.0-21-g8b2e7b3");
    BOOST_TEST(helm::vpd_field(mlxvpd_out, "PN").value_or("") == "MBF2M345A-HECOT");
    BOOST_TEST(helm::vpd_field(mlxvpd_out, "SN").value_or("") == "MT2133X00001");
    BOOST_TEST(!helm::vpd_field(mlxvpd_out, "VA").has_value());
}

BOOST_AUTO_TEST_CASE(bluefield2_checks_read_the_card_through_its_tools) {
    TempDir dir;
    ScriptedRunner runner;
    good_card(runner);
    helm::Bluefield2CardChecks checks{
        {.device = std::string{device}, .cpuinfo = dir.write("cpuinfo", arm_cpuinfo)}, runner};
    const auto f = checks.read();
    BOOST_REQUIRE(f.has_value());
    BOOST_TEST((f->mode == proto::CardMode::dpu));
    BOOST_TEST(f->crypto);
    BOOST_TEST(proto::identity_text_view(f->model) == "MBF2M345A-HECOT");
    BOOST_TEST(proto::identity_text_view(f->psid) == "MT_0000000765");
    BOOST_TEST(proto::identity_text_view(f->serial) == "MT2133X00001");
    BOOST_TEST(proto::identity_text_view(f->nic_firmware) == "24.35.1012");
    BOOST_TEST(proto::identity_text_view(f->atf) == "v2.2(release):4.2.0-21-g8b2e7b3");
    BOOST_TEST(proto::identity_text_view(f->uefi) == "4.2.0-37-g1d2d5e1");
    // No virtio-net controller scripted: guest NICs are VFs.
    BOOST_TEST(proto::identity_text_view(f->emulation).empty());
}

BOOST_AUTO_TEST_CASE(the_virtio_net_emulation_version_is_read_when_it_runs) {
    // dpu-profiles Requirement 6.5: the server says which guest NIC kind
    // it offers.
    BOOST_TEST(helm::parse_virtnet_version("{\n  \"controller\": \"1.6.18\",\n}\n") == "1.6.18");
    BOOST_TEST(helm::parse_virtnet_version("Version: 22.01.0-25 (port 1)\n") == "22.01.0");
    BOOST_TEST(helm::parse_virtnet_version("3 devices, version 1.10.\n") == "1.10");
    BOOST_TEST(helm::parse_virtnet_version("controller not running\n").empty());
    BOOST_TEST(helm::parse_virtnet_version("").empty());

    TempDir dir;
    ScriptedRunner runner;
    good_card(runner);
    runner.on("virtnet version", "{\n  \"controller\": \"1.6.18\"\n}\n");
    helm::Bluefield2CardChecks checks{
        {.device = std::string{device}, .cpuinfo = dir.write("cpuinfo", arm_cpuinfo)}, runner};
    const auto f = checks.read();
    BOOST_REQUIRE(f.has_value());
    BOOST_TEST(proto::identity_text_view(f->emulation) == "1.6.18");
    const auto card =
        gate(*f, proto::HostRestriction::restricted).identity(proto::CardUse::combined);
    BOOST_REQUIRE(card.has_value());
    BOOST_TEST((card->flags & proto::card_virtio_net) != 0);
    BOOST_TEST(proto::identity_text_view(card->emulation) == "1.6.18");

    // The controller stopped: the card still reads, without emulation.
    runner.on("virtnet version", "", 1);
    const auto stopped = checks.read();
    BOOST_REQUIRE(stopped.has_value());
    BOOST_TEST(proto::identity_text_view(stopped->emulation).empty());
}

BOOST_AUTO_TEST_CASE(bluefield2_checks_fail_on_what_they_cannot_read) {
    TempDir dir;
    const auto cpuinfo = dir.write("cpuinfo", arm_cpuinfo);
    {
        // No bfver: firmware versions stay empty, the card still reads.
        ScriptedRunner runner;
        good_card(runner);
        runner.on("bfver", "", 127);
        helm::Bluefield2CardChecks checks{{.device = std::string{device}, .cpuinfo = cpuinfo},
                                          runner};
        const auto f = checks.read();
        BOOST_REQUIRE(f.has_value());
        BOOST_TEST(proto::identity_text_view(f->atf).empty());
    }
    {
        ScriptedRunner runner;
        good_card(runner);
        runner.on(dev("mlxconfig q INTERNAL_CPU_MODEL"), "", 1);
        helm::Bluefield2CardChecks checks{{.device = std::string{device}, .cpuinfo = cpuinfo},
                                          runner};
        BOOST_TEST((checks.read() == std::unexpected(CardCheckError::tool_failed)));
    }
    {
        // A VPD without a serial: the card cannot be named.
        ScriptedRunner runner;
        good_card(runner);
        runner.on("mlxvpd -d " + std::string{device}, "  PN   Part Number   MBF2M345A-HECOT\n");
        helm::Bluefield2CardChecks checks{{.device = std::string{device}, .cpuinfo = cpuinfo},
                                          runner};
        BOOST_TEST((checks.read() == std::unexpected(CardCheckError::bad_output)));
    }
    {
        ScriptedRunner runner;
        good_card(runner);
        helm::Bluefield2CardChecks checks{
            {.device = std::string{device}, .cpuinfo = dir.path / "missing"}, runner};
        BOOST_TEST((checks.read() == std::unexpected(CardCheckError::unreadable)));
    }
}

BOOST_AUTO_TEST_CASE(mlx_restriction_applies_then_reads_back) {
    ScriptedRunner runner;
    good_card(runner);
    helm::MlxHostRestriction r{{.device = std::string{device}}, runner};
    BOOST_TEST(r.apply().has_value());
    BOOST_TEST((r.read_back() == proto::HostRestriction::restricted));
    BOOST_REQUIRE(runner.calls.size() == 2U);
    BOOST_TEST(runner.calls[0] == dev("mlxprivhost r --disable_rshim --disable_tracer "
                                      "--disable_counter_rd --disable_port_owner"));

    // The tool fails to run: unknown, never assumed restricted.
    ScriptedRunner broken;
    helm::MlxHostRestriction b{{.device = std::string{device}}, broken};
    BOOST_TEST((b.apply() == std::unexpected(CardCheckError::tool_failed)));
    BOOST_TEST((b.read_back() == proto::HostRestriction::unknown));
}

BOOST_AUTO_TEST_CASE(harbor_files_stand_in_for_the_card) {
    TempDir dir;
    const auto f = helm::parse_card_facts(R"(# harbor card
mode dpu
crypto yes
model MBF2M345A-HECOT
serial MT2133X00001
psid MT_0000000765
uefi 4.2.0 with spaces
emulation 1.6.18
future-key ignored
)");
    BOOST_REQUIRE(f.has_value());
    BOOST_TEST(proto::identity_text_view(f->emulation) == "1.6.18");
    BOOST_TEST((f->mode == proto::CardMode::dpu));
    BOOST_TEST(f->crypto);
    BOOST_TEST(proto::identity_text_view(f->uefi) == "4.2.0 with spaces");
    BOOST_TEST(
        (helm::parse_card_facts("crypto yes\n") == std::unexpected(CardCheckError::bad_output)));
    BOOST_TEST(
        (helm::parse_card_facts("mode embedded\n") == std::unexpected(CardCheckError::bad_output)));
    BOOST_TEST((helm::parse_card_facts("mode nic\ncrypto maybe\n") ==
                std::unexpected(CardCheckError::bad_output)));

    helm::FileCardChecks checks{dir.write("facts", "mode nic\ncrypto no\n")};
    BOOST_TEST((checks.read()->mode == proto::CardMode::nic));
    helm::FileCardChecks missing{dir.path / "none"};
    BOOST_TEST((missing.read() == std::unexpected(CardCheckError::unreadable)));

    helm::FileHostRestriction restricted{dir.write("r1", "restricted\n")};
    BOOST_TEST(restricted.apply().has_value());
    BOOST_TEST((restricted.read_back() == proto::HostRestriction::restricted));
    helm::FileHostRestriction open{dir.write("r2", "unrestricted")};
    BOOST_TEST((open.read_back() == proto::HostRestriction::unrestricted));
    helm::FileHostRestriction junk{dir.write("r3", "maybe\n")};
    BOOST_TEST((junk.read_back() == proto::HostRestriction::unknown));
    helm::FileHostRestriction gone{dir.path / "none"};
    BOOST_TEST((gone.read_back() == proto::HostRestriction::unknown));
}

BOOST_AUTO_TEST_CASE(the_gate_serves_only_a_restricted_dpu) {
    const auto good = gate(facts(proto::CardMode::dpu, true), proto::HostRestriction::restricted);
    BOOST_TEST(good.serve());
    BOOST_TEST(good.blk_allowed());
    BOOST_TEST(good.faults().empty());

    // No crypto: helm serves, oar-blk does not run.
    const auto weak = gate(facts(proto::CardMode::dpu, false), proto::HostRestriction::restricted);
    BOOST_TEST(weak.serve());
    BOOST_TEST(!weak.blk_allowed());
    BOOST_REQUIRE(weak.faults().size() == 1U);
    BOOST_TEST((weak.faults()[0].code == proto::FaultCode::card_no_crypto));
    BOOST_TEST(weak.faults()[0].slot == 0xFF);

    const auto nic = gate(facts(proto::CardMode::nic, true), proto::HostRestriction::restricted);
    BOOST_TEST(!nic.serve());
    BOOST_TEST(!nic.blk_allowed());
    BOOST_REQUIRE(nic.faults().size() == 1U);
    BOOST_TEST((nic.faults()[0].code == proto::FaultCode::card_mode));
    BOOST_TEST(nic.faults()[0].detail == static_cast<std::uint64_t>(proto::CardMode::nic));

    for (const auto r : {proto::HostRestriction::unrestricted, proto::HostRestriction::unknown}) {
        const auto open = gate(facts(proto::CardMode::dpu, true), r);
        BOOST_TEST(!open.serve());
        BOOST_REQUIRE(open.faults().size() == 1U);
        BOOST_TEST((open.faults()[0].code == proto::FaultCode::host_unrestricted));
        BOOST_TEST(open.faults()[0].detail == static_cast<std::uint64_t>(r));
    }

    // Unreadable: neither mode nor restriction can be trusted.
    const auto blind = gate(std::nullopt, proto::HostRestriction::unknown);
    BOOST_TEST(!blind.serve());
    BOOST_TEST(blind.faults().size() == 2U);
    BOOST_TEST(!blind.identity(proto::CardUse::combined).has_value());
}

BOOST_AUTO_TEST_CASE(the_gate_names_the_card_for_the_identity_report) {
    const auto g = gate(facts(proto::CardMode::dpu, true), proto::HostRestriction::restricted);
    const auto card = g.identity(proto::CardUse::control);
    BOOST_REQUIRE(card.has_value());
    BOOST_TEST((card->use == proto::CardUse::control));
    BOOST_TEST(!card->slot.has_value());
    BOOST_TEST(card->flags == proto::card_crypto);  // no emulation: VFs
    BOOST_TEST(proto::identity_text_view(card->emulation).empty());
    BOOST_TEST((card->restriction == proto::HostRestriction::restricted));
    BOOST_TEST(proto::identity_text_view(card->serial) == "MT2133X00001");

    // No serial (a harbor facts file without one): no entry.
    auto unnamed = facts(proto::CardMode::dpu, true);
    unnamed.serial = {};
    BOOST_TEST(!gate(unnamed, proto::HostRestriction::restricted)
                    .identity(proto::CardUse::combined)
                    .has_value());
}

BOOST_AUTO_TEST_CASE(run_card_gate_restricts_before_it_reads_the_card) {
    TempDir dir;
    ScriptedRunner runner;
    good_card(runner);
    helm::Bluefield2CardChecks checks{
        {.device = std::string{device}, .cpuinfo = dir.write("cpuinfo", arm_cpuinfo)}, runner};
    helm::MlxHostRestriction restriction{{.device = std::string{device}}, runner};
    const auto g = helm::run_card_gate(checks, restriction);
    BOOST_TEST(g.serve());
    BOOST_TEST(g.blk_allowed());
    BOOST_REQUIRE(runner.calls.size() >= 3U);
    BOOST_TEST(runner.calls[0].starts_with("mlxprivhost -d " + std::string{device} + " r"));
    BOOST_TEST(runner.calls[1] == dev("mlxprivhost q"));

    // apply fails but the read-back says restricted (already restricted
    // by an earlier boot): the read-back decides.
    ScriptedRunner again;
    good_card(again);
    again.on(dev("mlxprivhost r --disable_rshim --disable_tracer --disable_counter_rd "
                 "--disable_port_owner"),
             "", 1);
    helm::MlxHostRestriction r2{{.device = std::string{device}}, again};
    helm::Bluefield2CardChecks c2{{.device = std::string{device}, .cpuinfo = dir.path / "cpuinfo"},
                                  again};
    BOOST_TEST(helm::run_card_gate(c2, r2).serve());

    // An unreadable card keeps the error.
    helm::FileCardChecks missing{dir.path / "none"};
    helm::FileHostRestriction restricted{dir.write("r", "restricted\n")};
    const auto blind = helm::run_card_gate(missing, restricted);
    BOOST_TEST(!blind.serve());
    BOOST_TEST((blind.facts_error == CardCheckError::unreadable));
}

BOOST_AUTO_TEST_SUITE_END()
