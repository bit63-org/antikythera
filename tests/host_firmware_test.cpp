// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/bluefield2-control-card/ task 3 (Requirement 3.2): the host
// firmware policy. The host_firmware_apply record and the
// host_firmware_policy report, the Redfish Bios reads and staged writes,
// the R640 policy, and the card gate's use of it.

#define BOOST_TEST_MODULE host_firmware_test
#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/card_checks.hpp"
#include "helm/host_firmware_policy.hpp"
#include "helm/host_power.hpp"
#include "helm/redfish.hpp"
#include "proto/host_lifecycle.hpp"
#include "proto/link.hpp"
#include "proto/report.hpp"
#include "test_support.hpp"

namespace helm = ak::helm;
namespace proto = ak::proto;
using ak::test::unit_timeout_seconds;
using proto::DecodeError;

namespace {

constexpr std::uint64_t server = 7;

auto apply_order() -> proto::HostFirmwareApply {
    proto::HostFirmwareApply a{.key_id = 1,
                               .server_id = server,
                               .seq = 9,
                               .model = proto::HostFirmwareModel::r640,
                               .signature = {}};
    a.signature.fill(std::byte{0x5A});
    return a;
}

auto names(std::initializer_list<std::string_view> list) -> std::vector<proto::IdentityText> {
    std::vector<proto::IdentityText> out;
    for (const auto n : list) {
        out.push_back(proto::identity_text(n));
    }
    return out;
}

auto report_error(const proto::HostFirmwareReport& f) -> DecodeError {
    auto e = proto::encode_report({.server_id = server, .report_seq = 1, .body = f});
    BOOST_REQUIRE(!e.has_value());
    return e.error();
}

const helm::HostFirmwareConfig r640_config{.model = proto::HostFirmwareModel::r640,
                                           .http_interface = "NIC.Slot.3-1-1",
                                           .boot_entry = "NIC.HttpDevice.1-1"};

// A BIOS that matches the R640 policy.
auto good_bios() -> helm::RedfishBios {
    helm::RedfishBios b;
    b.attributes = {{"AcPwrRcvry", "On"},
                    {"AcPwrRcvryDelay", "User"},
                    {"AcPwrRcvryUserDelay", "60"},
                    {"BootMode", "Uefi"},
                    {"BootSeqRetry", "Enabled"},
                    {"HttpDev1EnDis", "Enabled"},
                    {"HttpDev1Interface", "NIC.Slot.3-1-1"},
                    {"PxeDev1EnDis", "Disabled"},
                    {"PxeDev2EnDis", "Disabled"},
                    {"PxeDev3EnDis", "Disabled"},
                    {"PxeDev4EnDis", "Disabled"},
                    {"SecureBoot", "Enabled"},
                    {"SecureBootPolicy", "Custom"},
                    {"SetupPassword", ""},
                    {"UefiBootSeq", "NIC.HttpDevice.1-1"},
                    {"UsbPorts", "OnlyBackPortsOn"}};
    return b;
}

struct FakeBios final : helm::HostBios {
    std::optional<helm::RedfishBios> bios;  // nullopt: the BMC does not answer
    std::vector<std::vector<helm::BiosSetting>> staged;
    bool stage_fails{false};
    auto read_bios() -> std::expected<helm::RedfishBios, helm::PowerError> override {
        if (!bios) {
            return std::unexpected(helm::PowerError::unreachable);
        }
        return *bios;
    }
    auto stage_bios(std::span<const helm::BiosSetting> s)
        -> std::expected<void, helm::PowerError> override {
        if (stage_fails) {
            return std::unexpected(helm::PowerError::refused);
        }
        staged.emplace_back(s.begin(), s.end());
        return {};
    }
    auto power_on_reason() -> helm::PowerOnReason override { return helm::PowerOnReason::unknown; }
};

// Answers each request with the next scripted reply and records it.
struct ScriptedBmc final : helm::HttpsTransport {
    std::deque<std::string> replies;
    std::vector<std::string>* seen;
    explicit ScriptedBmc(std::vector<std::string>& log) : seen{&log} {}
    auto exchange(std::string_view request)
        -> std::expected<std::vector<std::byte>, helm::PowerError> override {
        seen->emplace_back(request);
        if (replies.empty()) {
            return std::unexpected(helm::PowerError::unreachable);
        }
        const auto r = std::move(replies.front());
        replies.pop_front();
        const auto b = std::as_bytes(std::span{r.data(), r.size()});
        return std::vector<std::byte>{b.begin(), b.end()};
    }
};

auto ok_json(std::string_view body) -> std::string {
    return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
           std::to_string(body.size()) + "\r\n\r\n" + std::string{body};
}

auto first_line(const std::string& request) -> std::string {
    return request.substr(0, request.find("\r\n"));
}

auto body_of(const std::string& request) -> std::string {
    return request.substr(request.find("\r\n\r\n") + 4);
}

constexpr std::string_view system_with_bios =
    R"({"PowerState":"On","Bios":{"@odata.id":"/redfish/v1/Systems/System.Embedded.1/Bios"}})";
constexpr std::string_view bios_json =
    R"({"@odata.id":"/redfish/v1/Systems/System.Embedded.1/Bios","Attributes":{"BootMode":"Uefi","AcPwrRcvryUserDelay":60,"SetupPassword":null,"MemTest":false},"@Redfish.Settings":{"SettingsObject":{"@odata.id":"/redfish/v1/Systems/System.Embedded.1/Bios/Settings"}}})";

}  // namespace

BOOST_AUTO_TEST_SUITE(apply_record, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(numbers_are_pinned) {
    BOOST_TEST(static_cast<int>(proto::RecordType::host_firmware_apply) == 28);
    BOOST_TEST(static_cast<int>(proto::ReportKind::host_firmware_policy) == 42);
    BOOST_TEST(static_cast<int>(proto::FaultCode::host_firmware_policy) == 11);
    BOOST_TEST(proto::detail::known(proto::RecordType::host_firmware_apply));
    BOOST_TEST(!proto::detail::known(static_cast<proto::RecordType>(29)));
    BOOST_TEST(proto::host_firmware_apply_size == 0x60U);
    BOOST_TEST(proto::host_firmware_apply_magic == 0x4648'4B41U);
}

BOOST_AUTO_TEST_CASE(round_trips_and_is_pinned) {
    const auto a = apply_order();
    auto bytes = proto::encode_host_firmware_apply(a);
    BOOST_REQUIRE(bytes.has_value());
    BOOST_REQUIRE(bytes->size() == proto::host_firmware_apply_size);
    BOOST_TEST(std::to_integer<int>((*bytes)[0]) == 'A');
    BOOST_TEST(std::to_integer<int>((*bytes)[3]) == 'F');
    BOOST_TEST(std::to_integer<int>((*bytes)[0x18]) == 1);     // model
    BOOST_TEST(std::to_integer<int>((*bytes)[0x20]) == 0x5A);  // signature
    BOOST_TEST((proto::decode_host_firmware_apply(*bytes) == a));
    BOOST_TEST(proto::host_lifecycle_signed_bytes(*bytes).size() == 0x20U);
    // Not a host_power or decommission frame.
    BOOST_TEST(!proto::decode_host_power(*bytes).has_value());
    BOOST_TEST(!proto::decode_decommission(*bytes).has_value());
}

BOOST_AUTO_TEST_CASE(decode_is_strict_and_encode_refuses_the_same) {
    const auto good = *proto::encode_host_firmware_apply(apply_order());
    const auto err = [](std::vector<std::byte> b) {
        auto d = proto::decode_host_firmware_apply(b);
        BOOST_REQUIRE(!d.has_value());
        return d.error();
    };
    auto b = good;
    b[0x18] = std::byte{2};
    BOOST_TEST((err(b) == DecodeError::unknown_value));
    b = good;
    b[0x1F] = std::byte{1};
    BOOST_TEST((err(b) == DecodeError::reserved_not_zero));
    b = good;
    b[0] = std::byte{'X'};
    BOOST_TEST((err(b) == DecodeError::bad_magic));
    b = good;
    b.pop_back();
    BOOST_TEST((err(b) == DecodeError::truncated));
    b = good;
    b.push_back(std::byte{0});
    BOOST_TEST((err(b) == DecodeError::trailing_bytes));

    auto a = apply_order();
    a.seq = 0;
    BOOST_TEST(!proto::encode_host_firmware_apply(a).has_value());
    a = apply_order();
    a.server_id = 0;
    BOOST_TEST(!proto::encode_host_firmware_apply(a).has_value());
    a = apply_order();
    a.model = static_cast<proto::HostFirmwareModel>(9);
    BOOST_TEST(!proto::encode_host_firmware_apply(a).has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(policy_report, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(round_trips) {
    for (const auto& f : {proto::HostFirmwareReport{.model = proto::HostFirmwareModel::r640,
                                                    .state = proto::HostFirmwareState::matches,
                                                    .names = {}},
                          proto::HostFirmwareReport{.model = proto::HostFirmwareModel::r640,
                                                    .state = proto::HostFirmwareState::differs,
                                                    .names = names({"BootMode", "UsbPorts"})},
                          proto::HostFirmwareReport{.model = proto::HostFirmwareModel::r640,
                                                    .state = proto::HostFirmwareState::staged,
                                                    .names = names({"SecureBoot"})}}) {
        const proto::Report r{.server_id = server, .report_seq = 3, .body = f};
        auto bytes = proto::encode_report(r);
        BOOST_REQUIRE(bytes.has_value());
        BOOST_TEST(bytes->size() == proto::report_header_size + 8 + (32 * f.names.size()));
        BOOST_TEST((proto::report_kind(f) == proto::ReportKind::host_firmware_policy));
        auto back = proto::decode_report(*bytes);
        BOOST_REQUIRE(back.has_value());
        BOOST_TEST((*back == r));
    }
}

BOOST_AUTO_TEST_CASE(refuses_broken_reports) {
    using enum proto::HostFirmwareState;
    const auto r = [](proto::HostFirmwareState s, std::vector<proto::IdentityText> n) {
        return proto::HostFirmwareReport{
            .model = proto::HostFirmwareModel::r640, .state = s, .names = std::move(n)};
    };
    BOOST_TEST((report_error(r(differs, {})) == DecodeError::bad_id));
    BOOST_TEST((report_error(r(staged, {})) == DecodeError::bad_id));
    BOOST_TEST((report_error(r(matches, names({"BootMode"}))) == DecodeError::bad_id));
    BOOST_TEST((report_error(r(unreadable, names({"BootMode"}))) == DecodeError::bad_id));
    BOOST_TEST(
        (report_error(r(differs, names({"UsbPorts", "BootMode"}))) == DecodeError::not_ascending));
    BOOST_TEST(
        (report_error(r(differs, names({"BootMode", "BootMode"}))) == DecodeError::not_ascending));
    BOOST_TEST((report_error(r(differs, {proto::IdentityText{}})) == DecodeError::bad_text));
    BOOST_TEST((report_error(r(static_cast<proto::HostFirmwareState>(5), {})) ==
                DecodeError::unknown_value));
    std::vector<proto::IdentityText> many;
    for (std::size_t i = 0; i <= proto::max_firmware_attributes; ++i) {
        many.push_back(proto::identity_text("A" + std::to_string(100 + i)));
    }
    BOOST_TEST((report_error(r(differs, many)) == DecodeError::too_many_entries));
}

BOOST_AUTO_TEST_CASE(decode_is_strict) {
    const proto::Report good{
        .server_id = server,
        .report_seq = 1,
        .body = proto::HostFirmwareReport{.model = proto::HostFirmwareModel::r640,
                                          .state = proto::HostFirmwareState::differs,
                                          .names = names({"BootMode"})}};
    const auto bytes = *proto::encode_report(good);
    const auto body = proto::report_header_size;
    const auto err = [](std::vector<std::byte> b) {
        auto d = proto::decode_report(b);
        BOOST_REQUIRE(!d.has_value());
        return d.error();
    };
    auto b = bytes;
    b[body + 3] = std::byte{1};
    BOOST_TEST((err(b) == DecodeError::reserved_not_zero));
    b = bytes;
    b[body + 2] = std::byte{2};  // count says two, one is there
    BOOST_TEST((err(b) == DecodeError::truncated));
    b = bytes;
    b.push_back(std::byte{0});
    BOOST_TEST((err(b) == DecodeError::trailing_bytes));
    b = bytes;
    b[body + 8 + 1] = std::byte{0x07};  // a control byte in the name
    BOOST_TEST((err(b) == DecodeError::bad_text));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(redfish_bios, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(parses_attributes_and_the_settings_object) {
    const auto b = helm::parse_bios(bios_json);
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST(b->attributes.at("BootMode") == "Uefi");
    BOOST_TEST(b->attributes.at("AcPwrRcvryUserDelay") == "60");
    BOOST_TEST(b->attributes.at("SetupPassword").empty());
    BOOST_TEST(b->attributes.at("MemTest") == "false");
    BOOST_TEST(b->settings.value_or("") == "/redfish/v1/Systems/System.Embedded.1/Bios/Settings");

    BOOST_TEST(
        (helm::parse_bios(R"({"Attributes":{"A":[1]}})").error() == helm::RedfishError::bad_value));
    BOOST_TEST((helm::parse_bios(R"({"Attributes":{"bad name":"x"}})").error() ==
                helm::RedfishError::bad_value));
    BOOST_TEST((helm::parse_bios(R"({"Attrs":{}})").error() == helm::RedfishError::missing_field));
    BOOST_TEST(
        (helm::parse_bios(
             R"({"Attributes":{},"@Redfish.Settings":{"SettingsObject":{"@odata.id":"/x y"}}})")
             .error() == helm::RedfishError::bad_value));
}

BOOST_AUTO_TEST_CASE(settings_body_stages_on_reset) {
    const std::vector<helm::BiosSetting> s{
        {.name = "BootMode", .value = "Uefi", .number = false},
        {.name = "AcPwrRcvryUserDelay", .value = "90", .number = true},
        {.name = "Note", .value = R"(a"b\c)", .number = false}};
    const auto body = helm::bios_settings_body(s);
    BOOST_TEST(
        body ==
        R"({"@Redfish.SettingsApplyTime":{"ApplyTime":"OnReset"},"Attributes":{"BootMode":"Uefi","AcPwrRcvryUserDelay":90,"Note":"a\"b\\c"}})");
    const auto doc = helm::parse_json(body);
    BOOST_REQUIRE(doc.has_value());
    BOOST_TEST(doc->find("Attributes")->string_at("Note").value_or("") == R"(a"b\c)");

    BOOST_TEST(helm::bios_settings_body(
                   std::vector<helm::BiosSetting>{{.name = "A", .value = "9x", .number = true}})
                   .empty());
    BOOST_TEST(helm::bios_settings_body(
                   std::vector<helm::BiosSetting>{{.name = "A\"", .value = "x", .number = false}})
                   .empty());
    BOOST_TEST(helm::bios_settings_body(std::vector<helm::BiosSetting>{
                                            {.name = "A", .value = "line\nbreak", .number = false}})
                   .empty());
}

BOOST_AUTO_TEST_CASE(redfish_power_reads_and_stages_the_bios) {
    std::vector<std::string> seen;
    auto t = std::make_unique<ScriptedBmc>(seen);
    auto* bmc = t.get();
    helm::RedfishPower power{{.host = "bmc.example",
                              .system = "/redfish/v1/Systems/System.Embedded.1",
                              .http_boot = true},
                             helm::BmcCredentials{"root", "calvin"},
                             std::move(t)};
    bmc->replies = {ok_json(system_with_bios), ok_json(bios_json),
                    "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n"};
    const auto b = power.read_bios();
    BOOST_REQUIRE(b.has_value());
    BOOST_TEST(b->attributes.size() == 4U);
    const std::vector<helm::BiosSetting> s{{.name = "BootMode", .value = "Uefi", .number = false}};
    BOOST_TEST(power.stage_bios(s).has_value());
    BOOST_REQUIRE(seen.size() == 3U);
    BOOST_TEST(first_line(seen[1]) == "GET /redfish/v1/Systems/System.Embedded.1/Bios HTTP/1.1");
    BOOST_TEST(first_line(seen[2]) ==
               "PATCH /redfish/v1/Systems/System.Embedded.1/Bios/Settings HTTP/1.1");
    BOOST_TEST(body_of(seen[2]).find(R"("ApplyTime":"OnReset")") != std::string::npos);

    // Nothing to stage is a caller's mistake, not a request.
    BOOST_TEST((power.stage_bios({}).error() == helm::PowerError::bad_config));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(policy, *boost::unit_test::timeout(unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(r640_policy_matches_a_good_bios) {
    const auto p = helm::host_firmware_policy(r640_config);
    BOOST_REQUIRE(p.has_value());
    BOOST_TEST(std::ranges::is_sorted(p->attributes, {}, &helm::ExpectedAttribute::name));
    BOOST_TEST(helm::policy_differences(*p, good_bios()).empty());
    // Either USB setting that turns the front ports off passes.
    auto all_off = good_bios();
    all_off.attributes["UsbPorts"] = "AllOff";
    BOOST_TEST(helm::policy_differences(*p, all_off).empty());

    BOOST_TEST(
        !helm::host_firmware_policy(
             {.model = proto::HostFirmwareModel::r640, .http_interface = {}, .boot_entry = "x"})
             .has_value());
}

BOOST_AUTO_TEST_CASE(differences_are_named_and_sorted) {
    const auto p = *helm::host_firmware_policy(r640_config);
    auto b = good_bios();
    b.attributes["UsbPorts"] = "AllOn";
    b.attributes["BootMode"] = "Bios";
    b.attributes["UefiBootSeq"] = "NIC.HttpDevice.1-1,Disk.SATAEmbedded.A-1";
    b.attributes.erase("SecureBoot");                          // absent differs
    b.attributes["HttpDev1Interface"] = "NIC.Embedded.1-1-1";  // not the card
    const auto d = helm::policy_differences(p, b);
    const std::vector<std::string> want{"BootMode", "HttpDev1Interface", "SecureBoot",
                                        "UefiBootSeq", "UsbPorts"};
    BOOST_TEST(d == want, boost::test_tools::per_element());
}

BOOST_AUTO_TEST_CASE(check_reports_and_faults) {
    const auto p = *helm::host_firmware_policy(r640_config);
    FakeBios bios;
    bios.bios = good_bios();
    const auto good = helm::check_host_firmware(bios, p);
    BOOST_TEST(good.ok());
    BOOST_TEST(!good.fault().has_value());
    BOOST_TEST((good.report().state == proto::HostFirmwareState::matches));

    bios.bios->attributes["PxeDev2EnDis"] = "Enabled";
    const auto bad = helm::check_host_firmware(bios, p);
    BOOST_TEST(!bad.ok());
    BOOST_REQUIRE(bad.fault().has_value());
    BOOST_TEST((bad.fault()->code == proto::FaultCode::host_firmware_policy));
    BOOST_TEST(bad.fault()->detail == 1U);
    const auto r = bad.report();
    BOOST_TEST((r.state == proto::HostFirmwareState::differs));
    BOOST_REQUIRE(r.names.size() == 1U);
    BOOST_TEST(proto::identity_text_view(r.names[0]) == "PxeDev2EnDis");
    BOOST_TEST(proto::encode_report({.server_id = server, .report_seq = 1, .body = r}).has_value());

    bios.bios.reset();
    const auto blind = helm::check_host_firmware(bios, p);
    BOOST_TEST(!blind.ok());
    BOOST_TEST(blind.fault()->detail == 0U);
    BOOST_TEST((blind.report().state == proto::HostFirmwareState::unreadable));
}

BOOST_AUTO_TEST_CASE(staging_writes_only_the_differences) {
    const auto p = *helm::host_firmware_policy(r640_config);
    FakeBios bios;
    bios.bios = good_bios();
    bios.bios->attributes["UsbPorts"] = "AllOn";
    bios.bios->attributes["BootMode"] = "Bios";
    const auto check = helm::check_host_firmware(bios, p);
    const auto staged = helm::stage_host_firmware(bios, p, check);
    BOOST_REQUIRE(staged.has_value());
    BOOST_TEST((staged->state == proto::HostFirmwareState::staged));
    BOOST_REQUIRE(bios.staged.size() == 1U);
    const std::vector<helm::BiosSetting> want{
        {.name = "BootMode", .value = "Uefi", .number = false},
        {.name = "UsbPorts", .value = "OnlyBackPortsOn", .number = false}};
    BOOST_TEST((bios.staged[0] == want));

    // Already matching: nothing goes to the BMC.
    bios.bios = good_bios();
    const auto none = helm::stage_host_firmware(bios, p, helm::check_host_firmware(bios, p));
    BOOST_TEST((none->state == proto::HostFirmwareState::matches));
    BOOST_TEST(bios.staged.size() == 1U);

    bios.bios->attributes["BootMode"] = "Bios";
    bios.stage_fails = true;
    BOOST_TEST(!helm::stage_host_firmware(bios, p, helm::check_host_firmware(bios, p)));
}

BOOST_AUTO_TEST_CASE(the_gate_parks_but_enrolls_on_a_difference) {
    const auto p = *helm::host_firmware_policy(r640_config);
    FakeBios bios;
    bios.bios = good_bios();
    bios.bios->attributes["SecureBoot"] = "Disabled";
    helm::CardFacts f;
    f.mode = proto::CardMode::dpu;
    f.crypto = true;
    helm::CardGate g{.facts = f,
                     .facts_error = std::nullopt,
                     .restriction = proto::HostRestriction::restricted,
                     .firmware = helm::check_host_firmware(bios, p)};
    BOOST_TEST(g.card_ok());  // enrolls, so a signed apply can reach it
    BOOST_TEST(!g.serve());   // but the host stays parked
    BOOST_REQUIRE(g.faults().size() == 1U);
    BOOST_TEST((g.faults()[0].code == proto::FaultCode::host_firmware_policy));
    g.firmware = helm::check_host_firmware(*std::make_unique<FakeBios>(), p);  // unreadable
    BOOST_TEST(!g.serve());
    bios.bios = good_bios();
    g.firmware = helm::check_host_firmware(bios, p);
    BOOST_TEST(g.serve());
    g.firmware.reset();  // no BMC: not checked here
    BOOST_TEST(g.serve());
}

BOOST_AUTO_TEST_SUITE_END()
