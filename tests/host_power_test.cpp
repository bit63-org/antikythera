// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/dpu-profiles/ Requirement 3 (task 4): host power through the
// BMC. RedfishPower and IpmiPower against scripted BMCs, BmcBackplane under
// the PowerSequencer (an unenrolled helm keeps the host off), the sealed
// BMC credentials, and the process runner behind IpmiPower.

#define BOOST_TEST_MODULE host_power_test
#include <boost/test/unit_test.hpp>

#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstddef>
#include <deque>
#include <filesystem>
#include <fstream>
#include <optional>
#include <ostream>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "helm/flash.hpp"
#include "helm/host_power.hpp"
#include "helm/power_sequencer.hpp"
#include "helm/sealed_store.hpp"
#include "helm/store_anchor.hpp"
#include "test_support.hpp"

namespace ak::helm {
auto operator<<(std::ostream& os, PowerError e) -> std::ostream& {
    return os << to_string(e);
}
auto operator<<(std::ostream& os, HostPowerState s) -> std::ostream& {
    return os << to_string(s);
}
auto operator<<(std::ostream& os, CredentialError e) -> std::ostream& {
    return os << to_string(e);
}
}  // namespace ak::helm

namespace helm = ak::helm;
using helm::HostPowerState;
using helm::PowerError;
using namespace std::chrono_literals;

namespace {

constexpr std::string_view system_path = "/redfish/v1/Systems/1";
constexpr std::string_view reset_path = "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset";

auto ok_json(std::string_view body, std::string_view extra = {}) -> std::string {
    return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + std::string{extra} +
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + std::string{body};
}

auto system_json(std::string_view state, bool http_allowed = true) -> std::string {
    return R"({"@odata.id":"/redfish/v1/Systems/1","PowerState":")" + std::string{state} +
           R"(","Boot":{"BootSourceOverrideTarget@Redfish.AllowableValues":["Pxe")" +
           (http_allowed ? R"(,"UefiHttp")" : "") +
           R"(]},"Actions":{"#ComputerSystem.Reset":{"target":")" + std::string{reset_path} +
           R"("}}})";
}

constexpr std::string_view collection =
    R"({"Members":[{"@odata.id":"/redfish/v1/Systems/1"}],"Members@odata.count":1})";
constexpr std::string_view no_content = "HTTP/1.1 204 No Content\r\n\r\n";

// Answers each request with the next scripted reply and records it.
struct ScriptedBmc final : helm::HttpsTransport {
    std::deque<std::string> replies;
    std::vector<std::string>* seen;

    explicit ScriptedBmc(std::vector<std::string>& log) : seen{&log} {}

    auto exchange(std::string_view request)
        -> std::expected<std::vector<std::byte>, PowerError> override {
        seen->emplace_back(request);
        if (replies.empty()) {
            return std::unexpected(PowerError::unreachable);
        }
        const auto r = std::move(replies.front());
        replies.pop_front();
        const auto b = std::as_bytes(std::span{r.data(), r.size()});
        return std::vector<std::byte>{b.begin(), b.end()};
    }
};

struct RedfishFixture {
    std::vector<std::string> seen;
    ScriptedBmc* bmc{nullptr};
    std::unique_ptr<helm::RedfishPower> power;

    explicit RedfishFixture(std::string system = {}, bool http_boot = true) {
        auto t = std::make_unique<ScriptedBmc>(seen);
        bmc = t.get();
        power = std::make_unique<helm::RedfishPower>(
            helm::RedfishConfig{
                .host = "bmc.example", .system = std::move(system), .http_boot = http_boot},
            helm::BmcCredentials{"root", "calvin"}, std::move(t));
    }

    [[nodiscard]] auto line(std::size_t i) const -> std::string {
        BOOST_REQUIRE(i < seen.size());
        return seen[i].substr(0, seen[i].find("\r\n"));
    }
};

auto body_of(const std::string& request) -> std::string {
    return request.substr(request.find("\r\n\r\n") + 4);
}

auto make_endpoint(std::string host, std::uint16_t port = 443, std::string ca = {},
                   std::optional<helm::CertificatePin> pin = {},
                   std::chrono::milliseconds timeout = std::chrono::seconds{20})
    -> helm::BmcEndpoint {
    helm::BmcEndpoint e;
    e.host = std::move(host);
    e.port = port;
    e.ca_file = std::move(ca);
    e.pin = pin;
    e.timeout = timeout;
    return e;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(redfish, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(discovers_the_only_system_and_reads_its_state) {
    RedfishFixture f;
    f.bmc->replies = {ok_json(collection), ok_json(system_json("On"))};
    const auto s = f.power->state();
    BOOST_REQUIRE(s);
    BOOST_TEST(*s == HostPowerState::on);
    BOOST_TEST(f.power->system_path() == system_path);
    BOOST_TEST(f.line(0) == "GET /redfish/v1/Systems HTTP/1.1");
    BOOST_TEST(f.line(1) == "GET /redfish/v1/Systems/1 HTTP/1.1");
    BOOST_TEST(f.seen[0].find("Authorization: Basic cm9vdDpjYWx2aW4=\r\n") != std::string::npos);
    BOOST_TEST(f.seen[0].find("Host: bmc.example\r\n") != std::string::npos);
    // Discovery runs once.
    f.bmc->replies = {ok_json(system_json("Off"))};
    BOOST_TEST(f.power->state().value_or(HostPowerState::on) == HostPowerState::off);
    BOOST_TEST(f.seen.size() == 3U);
}

// helm-kvm-guests task 10d: the helm disk's entries first in the BMC's
// BootOrder, with the system's ETag, and only when that changes it.
BOOST_AUTO_TEST_CASE(puts_the_helm_entries_first_in_the_boot_order) {
    const std::string sys =
        R"({"PowerState":"On","Boot":{"BootOrder":["Boot0000","Boot0001","Boot0002"],)"
        R"("BootOptions":{"@odata.id":"/redfish/v1/Systems/1/BootOptions"}}})";
    const std::string options =
        R"({"Members":[{"@odata.id":"/redfish/v1/Systems/1/BootOptions/0"},)"
        R"({"@odata.id":"/redfish/v1/Systems/1/BootOptions/1"},)"
        R"({"@odata.id":"/redfish/v1/Systems/1/BootOptions/2"}]})";
    const auto option = [](std::string_view ref, std::string_view name) {
        return ok_json(R"({"BootOptionReference":")" + std::string{ref} + R"(","DisplayName":")" +
                       std::string{name} + R"("})");
    };
    const std::array<std::string_view, 2> a_first{"ak-helm-a", "ak-helm-b"};
    {
        RedfishFixture f{std::string{system_path}};
        f.bmc->replies = {ok_json(sys, "ETag: \"7\"\r\n"), ok_json(options),
                          option("Boot0000", "PXE"),       option("Boot0001", "ak-helm-b"),
                          option("Boot0002", "ak-helm-a"), std::string{no_content}};
        const auto put = f.power->put_first(a_first);
        BOOST_REQUIRE(put);
        BOOST_TEST(*put);
        BOOST_REQUIRE(f.seen.size() == 6U);
        BOOST_TEST(f.line(1) == "GET /redfish/v1/Systems/1/BootOptions HTTP/1.1");
        BOOST_TEST(f.line(5) == "PATCH /redfish/v1/Systems/1 HTTP/1.1");
        BOOST_TEST(f.seen[5].find("If-Match: \"7\"\r\n") != std::string::npos);
        BOOST_TEST(body_of(f.seen[5]) ==
                   R"({"Boot":{"BootOrder":["Boot0002","Boot0001","Boot0000"]}})");
    }
    {
        // Already first: read, nothing written.
        RedfishFixture f{std::string{system_path}};
        f.bmc->replies = {ok_json(sys), ok_json(options), option("Boot0000", "ak-helm-a"),
                          option("Boot0001", "ak-helm-b"), option("Boot0002", "PXE")};
        const auto put = f.power->put_first(a_first);
        BOOST_REQUIRE(put);
        BOOST_TEST(!*put);
        BOOST_TEST(f.seen.size() == 5U);
    }
    {
        // A BMC without the entries, or without BootOptions at all.
        RedfishFixture f{std::string{system_path}};
        f.bmc->replies = {ok_json(sys), ok_json(options), option("Boot0000", "PXE"),
                          option("Boot0001", "ak-helm-b"), option("Boot0002", "Shell")};
        BOOST_TEST(f.power->put_first(a_first).error() == PowerError::no_boot_option);
        f.bmc->replies = {ok_json(system_json("On"))};
        BOOST_TEST(f.power->put_first(a_first).error() == PowerError::no_boot_option);
    }
}

BOOST_AUTO_TEST_CASE(never_guesses_among_several_systems) {
    RedfishFixture f;
    f.bmc->replies = {ok_json(
        R"({"Members":[{"@odata.id":"/redfish/v1/Systems/1"},{"@odata.id":"/redfish/v1/Systems/2"}]})")};
    const auto s = f.power->state();
    BOOST_REQUIRE(!s);
    BOOST_TEST(s.error() == PowerError::no_system);
}

BOOST_AUTO_TEST_CASE(power_on_boots_from_helm_once_then_resets) {
    RedfishFixture f{std::string{system_path}};
    f.bmc->replies = {ok_json(system_json("Off"), "ETag: W/\"42\"\r\n"), std::string{no_content},
                      std::string{no_content}};
    BOOST_REQUIRE(f.power->power_on());
    BOOST_REQUIRE(f.seen.size() == 3U);
    BOOST_TEST(f.line(0) == "GET /redfish/v1/Systems/1 HTTP/1.1");
    BOOST_TEST(f.line(1) == "PATCH /redfish/v1/Systems/1 HTTP/1.1");
    BOOST_TEST(f.seen[1].find("If-Match: W/\"42\"\r\n") != std::string::npos);
    BOOST_TEST(
        body_of(f.seen[1]) ==
        R"({"Boot":{"BootSourceOverrideEnabled":"Once","BootSourceOverrideTarget":"UefiHttp"}})");
    BOOST_TEST(f.line(2) == "POST " + std::string{reset_path} + " HTTP/1.1");
    BOOST_TEST(body_of(f.seen[2]) == R"({"ResetType":"On"})");
}

BOOST_AUTO_TEST_CASE(power_on_of_a_running_host_does_nothing) {
    RedfishFixture f{std::string{system_path}};
    for (const auto* s : {"On", "PoweringOn", "Paused"}) {
        f.bmc->replies = {ok_json(system_json(s))};
        BOOST_REQUIRE(f.power->power_on());
    }
    BOOST_TEST(f.seen.size() == 3U);  // three GETs, no action
}

BOOST_AUTO_TEST_CASE(power_on_without_the_boot_override) {
    RedfishFixture f{std::string{system_path}, false};
    f.bmc->replies = {ok_json(system_json("Off")), std::string{no_content}};
    BOOST_REQUIRE(f.power->power_on());
    BOOST_REQUIRE(f.seen.size() == 2U);
    BOOST_TEST(f.line(1).starts_with("POST "));
}

BOOST_AUTO_TEST_CASE(refuses_to_boot_a_host_that_cannot_http_boot) {
    RedfishFixture f{std::string{system_path}};
    f.bmc->replies = {ok_json(system_json("Off", false))};
    const auto r = f.power->power_on();
    BOOST_REQUIRE(!r);
    BOOST_TEST(r.error() == PowerError::no_http_boot);
    BOOST_TEST(f.seen.size() == 1U);  // never reset
}

BOOST_AUTO_TEST_CASE(reset_target_defaults_to_the_standard_path) {
    RedfishFixture f{std::string{system_path}};
    f.bmc->replies = {ok_json(R"({"PowerState":"On"})"), ok_json("{}")};
    BOOST_REQUIRE(f.power->power_off());
    BOOST_TEST(f.line(1) == "POST " + std::string{reset_path} + " HTTP/1.1");
    BOOST_TEST(body_of(f.seen[1]) == R"({"ResetType":"ForceOff"})");
}

BOOST_AUTO_TEST_CASE(power_off_holds_even_a_shutting_down_host) {
    RedfishFixture f{std::string{system_path}};
    f.bmc->replies = {ok_json(system_json("Off"))};
    BOOST_REQUIRE(f.power->power_off());
    BOOST_TEST(f.seen.size() == 1U);
    f.bmc->replies = {ok_json(system_json("PoweringOff")), std::string{no_content}};
    BOOST_REQUIRE(f.power->power_off());
    BOOST_TEST(body_of(f.seen.back()) == R"({"ResetType":"ForceOff"})");
}

BOOST_AUTO_TEST_CASE(restart_and_shutdown) {
    RedfishFixture f{std::string{system_path}};
    f.bmc->replies = {ok_json(system_json("On")), std::string{no_content}, std::string{no_content}};
    BOOST_REQUIRE(f.power->restart());
    BOOST_TEST(f.line(1).starts_with("PATCH "));
    BOOST_TEST(body_of(f.seen[2]) == R"({"ResetType":"ForceRestart"})");

    f.seen.clear();
    f.bmc->replies = {ok_json(system_json("Off")), std::string{no_content},
                      std::string{no_content}};
    BOOST_REQUIRE(f.power->restart());
    BOOST_TEST(body_of(f.seen[2]) == R"({"ResetType":"On"})");

    f.seen.clear();
    f.bmc->replies = {ok_json(system_json("On")), std::string{no_content}};
    BOOST_REQUIRE(f.power->shutdown());
    BOOST_TEST(body_of(f.seen[1]) == R"({"ResetType":"GracefulShutdown"})");

    f.seen.clear();
    f.bmc->replies = {ok_json(system_json("Off"))};
    BOOST_REQUIRE(f.power->shutdown());
    BOOST_TEST(f.seen.size() == 1U);
}

BOOST_AUTO_TEST_CASE(maps_bmc_answers_to_errors) {
    const std::vector<std::pair<std::string, PowerError>> cases{
        {"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n", PowerError::denied},
        {"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", PowerError::denied},
        {"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", PowerError::no_system},
        {"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n", PowerError::refused},
        {"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n", PowerError::bmc_error},
        {"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n", PowerError::bad_response},
        {"garbage", PowerError::bad_response},
        {ok_json(R"({"PowerState":"Asleep"})"), PowerError::bad_response},
    };
    for (const auto& [answer, want] : cases) {
        BOOST_TEST_CONTEXT(answer) {
            RedfishFixture f{std::string{system_path}};
            f.bmc->replies = {answer};
            const auto s = f.power->state();
            BOOST_REQUIRE(!s);
            BOOST_TEST(s.error() == want);
        }
    }
    RedfishFixture f{std::string{system_path}};
    BOOST_TEST(f.power->state().error() == PowerError::unreachable);  // transport failure
}

BOOST_AUTO_TEST_CASE(a_failed_override_stops_the_power_on) {
    RedfishFixture f{std::string{system_path}};
    f.bmc->replies = {ok_json(system_json("Off"), "ETag: \"1\"\r\n"),
                      "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\n\r\n"};
    const auto r = f.power->power_on();
    BOOST_REQUIRE(!r);
    BOOST_TEST(r.error() == PowerError::refused);
    BOOST_TEST(f.seen.size() == 2U);
}

BOOST_AUTO_TEST_CASE(a_bad_configured_system_path_is_not_sent) {
    RedfishFixture f{"/redfish/v1/Systems/1 HTTP/1.1\r\nX:"};
    BOOST_TEST(f.power->state().error() == PowerError::bad_config);
    BOOST_TEST(f.seen.empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(endpoint)

BOOST_AUTO_TEST_CASE(certificate_pins) {
    const std::string hex(64, 'a');
    auto pin = helm::parse_certificate_pin("sha256:" + hex);
    BOOST_REQUIRE(pin);
    BOOST_TEST(std::to_integer<int>((*pin)[0]) == 0xaa);
    std::string colons;
    for (int i = 0; i < 32; ++i) {
        colons += (i == 0 ? "" : ":") + std::string{"0F"};
    }
    pin = helm::parse_certificate_pin("sha256:" + colons);
    BOOST_REQUIRE(pin);
    BOOST_TEST(std::to_integer<int>((*pin)[31]) == 0x0f);
    BOOST_TEST(!helm::parse_certificate_pin(hex).has_value());
    BOOST_TEST(!helm::parse_certificate_pin("sha256:" + hex.substr(1)).has_value());
    BOOST_TEST(!helm::parse_certificate_pin("sha256:" + hex + "aa").has_value());
    BOOST_TEST(!helm::parse_certificate_pin("sha256:" + std::string(63, 'a') + "g").has_value());
    BOOST_TEST(!helm::parse_certificate_pin("sha256:a:" + std::string(63, 'a')).has_value());
}

BOOST_AUTO_TEST_CASE(host_headers) {
    BOOST_TEST(helm::host_header(make_endpoint("bmc")) == "bmc");
    BOOST_TEST(helm::host_header(make_endpoint("10.0.0.5", 8443)) == "10.0.0.5:8443");
    BOOST_TEST(helm::host_header(make_endpoint("fd00::5")) == "[fd00::5]");
}

BOOST_AUTO_TEST_CASE(tls_needs_a_trust_anchor) {
    BOOST_TEST(helm::TlsTransport::create(make_endpoint("bmc")).error() == PowerError::bad_config);
    BOOST_TEST(
        helm::TlsTransport::create(make_endpoint("bmc", 443, "/nonexistent/ca.pem")).error() ==
        PowerError::bad_config);
    BOOST_TEST(
        helm::TlsTransport::create(make_endpoint("", 443, {}, helm::CertificatePin{})).error() ==
        PowerError::bad_config);
    BOOST_TEST(helm::TlsTransport::create(make_endpoint("bmc", 443, {}, helm::CertificatePin{}))
                   .has_value());
}

BOOST_AUTO_TEST_CASE(an_unreachable_bmc) {
    // Port 1 on loopback: nothing listens, so the connect is refused.
    auto t =
        helm::TlsTransport::create(make_endpoint("127.0.0.1", 1, {}, helm::CertificatePin{}, 2s));
    BOOST_REQUIRE(t);
    const auto r = (*t)->exchange("GET / HTTP/1.1\r\n\r\n");
    BOOST_REQUIRE(!r);
    BOOST_TEST(r.error() == PowerError::unreachable);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(sequencer)

// A BMC that is only a power state.
struct FakePower final : helm::HostPower {
    HostPowerState s{HostPowerState::on};
    std::vector<std::string> actions;
    bool fail{false};

    auto state() -> std::expected<HostPowerState, PowerError> override { return s; }
    auto power_on() -> std::expected<void, PowerError> override {
        actions.emplace_back("on");
        if (fail) {
            return std::unexpected(PowerError::unreachable);
        }
        s = HostPowerState::on;
        return {};
    }
    auto power_off() -> std::expected<void, PowerError> override {
        actions.emplace_back("off");
        s = HostPowerState::off;
        return {};
    }
    auto restart() -> std::expected<void, PowerError> override { return {}; }
    auto shutdown() -> std::expected<void, PowerError> override { return {}; }
};

struct NoSlots final : helm::SequencerObserver {};

auto no_wait_config() -> helm::SequencerConfig {
    helm::SequencerConfig c;
    c.sleep = [](std::chrono::milliseconds) {};
    return c;
}

BOOST_AUTO_TEST_CASE(an_unenrolled_helm_keeps_the_host_off) {
    // HelmDaemon::boot() passes release_host = enrolled(); a DPU profile
    // has no slots, so the sequence is: hold the host (power off), then
    // release it only if enrolled.
    FakePower power;
    helm::BmcBackplane bp{power};
    NoSlots obs;
    helm::PowerSequencer seq{no_wait_config(), bp, obs};
    const auto held = seq.boot(false);
    BOOST_TEST(!held.host_released);
    BOOST_TEST(power.s == HostPowerState::off);
    BOOST_TEST(power.actions == (std::vector<std::string>{"off"}));

    const auto released = seq.boot(true);
    BOOST_TEST(released.host_released);
    BOOST_TEST(power.s == HostPowerState::on);
    BOOST_TEST(power.actions == (std::vector<std::string>{"off", "off", "on"}));

    seq.hold_host();
    BOOST_TEST(power.s == HostPowerState::off);
    BOOST_TEST(!seq.host_released());
}

// bluefield2-control-card Requirement 3.1: on a BlueField-2 a held host is
// a parked host, left powered in its firmware; release powers on only a
// host that is off.
BOOST_AUTO_TEST_CASE(a_parked_host_stays_powered) {
    FakePower power;
    helm::BmcBackplane bp{power, helm::HostHold::park};
    NoSlots obs;
    helm::PowerSequencer seq{no_wait_config(), bp, obs};
    const auto held = seq.boot(false);
    BOOST_TEST(!held.host_released);
    BOOST_TEST(power.s == HostPowerState::on);
    BOOST_TEST(power.actions.empty());

    const auto released = seq.boot(true);
    BOOST_TEST(released.host_released);
    BOOST_TEST(power.actions == (std::vector<std::string>{"on"}));  // a no-op on a host that is on
    seq.hold_host();
    BOOST_TEST(power.s == HostPowerState::on);
    BOOST_TEST(!seq.host_released());
}

BOOST_AUTO_TEST_CASE(a_failed_power_on_is_not_a_released_host) {
    FakePower power;
    power.fail = true;
    helm::BmcBackplane bp{power};
    NoSlots obs;
    helm::PowerSequencer seq{no_wait_config(), bp, obs};
    BOOST_TEST(!seq.boot(true).host_released);
    BOOST_REQUIRE(bp.last_error().has_value());
    BOOST_TEST(*bp.last_error() == PowerError::unreachable);
    power.fail = false;
    BOOST_TEST(seq.release_host());
    BOOST_TEST(!bp.last_error().has_value());
}

BOOST_AUTO_TEST_CASE(no_backplane_slots) {
    FakePower power;
    helm::BmcBackplane bp{power};
    BOOST_TEST(!bp.set_slot_power(0, true));
    BOOST_TEST(!bp.link_ready(0));
}

// A card's slots are the data roles on the card, its host is the BMC's.
struct SlotBoard final : helm::Backplane {
    std::vector<std::string> calls;
    auto set_slot_power(helm::SlotNumber slot, bool on) -> bool override {
        calls.push_back(std::to_string(slot) + (on ? " on" : " off"));
        return true;
    }
    auto link_ready(helm::SlotNumber /*slot*/) -> bool override { return true; }
    auto set_host_power(bool on) -> bool override {
        calls.push_back(on ? "host on" : "host off");
        return true;
    }
};

BOOST_AUTO_TEST_CASE(a_card_backplane_splits_slots_from_the_host) {
    FakePower power;
    SlotBoard slots;
    helm::BmcBackplane bmc{power, helm::HostHold::park};
    helm::CardBackplane bp{slots, bmc};
    BOOST_TEST(bp.set_slot_power(1, true));
    BOOST_TEST(bp.link_ready(1));
    BOOST_TEST(bp.set_host_power(false));  // parked: nothing sent
    BOOST_TEST(power.actions.empty());
    BOOST_TEST(bp.set_host_power(true));
    BOOST_TEST(power.actions == (std::vector<std::string>{"on"}));
    BOOST_TEST(slots.calls == (std::vector<std::string>{"1 on"}));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(credentials)

BOOST_AUTO_TEST_CASE(round_trip) {
    const helm::BmcCredentials c{"root", "calvin"};
    auto bytes = helm::encode_bmc_credentials(c);
    BOOST_REQUIRE(bytes);
    BOOST_TEST(bytes->size() == 1U + 1U + 4U + 2U + 6U);
    const auto back = helm::decode_bmc_credentials(*bytes);
    BOOST_REQUIRE(back);
    BOOST_TEST(back->username == "root");
    BOOST_TEST(back->password == "calvin");
}

BOOST_AUTO_TEST_CASE(refusals) {
    using helm::CredentialError;
    BOOST_TEST(helm::encode_bmc_credentials({"", "p"}).error() == CredentialError::bad_text);
    BOOST_TEST(helm::encode_bmc_credentials({"a:b", "p"}).error() == CredentialError::bad_text);
    BOOST_TEST(helm::encode_bmc_credentials({"u", "p\n"}).error() == CredentialError::bad_text);
    BOOST_TEST(helm::encode_bmc_credentials({std::string(65, 'u'), "p"}).error() ==
               CredentialError::too_long);
    BOOST_TEST(helm::encode_bmc_credentials({"u", std::string(257, 'p')}).error() ==
               CredentialError::too_long);

    const auto good = *helm::encode_bmc_credentials({"u", "p"});
    auto bad = good;
    bad[0] = std::byte{2};
    BOOST_TEST(helm::decode_bmc_credentials(bad).error() == CredentialError::bad_version);
    BOOST_TEST(helm::decode_bmc_credentials(std::span{good}.first(good.size() - 1)).error() ==
               CredentialError::truncated);
    bad = good;
    bad.push_back(std::byte{0});
    BOOST_TEST(helm::decode_bmc_credentials(bad).error() == CredentialError::trailing);
    BOOST_TEST(helm::decode_bmc_credentials({}).error() == CredentialError::truncated);
}

BOOST_AUTO_TEST_CASE(moves_wipe_the_source) {
    helm::BmcCredentials a{"root", "calvin"};
    helm::BmcCredentials b{std::move(a)};
    BOOST_TEST(b.password == "calvin");
    BOOST_TEST(
        a.password.empty());  // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    helm::BmcCredentials c;
    c = std::move(b);
    BOOST_TEST(c.password == "calvin");
    BOOST_TEST(
        b.password.empty());  // NOLINT(bugprone-use-after-move,clang-analyzer-cplusplus.Move)

    std::string s = "secret";
    helm::wipe_string(s);
    BOOST_TEST(s.empty());
}

BOOST_AUTO_TEST_CASE(sealed_in_the_store) {
    helm::MemoryFlash flash{64 * 1024};
    auto anchor = helm::SoftwareStoreAnchor::ephemeral();
    BOOST_REQUIRE(anchor);
    auto store = helm::SealedStore::open(flash, **anchor);
    BOOST_REQUIRE(store);
    auto none = helm::load_bmc_credentials(*store);
    BOOST_REQUIRE(none);
    BOOST_TEST(!none->has_value());

    BOOST_REQUIRE(helm::seal_bmc_credentials(*store, {"admin", "hunter2"}));
    BOOST_TEST(store->contains(helm::bmc_credentials_object));
    auto got = helm::load_bmc_credentials(*store);
    BOOST_REQUIRE(got);
    BOOST_REQUIRE(got->has_value());
    BOOST_TEST((*got)->username == "admin");
    BOOST_TEST((*got)->password == "hunter2");

    // The password is not in the flash in the clear.
    const std::string_view needle = "hunter2";
    auto raw = flash.bytes();
    const std::string_view image{reinterpret_cast<const char*>(raw.data()), raw.size()};
    BOOST_TEST(image.find(needle) == std::string_view::npos);
}

BOOST_AUTO_TEST_CASE(a_credentials_file_parses) {
    auto c = helm::parse_bmc_credentials_file("root\ncalvin\n");
    BOOST_REQUIRE(c);
    BOOST_TEST(c->username == "root");
    BOOST_TEST(c->password == "calvin");
    BOOST_TEST(helm::parse_bmc_credentials_file("root\ncalvin").has_value());
    BOOST_TEST(helm::parse_bmc_credentials_file("root").error() ==
               helm::CredentialError::truncated);
    BOOST_TEST(helm::parse_bmc_credentials_file("root\ncalvin\nmore\n").error() ==
               helm::CredentialError::trailing);
    BOOST_TEST(helm::parse_bmc_credentials_file("\ncalvin\n").error() ==
               helm::CredentialError::bad_text);
    BOOST_TEST(helm::parse_bmc_credentials_file(std::string(65, 'u') + "\np\n").error() ==
               helm::CredentialError::too_long);
}

// Requirement 3.3: the file is imported once, then exists no more; the
// sealed store is where the credentials rest.
BOOST_AUTO_TEST_CASE(a_credentials_file_is_sealed_and_removed) {
    helm::MemoryFlash flash{64 * 1024};
    auto anchor = helm::SoftwareStoreAnchor::ephemeral();
    BOOST_REQUIRE(anchor);
    auto store = helm::SealedStore::open(flash, **anchor);
    BOOST_REQUIRE(store);
    const auto dir =
        std::filesystem::temp_directory_path() / ("ak-bmc-cred-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    const auto file = dir / "bmc";

    auto none = helm::import_bmc_credentials(*store, file);
    BOOST_REQUIRE(none);
    BOOST_TEST(!*none);

    {
        std::ofstream out{file};
        out << "admin\nhunter2\n";
    }
    auto imported = helm::import_bmc_credentials(*store, file);
    BOOST_REQUIRE(imported);
    BOOST_TEST(*imported);
    BOOST_TEST(!std::filesystem::exists(file));
    auto got = helm::load_bmc_credentials(*store);
    BOOST_REQUIRE(got);
    BOOST_REQUIRE(got->has_value());
    BOOST_TEST((*got)->username == "admin");
    BOOST_TEST((*got)->password == "hunter2");

    // A bad file is left alone and nothing is sealed over the old ones.
    {
        std::ofstream out{file};
        out << "admin\n";
    }
    BOOST_TEST(helm::import_bmc_credentials(*store, file).error() ==
               helm::CredentialError::truncated);
    BOOST_TEST(std::filesystem::exists(file));
    BOOST_TEST((*helm::load_bmc_credentials(*store))->password == "hunter2");
    std::filesystem::remove_all(dir);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(ipmi, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

struct ScriptedTool final : helm::CommandRunner {
    struct Call {
        std::vector<std::string> argv;
        std::vector<std::pair<std::string, std::string>> env;
    };
    std::vector<Call>* calls;
    std::deque<helm::ToolResult> results;

    explicit ScriptedTool(std::vector<Call>& c) : calls{&c} {}

    auto run(const std::vector<std::string>& argv,
             const std::vector<std::pair<std::string, std::string>>& env,
             std::chrono::milliseconds /*timeout*/)
        -> std::expected<helm::ToolResult, PowerError> override {
        calls->push_back({argv, env});
        if (results.empty()) {
            return std::unexpected(PowerError::tool_failed);
        }
        auto r = std::move(results.front());
        results.pop_front();
        return r;
    }
};

struct IpmiFixture {
    std::vector<ScriptedTool::Call> calls;
    ScriptedTool* tool{nullptr};
    std::unique_ptr<helm::IpmiPower> power;

    IpmiFixture() {
        auto t = std::make_unique<ScriptedTool>(calls);
        tool = t.get();
        power = std::make_unique<helm::IpmiPower>(helm::IpmiConfig{.host = "10.0.0.9",
                                                                   .port = 623,
                                                                   .tool = "ipmitool",
                                                                   .timeout = 20s,
                                                                   .http_boot = true},
                                                  helm::BmcCredentials{"ADMIN", "s3cret"},
                                                  std::move(t));
    }

    [[nodiscard]] auto tail(std::size_t i) const -> std::string {
        std::string out;
        const auto& a = calls.at(i).argv;
        for (std::size_t k = 14; k < a.size(); ++k) {
            out += (k == 14 ? "" : " ") + a[k];
        }
        return out;
    }
};

BOOST_AUTO_TEST_CASE(status_parsing) {
    BOOST_TEST(helm::parse_ipmi_power_status("Chassis Power is on\n").value() ==
               HostPowerState::on);
    BOOST_TEST(helm::parse_ipmi_power_status("Chassis Power is off").value() ==
               HostPowerState::off);
    BOOST_TEST(!helm::parse_ipmi_power_status("Chassis Power is on\nmore").has_value());
    BOOST_TEST(!helm::parse_ipmi_power_status("").has_value());
}

BOOST_AUTO_TEST_CASE(password_only_in_the_environment) {
    IpmiFixture f;
    f.tool->results = {{0, "Chassis Power is off\n"}};
    BOOST_TEST(f.power->state().value() == HostPowerState::off);
    const auto& c = f.calls.at(0);
    BOOST_TEST(c.argv == (std::vector<std::string>{"ipmitool", "-I", "lanplus", "-H", "10.0.0.9",
                                                   "-p", "623", "-U", "ADMIN", "-E", "-N", "10",
                                                   "-R", "1", "chassis", "power", "status"}));
    for (const auto& a : c.argv) {
        BOOST_TEST(a.find("s3cret") == std::string::npos);
    }
    BOOST_REQUIRE(c.env.size() == 1U);
    BOOST_TEST(c.env[0].first == "IPMI_PASSWORD");
    BOOST_TEST(c.env[0].second == "s3cret");
}

BOOST_AUTO_TEST_CASE(power_on_sets_network_boot_first) {
    IpmiFixture f;
    f.tool->results = {{0, "Chassis Power is off\n"}, {0, ""}, {0, ""}};
    BOOST_REQUIRE(f.power->power_on());
    BOOST_REQUIRE(f.calls.size() == 3U);
    BOOST_TEST(f.tail(1) == "chassis bootdev pxe options=efiboot");
    BOOST_TEST(f.tail(2) == "chassis power on");

    f.calls.clear();
    f.tool->results = {{0, "Chassis Power is on\n"}};
    BOOST_REQUIRE(f.power->power_on());
    BOOST_TEST(f.calls.size() == 1U);
}

BOOST_AUTO_TEST_CASE(off_restart_shutdown) {
    IpmiFixture f;
    f.tool->results = {{0, "Chassis Power is on\n"}, {0, ""}};
    BOOST_REQUIRE(f.power->power_off());
    BOOST_TEST(f.tail(1) == "chassis power off");

    f.calls.clear();
    f.tool->results = {{0, "Chassis Power is on\n"}, {0, ""}, {0, ""}};
    BOOST_REQUIRE(f.power->restart());
    BOOST_TEST(f.tail(2) == "chassis power reset");

    f.calls.clear();
    f.tool->results = {{0, "Chassis Power is on\n"}, {0, ""}};
    BOOST_REQUIRE(f.power->shutdown());
    BOOST_TEST(f.tail(1) == "chassis power soft");
}

BOOST_AUTO_TEST_CASE(tool_failures) {
    IpmiFixture f;
    f.tool->results = {{1, ""}};
    BOOST_TEST(f.power->state().error() == PowerError::tool_failed);
    f.tool->results = {{0, "Error: Unable to establish IPMI v2 / RMCP+ session\n"}};
    BOOST_TEST(f.power->state().error() == PowerError::bad_response);
    BOOST_TEST(f.power->state().error() == PowerError::tool_failed);  // runner failure
}

BOOST_AUTO_TEST_CASE(refuses_option_like_hosts) {
    std::vector<ScriptedTool::Call> calls;
    helm::IpmiPower p{helm::IpmiConfig{.host = "-oProxyCommand=x"}, helm::BmcCredentials{"u", "p"},
                      std::make_unique<ScriptedTool>(calls)};
    BOOST_TEST(p.state().error() == PowerError::bad_config);
    BOOST_TEST(calls.empty());
}

BOOST_AUTO_TEST_CASE(spawn_runner_passes_env_and_captures_stdout) {
    helm::SpawnRunner r;
    const auto out = r.run({"/bin/sh", "-c", "echo \"pw=$IPMI_PASSWORD\"; echo err >&2; exit 3"},
                           {{"IPMI_PASSWORD", "x y"}}, 10s);
    BOOST_REQUIRE(out);
    BOOST_TEST(out->exit_code == 3);
    BOOST_TEST(out->output == "pw=x y\n");
    const auto path = r.run({"sh", "-c", "echo $PATH"}, {}, 10s);
    BOOST_REQUIRE(path);
    BOOST_TEST(path->output.starts_with("/usr/local/sbin:"));
}

BOOST_AUTO_TEST_CASE(spawn_runner_timeouts) {
    helm::SpawnRunner r;
    const auto t0 = std::chrono::steady_clock::now();
    const auto out = r.run({"/bin/sh", "-c", "sleep 30"}, {}, 300ms);
    BOOST_REQUIRE(!out);
    BOOST_TEST(out.error() == PowerError::timed_out);
    // A tool that closes stdout but keeps running.
    const auto closed = r.run({"/bin/sh", "-c", "exec >&-; sleep 30"}, {}, 300ms);
    BOOST_REQUIRE(!closed);
    BOOST_TEST(closed.error() == PowerError::timed_out);
    BOOST_TEST((std::chrono::steady_clock::now() - t0 < 10s));
    const auto missing = r.run({"/nonexistent/ipmitool"}, {}, 1s);
    BOOST_REQUIRE(!missing);
    BOOST_TEST(missing.error() == PowerError::tool_failed);
}

BOOST_AUTO_TEST_SUITE_END()
