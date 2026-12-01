// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/dpu-profiles/ Requirement 3 (task 4): the wire half of
// helm's Redfish client. Whole HTTP replies, the strict JSON reader, the
// ComputerSystem fields helm reads, and the requests it writes.

#define BOOST_TEST_MODULE redfish_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

#include <optional>
#include <ostream>

#include "helm/redfish.hpp"

namespace ak::helm {
auto operator<<(std::ostream& os, RedfishError e) -> std::ostream& {
    return os << to_string(e);
}
auto operator<<(std::ostream& os, RedfishPowerState s) -> std::ostream& {
    return os << to_string(s);
}
}  // namespace ak::helm

namespace helm = ak::helm;
using helm::RedfishError;

namespace {

auto reply(std::string_view text) {
    return helm::parse_http_reply(std::as_bytes(std::span{text.data(), text.size()}));
}

auto error_of(std::string_view text) -> RedfishError {
    const auto r = reply(text);
    BOOST_REQUIRE(!r);
    return r.error();
}

constexpr std::string_view idrac_system = R"({
  "@odata.id": "/redfish/v1/Systems/System.Embedded.1",
  "Id": "System.Embedded.1",
  "PowerState": "Off",
  "Boot": {
    "BootSourceOverrideEnabled": "Disabled",
    "BootSourceOverrideTarget": "None",
    "BootSourceOverrideTarget@Redfish.AllowableValues": ["None", "Pxe", "Hdd", "UefiHttp"]
  },
  "Actions": {
    "#ComputerSystem.Reset": {
      "target": "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset",
      "ResetType@Redfish.AllowableValues": ["On", "ForceOff", "ForceRestart", "GracefulShutdown"]
    }
  },
  "MemorySummary": {"TotalSystemMemoryGiB": 192.0e0, "Status": null},
  "Name": "System é 😀"
})";

}  // namespace

BOOST_AUTO_TEST_SUITE(http)

BOOST_AUTO_TEST_CASE(content_length_body) {
    const auto r = reply("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nETag: W/\"7\"\r\n\r\n{}");
    BOOST_REQUIRE(r);
    BOOST_TEST(r->status == 200U);
    BOOST_TEST(r->body == "{}");
    BOOST_REQUIRE(r->etag);
    BOOST_TEST(*r->etag == "W/\"7\"");
}

BOOST_AUTO_TEST_CASE(chunked_body_with_extension_and_trailer) {
    const auto r = reply(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n"
        "3;x=y\r\nabc\r\nA\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\n");
    BOOST_REQUIRE(r);
    BOOST_TEST(r->body == "abc0123456789");
}

BOOST_AUTO_TEST_CASE(body_to_close_and_no_content) {
    auto r = reply("HTTP/1.0 200 OK\r\nServer: bmc\r\n\r\nhello");
    BOOST_REQUIRE(r);
    BOOST_TEST(r->body == "hello");
    r = reply("HTTP/1.1 204 No Content\r\n\r\n");
    BOOST_REQUIRE(r);
    BOOST_TEST(r->status == 204U);
    BOOST_TEST(r->body.empty());
    r = reply("HTTP/1.1 202\r\nContent-Length: 0\r\n\r\n");  // no reason phrase
    BOOST_REQUIRE(r);
    BOOST_TEST(r->status == 202U);
}

BOOST_AUTO_TEST_CASE(refuses_malformed_heads) {
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n") == RedfishError::truncated);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\nContent-Length: 0\n\n\r\n\r\n") ==
               RedfishError::bad_header);
    BOOST_TEST(error_of("HTTP/2 200 OK\r\n\r\n") == RedfishError::bad_status_line);
    BOOST_TEST(error_of("HTTP/1.1 20 OK\r\n\r\n") == RedfishError::bad_status_line);
    BOOST_TEST(error_of("HTTP/1.1 100 Continue\r\n\r\n") == RedfishError::bad_status_line);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n") == RedfishError::bad_header);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nBad Name: a\r\n\r\n") == RedfishError::bad_header);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nNoColon\r\n\r\n") == RedfishError::bad_header);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nETag: a\r\nETag: b\r\n\r\n") ==
               RedfishError::bad_header);
    BOOST_TEST(error_of(std::string(helm::max_reply_head + 1, 'x')) == RedfishError::too_large);
}

BOOST_AUTO_TEST_CASE(refuses_ambiguous_framing) {
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab") ==
               RedfishError::bad_content_length);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\na") ==
               RedfishError::bad_content_length);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab") ==
               RedfishError::bad_content_length);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab") ==
               RedfishError::truncated);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n") ==
               RedfishError::transfer_encoding);
    BOOST_TEST(error_of("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: "
                        "1\r\n\r\n0\r\n\r\n") == RedfishError::transfer_encoding);
    BOOST_TEST(error_of("HTTP/1.1 204 No Content\r\n\r\nx") == RedfishError::bad_content_length);
}

BOOST_AUTO_TEST_CASE(refuses_bad_chunks) {
    const std::string head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    BOOST_TEST(error_of(head + "zz\r\nab\r\n0\r\n\r\n") == RedfishError::bad_chunk);
    BOOST_TEST(error_of(head + "2\r\nabc\r\n0\r\n\r\n") == RedfishError::bad_chunk);
    BOOST_TEST(error_of(head + "2\r\nab\r\n0\r\n\r\nextra") == RedfishError::bad_chunk);
    BOOST_TEST(error_of(head + "2\r\nab\r\n") == RedfishError::truncated);
    BOOST_TEST(error_of(head + "fffffffff\r\n") == RedfishError::bad_chunk);
    BOOST_TEST(error_of(head + "ffffff\r\nab") == RedfishError::too_large);
}

BOOST_AUTO_TEST_CASE(body_limit) {
    const std::string text = "HTTP/1.1 200 OK\r\n\r\n" + std::string(100, 'x');
    const auto r = helm::parse_http_reply(std::as_bytes(std::span{text.data(), text.size()}), 99);
    BOOST_REQUIRE(!r);
    BOOST_TEST(r.error() == RedfishError::too_large);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(json)

BOOST_AUTO_TEST_CASE(parses_a_system) {
    const auto doc = helm::parse_json(idrac_system);
    BOOST_REQUIRE(doc);
    BOOST_TEST(doc->string_at("PowerState").value_or("") == "Off");
    const auto* name = doc->find("Name");
    BOOST_REQUIRE(name != nullptr);
    BOOST_TEST(name->text == "System \xc3\xa9 \xf0\x9f\x98\x80");
    const auto* mem = doc->find("MemorySummary");
    BOOST_REQUIRE(mem != nullptr);
    BOOST_TEST(mem->find("TotalSystemMemoryGiB")->text == "192.0e0");
    BOOST_TEST(static_cast<int>(mem->find("Status")->kind) ==
               static_cast<int>(helm::JsonValue::Kind::null));
}

BOOST_AUTO_TEST_CASE(scalars_and_escapes) {
    auto v = helm::parse_json(R"( ["a\"\\\/\b\f\n\r\t", -0.5E+3, true, false, null, {}, []] )");
    BOOST_REQUIRE(v);
    BOOST_TEST(v->items.size() == 7U);
    BOOST_TEST(v->items[0].text == "a\"\\/\b\f\n\r\t");
    BOOST_TEST(v->items[1].text == "-0.5E+3");
    BOOST_TEST(v->items[2].boolean);
    BOOST_TEST(!v->items[3].boolean);
}

BOOST_AUTO_TEST_CASE(refuses_bad_json) {
    for (const std::string_view bad : {
             R"({"a":1,"a":2})",  // duplicate key
             R"({"a":1,})",       // trailing comma
             R"([1 2])",          //
             "\"tab\tin\"",       // raw control byte
             R"("\x")",           // bad escape
             R"("\ud800")",       // lone high surrogate
             R"("\udc00")",       // lone low surrogate
             R"(01)",             // leading zero
             R"(1.)",             //
             R"(-)",              //
             R"(1e)",             //
             R"(tru)",            //
             R"({"a":1} x)",      // trailing bytes
             R"("unterminated)",  //
             "",                  //
         }) {
        BOOST_TEST_CONTEXT(bad) {
            const auto v = helm::parse_json(bad);
            BOOST_TEST(!v.has_value());
        }
    }
}

BOOST_AUTO_TEST_CASE(depth_limit) {
    const auto nest = [](std::size_t n) { return std::string(n, '[') + std::string(n, ']'); };
    BOOST_TEST(helm::parse_json(nest(helm::max_json_depth)).has_value());
    const auto v = helm::parse_json(nest(helm::max_json_depth + 1));
    BOOST_REQUIRE(!v);
    BOOST_TEST(v.error() == RedfishError::too_deep);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(resources)

BOOST_AUTO_TEST_CASE(system_fields) {
    const auto sys = helm::parse_system(idrac_system);
    BOOST_REQUIRE(sys);
    BOOST_TEST(sys->power_state == helm::RedfishPowerState::off);
    BOOST_TEST(sys->reset_target.value_or("") ==
               "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset");
    BOOST_TEST(sys->uefi_http_allowed.value_or(false));
}

BOOST_AUTO_TEST_CASE(system_without_optional_fields) {
    const auto sys = helm::parse_system(R"({"PowerState":"PoweringOn"})");
    BOOST_REQUIRE(sys);
    BOOST_TEST(sys->power_state == helm::RedfishPowerState::powering_on);
    BOOST_TEST(!sys->reset_target.has_value());
    BOOST_TEST(!sys->uefi_http_allowed.has_value());
    const auto no_http = helm::parse_system(
        R"({"PowerState":"On","Boot":{"BootSourceOverrideTarget@Redfish.AllowableValues":["Pxe"]}})");
    BOOST_REQUIRE(no_http);
    BOOST_REQUIRE(no_http->uefi_http_allowed.has_value());
    BOOST_TEST(!*no_http->uefi_http_allowed);
}

BOOST_AUTO_TEST_CASE(system_refusals) {
    BOOST_TEST(helm::parse_system(R"({})").error() == RedfishError::missing_field);
    BOOST_TEST(helm::parse_system(R"({"PowerState":1})").error() == RedfishError::missing_field);
    BOOST_TEST(helm::parse_system(R"({"PowerState":"Sleeping"})").error() ==
               RedfishError::bad_value);
    BOOST_TEST(helm::parse_system(R"([])").error() == RedfishError::missing_field);
    // A reset target that would inject into the request line.
    BOOST_TEST(
        helm::parse_system(
            R"({"PowerState":"On","Actions":{"#ComputerSystem.Reset":{"target":"/redfish/v1/x HTTP/1.1\r\nX: y"}}})")
            .error() == RedfishError::bad_value);
    BOOST_TEST(
        helm::parse_system(
            R"({"PowerState":"On","Actions":{"#ComputerSystem.Reset":{"target":"http://evil/redfish/v1"}}})")
            .error() == RedfishError::bad_value);
}

BOOST_AUTO_TEST_CASE(systems_collection) {
    const auto m = helm::parse_systems(
        R"({"Members":[{"@odata.id":"/redfish/v1/Systems/1"}],"Members@odata.count":1})");
    BOOST_REQUIRE(m);
    BOOST_REQUIRE(m->size() == 1U);
    BOOST_TEST(m->front() == "/redfish/v1/Systems/1");
    BOOST_TEST(helm::parse_systems(R"({"Members":{}})").error() == RedfishError::missing_field);
    BOOST_TEST(helm::parse_systems(R"({"Members":[{}]})").error() == RedfishError::missing_field);
    BOOST_TEST(helm::parse_systems(R"({"Members":[{"@odata.id":"/other"}]})").error() ==
               RedfishError::bad_value);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(requests)

BOOST_AUTO_TEST_CASE(paths) {
    BOOST_TEST(helm::valid_redfish_path("/redfish/v1"));
    BOOST_TEST(helm::valid_redfish_path("/redfish/v1/Systems/System.Embedded.1"));
    BOOST_TEST(helm::valid_redfish_path("/redfish/v1/Systems/a%20b"));
    BOOST_TEST(!helm::valid_redfish_path("/redfish/v10"));
    BOOST_TEST(!helm::valid_redfish_path("/redfish/v1/a b"));
    BOOST_TEST(!helm::valid_redfish_path("/redfish/v1/a?x=1"));
    BOOST_TEST(!helm::valid_redfish_path("/redfish/v1/a#x"));
    BOOST_TEST(!helm::valid_redfish_path("/redfish/v1/%zz"));
    BOOST_TEST(
        !helm::valid_redfish_path("/redfish/v1/" + std::string(helm::max_redfish_path, 'a')));
}

BOOST_AUTO_TEST_CASE(base64) {
    const auto enc = [](std::string_view s) {
        return helm::base64_encode(std::as_bytes(std::span{s.data(), s.size()}));
    };
    BOOST_TEST(enc("") == "");
    BOOST_TEST(enc("f") == "Zg==");
    BOOST_TEST(enc("fo") == "Zm8=");
    BOOST_TEST(enc("foo") == "Zm9v");
    BOOST_TEST(enc("root:calvin") == "cm9vdDpjYWx2aW4=");
}

BOOST_AUTO_TEST_CASE(builds_a_patch) {
    const auto req = helm::build_request({.verb = helm::HttpVerb::patch,
                                          .host = "10.0.0.5",
                                          .path = "/redfish/v1/Systems/1",
                                          .username = "root",
                                          .password = "calvin",
                                          .body = "{}",
                                          .if_match = "W/\"7\""});
    BOOST_TEST(req ==
               "PATCH /redfish/v1/Systems/1 HTTP/1.1\r\n"
               "Host: 10.0.0.5\r\n"
               "Accept: application/json\r\n"
               "OData-Version: 4.0\r\n"
               "Authorization: Basic cm9vdDpjYWx2aW4=\r\n"
               "If-Match: W/\"7\"\r\n"
               "Content-Type: application/json\r\n"
               "Content-Length: 2\r\n"
               "Connection: close\r\n\r\n{}");
}

BOOST_AUTO_TEST_CASE(refuses_fields_that_break_a_request) {
    const helm::RedfishRequest good{.verb = helm::HttpVerb::get,
                                    .host = "bmc",
                                    .path = "/redfish/v1/Systems",
                                    .username = "u",
                                    .password = "p",
                                    .body = {},
                                    .if_match = {}};
    BOOST_TEST(!helm::build_request(good).empty());
    auto r = good;
    r.path = "/redfish/v1/x\r\nX: y";
    BOOST_TEST(helm::build_request(r).empty());
    r = good;
    r.host = "bmc\r\nX: y";
    BOOST_TEST(helm::build_request(r).empty());
    r = good;
    r.username = "a:b";
    BOOST_TEST(helm::build_request(r).empty());
    r = good;
    r.if_match = "a\nb";
    BOOST_TEST(helm::build_request(r).empty());
    r = good;
    r.host = "";
    BOOST_TEST(helm::build_request(r).empty());
}

BOOST_AUTO_TEST_SUITE_END()
