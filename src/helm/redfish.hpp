// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The wire half of helm's Redfish client (.kiro/specs/dpu-profiles/
// Requirement 3, design "Host power and boot on a BlueField-2"). Pure
// functions, no sockets: RedfishPower (host_power.hpp) runs them over a
// TLS connection to the server's BMC.
//
// The BMC is outside helm's trust boundary for parsing (it is a separate
// computer on the control VLAN, often running old firmware), so everything
// it sends is parsed strictly and fuzzed (fuzz/fuzz_redfish.cpp):
//
//   parse_http_reply   one whole HTTP/1.1 response, read until the BMC
//                      closed the connection (helm sends "Connection:
//                      close" on every request). The head is at most
//                      max_reply_head bytes, CRLF only, no obsolete line
//                      folding; the body is Content-Length delimited,
//                      chunked, or the rest of the bytes. A response with
//                      both Content-Length and Transfer-Encoding, or any
//                      coding but "chunked", is refused, as are bytes past
//                      a delimited body. 1xx interim responses are refused:
//                      helm never sends Expect.
//   parse_json         RFC 8259 JSON into a small tree, at most
//                      max_json_depth deep. Duplicate object keys are
//                      refused, so two readers can never disagree on a
//                      value; strings must be valid escapes with no raw
//                      control characters; numbers are checked against the
//                      grammar and kept as text (helm reads none).
//   parse_systems      the ComputerSystem collection's member paths.
//   parse_system       a ComputerSystem: PowerState, the Reset action's
//                      target, whether UefiHttp is an allowed boot
//                      override target, its Bios resource, and
//                      LastResetCause (the cold start reads AC loss
//                      from it on a BlueField-2).
//   parse_bios         a Bios resource (bluefield2-control-card
//                      Requirement 3.2): its Attributes as text (strings
//                      as they are, numbers as their lexeme, booleans
//                      true/false, null empty; an array or object value
//                      is refused) and the settings object pending
//                      changes go to (@Redfish.Settings).
//   bios_settings_body the PATCH body that stages attributes for the next
//                      boot (@Redfish.SettingsApplyTime OnReset).
//   parse_boot_option  a BootOption (helm-kvm-guests task 10d): its
//                      BootOptionReference and DisplayName. The
//                      ComputerSystem's Boot.BootOrder and BootOptions
//                      link come with parse_system; a BootOrder that is
//                      not a list of BootOptionReferences is ignored
//                      (nullopt) rather than failing the power calls.
//   helm_first_boot_order  the BootOrder with the named options first.
//   boot_order_body    the PATCH body that sets Boot.BootOrder.
//
// Every path taken from a BMC reply goes back into a request line, so it
// must start with "/redfish/v1/", be at most max_redfish_path bytes, and
// hold only RFC 3986 path characters (no space, CR, LF, '?' or '#').
//
// build_request writes one request with HTTP Basic authentication. The
// result holds the password (base64), so callers wipe it once sent.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ak::helm {

inline constexpr std::size_t max_reply_head = 16U * 1024U;
inline constexpr std::size_t max_reply_bytes = 1024U * 1024U;
inline constexpr std::size_t max_json_depth = 32;
inline constexpr std::size_t max_redfish_path = 256;

enum class RedfishError : std::uint8_t {
    truncated,  // the reply ended inside its head or a delimited body
    too_large,  // head or body over its limit
    bad_status_line,
    bad_header,          // malformed line, bare LF, folding, bad field name
    bad_content_length,  // not digits, two values, or bytes past the body
    bad_chunk,           // a malformed chunk size, or a chunk not followed by CRLF
    transfer_encoding,   // a coding other than chunked, or with Content-Length
    bad_json,
    too_deep,       // JSON nested past max_json_depth
    missing_field,  // a field Redfish requires is absent or of the wrong type
    bad_value,      // a field holds a value helm does not accept
};

[[nodiscard]] auto to_string(RedfishError e) noexcept -> const char*;

// ---- HTTP -------------------------------------------------------------------

struct HttpReply {
    unsigned status{0};
    std::string body;
    std::optional<std::string> etag;  // for If-Match on a PATCH
};

// `raw` is every byte the BMC sent before it closed the connection.
[[nodiscard]] auto parse_http_reply(std::span<const std::byte> raw,
                                    std::size_t max_body = max_reply_bytes)
    -> std::expected<HttpReply, RedfishError>;

enum class HttpVerb : std::uint8_t {
    get,
    post,
    patch,
};

struct RedfishRequest {
    HttpVerb verb{HttpVerb::get};
    std::string_view host;  // the Host header: name or address, with ":port" if not 443
    std::string_view path;
    std::string_view username;
    std::string_view password;
    std::string_view body;      // JSON, POST and PATCH only
    std::string_view if_match;  // empty: none
};

// Empty if a field would break the request (CR, LF or a non-path byte in
// the path, a control byte in the host, username or If-Match, or ':' in
// the username, which Basic authentication cannot carry).
[[nodiscard]] auto build_request(const RedfishRequest& r) -> std::string;

[[nodiscard]] auto base64_encode(std::span<const std::byte> bytes) -> std::string;

// True if `path` may be placed in a request line (see above).
[[nodiscard]] auto valid_redfish_path(std::string_view path) noexcept -> bool;

// ---- JSON -------------------------------------------------------------------

struct JsonValue {
    enum class Kind : std::uint8_t {
        null,
        boolean,
        number,
        string,
        array,
        object,
    };

    Kind kind{Kind::null};
    bool boolean{false};
    std::string text;               // a string's value, or a number's lexeme
    std::vector<std::string> keys;  // object member names, in order
    std::vector<JsonValue> items;   // array elements, or object member values

    // An object's member, or null if absent (or this is not an object).
    [[nodiscard]] auto find(std::string_view key) const noexcept -> const JsonValue*;
    // An object's string member, or nullopt.
    [[nodiscard]] auto string_at(std::string_view key) const -> std::optional<std::string_view>;
};

[[nodiscard]] auto parse_json(std::string_view text) -> std::expected<JsonValue, RedfishError>;

// ---- Redfish resources ------------------------------------------------------

enum class RedfishPowerState : std::uint8_t {
    off,
    on,
    powering_on,
    powering_off,
    paused,
};

[[nodiscard]] auto to_string(RedfishPowerState s) noexcept -> const char*;

struct RedfishSystem {
    RedfishPowerState power_state{RedfishPowerState::off};
    std::optional<std::string> reset_target;  // Actions/#ComputerSystem.Reset/target
    // nullopt: the BMC does not list the allowed override targets.
    std::optional<bool> uefi_http_allowed;
    std::optional<std::string> bios;  // Bios/@odata.id
    // LastResetCause (ComputerSystem v1.23): why the host last started.
    // nullopt: the BMC does not say.
    std::optional<std::string> last_reset_cause;
    // Boot.BootOrder, each a BootOptionReference ("Boot" and 4 hex
    // digits), at most max_redfish_boot_order. nullopt: absent or not that.
    std::optional<std::vector<std::string>> boot_order;
    std::optional<std::string> boot_options;  // Boot.BootOptions/@odata.id
};

inline constexpr std::size_t max_redfish_boot_order = 64;
inline constexpr std::size_t max_boot_display_name = 128;

// "Boot" and exactly 4 hex digits: a UEFI Boot#### variable's name.
[[nodiscard]] auto valid_boot_reference(std::string_view ref) noexcept -> bool;

struct RedfishBootOption {
    std::string reference;     // BootOptionReference
    std::string display_name;  // DisplayName, empty if absent
    friend auto operator==(const RedfishBootOption&, const RedfishBootOption&) -> bool = default;
};

[[nodiscard]] auto parse_boot_option(std::string_view body)
    -> std::expected<RedfishBootOption, RedfishError>;

// `order` with the options named `first` (by DisplayName, in that order)
// moved to its front, the rest kept in their order. nullopt: an option
// in `first` is not in `options`, or its reference is not in `order`
// (the firmware would not boot it, so nothing is changed).
[[nodiscard]] auto helm_first_boot_order(std::span<const std::string> order,
                                         std::span<const RedfishBootOption> options,
                                         std::span<const std::string_view> first)
    -> std::optional<std::vector<std::string>>;

// {"Boot":{"BootOrder":[...]}}. Empty if a reference is not valid.
[[nodiscard]] auto boot_order_body(std::span<const std::string> order) -> std::string;

inline constexpr std::size_t max_bios_attributes = 4096;
inline constexpr std::size_t max_bios_name = 64;

struct RedfishBios {
    std::map<std::string, std::string, std::less<>> attributes;
    std::optional<std::string> settings;  // @Redfish.Settings/SettingsObject/@odata.id
};

[[nodiscard]] auto parse_bios(std::string_view body) -> std::expected<RedfishBios, RedfishError>;

// One attribute to stage. A number goes out as a JSON number, so its
// value must be decimal digits.
struct BiosSetting {
    std::string name;
    std::string value;
    bool number{false};
    friend auto operator==(const BiosSetting&, const BiosSetting&) -> bool = default;
};

// Empty if a name is empty, too long or not [A-Za-z0-9_.], a value holds
// a control byte, or a number is not digits.
[[nodiscard]] auto bios_settings_body(std::span<const BiosSetting> settings) -> std::string;

// A collection's member paths: the ComputerSystems (/redfish/v1/Systems)
// or a system's BootOptions.
[[nodiscard]] auto parse_systems(std::string_view body)
    -> std::expected<std::vector<std::string>, RedfishError>;

[[nodiscard]] auto parse_system(std::string_view body)
    -> std::expected<RedfishSystem, RedfishError>;

}  // namespace ak::helm
