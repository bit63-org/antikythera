// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/redfish.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace ak::helm {

auto to_string(RedfishError e) noexcept -> const char* {
    switch (e) {
        case RedfishError::truncated:
            return "truncated";
        case RedfishError::too_large:
            return "too large";
        case RedfishError::bad_status_line:
            return "bad status line";
        case RedfishError::bad_header:
            return "bad header";
        case RedfishError::bad_content_length:
            return "bad content length";
        case RedfishError::bad_chunk:
            return "bad chunk";
        case RedfishError::transfer_encoding:
            return "unsupported transfer encoding";
        case RedfishError::bad_json:
            return "bad json";
        case RedfishError::too_deep:
            return "json too deep";
        case RedfishError::missing_field:
            return "missing field";
        case RedfishError::bad_value:
            return "bad value";
    }
    return "unknown";
}

auto to_string(RedfishPowerState s) noexcept -> const char* {
    switch (s) {
        case RedfishPowerState::off:
            return "off";
        case RedfishPowerState::on:
            return "on";
        case RedfishPowerState::powering_on:
            return "powering on";
        case RedfishPowerState::powering_off:
            return "powering off";
        case RedfishPowerState::paused:
            return "paused";
    }
    return "unknown";
}

namespace {

constexpr std::string_view crlf = "\r\n";

auto lower(char c) noexcept -> char {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

auto iequals(std::string_view a, std::string_view b) noexcept -> bool {
    return a.size() == b.size() &&
           std::ranges::equal(a, b, [](char x, char y) { return lower(x) == lower(y); });
}

auto is_digit(char c) noexcept -> bool {
    return c >= '0' && c <= '9';
}

// RFC 9110 tchar.
auto is_tchar(char c) noexcept -> bool {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || is_digit(c)) {
        return true;
    }
    return std::string_view{"!#$%&'*+-.^_`|~"}.find(c) != std::string_view::npos;
}

auto is_ctl(char c) noexcept -> bool {
    const auto u = static_cast<unsigned char>(c);
    return u < 0x20 || u == 0x7f;
}

auto trim_ows(std::string_view v) noexcept -> std::string_view {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
        v.remove_prefix(1);
    }
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) {
        v.remove_suffix(1);
    }
    return v;
}

// Decimal digits only, no overflow past `max`.
auto parse_decimal(std::string_view v, std::uint64_t max) noexcept -> std::optional<std::uint64_t> {
    if (v.empty() || v.size() > 20) {
        return std::nullopt;
    }
    std::uint64_t n = 0;
    for (const char c : v) {
        if (!is_digit(c)) {
            return std::nullopt;
        }
        const auto d = static_cast<std::uint64_t>(c - '0');
        if (n > (max - d) / 10) {
            return std::nullopt;
        }
        n = n * 10 + d;
    }
    return n;
}

auto hex_value(char c) noexcept -> int {
    if (is_digit(c)) {
        return c - '0';
    }
    const char l = lower(c);
    if (l >= 'a' && l <= 'f') {
        return l - 'a' + 10;
    }
    return -1;
}

// Decodes a chunked body that starts at the front of `in`. The whole
// message must end at the trailer's blank line.
auto dechunk(std::string_view in, std::size_t max_body)
    -> std::expected<std::string, RedfishError> {
    std::string out;
    for (;;) {
        const auto eol = in.find(crlf);
        if (eol == std::string_view::npos) {
            return std::unexpected(in.size() > 64 ? RedfishError::bad_chunk
                                                  : RedfishError::truncated);
        }
        auto size_text = in.substr(0, eol);
        // Chunk extensions are allowed and ignored.
        if (const auto semi = size_text.find(';'); semi != std::string_view::npos) {
            if (size_text.substr(semi).find_first_of("\r\n") != std::string_view::npos) {
                return std::unexpected(RedfishError::bad_chunk);
            }
            size_text = size_text.substr(0, semi);
        }
        size_text = trim_ows(size_text);
        if (size_text.empty() || size_text.size() > 8) {
            return std::unexpected(RedfishError::bad_chunk);
        }
        std::size_t size = 0;
        for (const char c : size_text) {
            const int v = hex_value(c);
            if (v < 0) {
                return std::unexpected(RedfishError::bad_chunk);
            }
            size = size * 16 + static_cast<std::size_t>(v);
        }
        in.remove_prefix(eol + crlf.size());
        if (size == 0) {
            break;
        }
        if (size > max_body - out.size()) {
            return std::unexpected(RedfishError::too_large);
        }
        if (in.size() < size + crlf.size()) {
            return std::unexpected(RedfishError::truncated);
        }
        if (in.substr(size, crlf.size()) != crlf) {
            return std::unexpected(RedfishError::bad_chunk);
        }
        out.append(in.substr(0, size));
        in.remove_prefix(size + crlf.size());
    }
    // Trailer fields, then the blank line; nothing after it.
    for (;;) {
        const auto eol = in.find(crlf);
        if (eol == std::string_view::npos) {
            return std::unexpected(RedfishError::truncated);
        }
        const auto line = in.substr(0, eol);
        in.remove_prefix(eol + crlf.size());
        if (line.empty()) {
            break;
        }
        const auto colon = line.find(':');
        if (colon == 0 || colon == std::string_view::npos ||
            !std::ranges::all_of(line.substr(0, colon), is_tchar)) {
            return std::unexpected(RedfishError::bad_chunk);
        }
    }
    if (!in.empty()) {
        return std::unexpected(RedfishError::bad_chunk);
    }
    return out;
}

}  // namespace

// ---- HTTP -------------------------------------------------------------------

auto parse_http_reply(std::span<const std::byte> raw, std::size_t max_body)
    -> std::expected<HttpReply, RedfishError> {
    const std::string_view text{reinterpret_cast<const char*>(raw.data()), raw.size()};
    const auto head_end = text.substr(0, max_reply_head).find("\r\n\r\n");
    if (head_end == std::string_view::npos) {
        return std::unexpected(text.size() >= max_reply_head ? RedfishError::too_large
                                                             : RedfishError::truncated);
    }
    const auto head = text.substr(0, head_end + crlf.size());  // every line keeps its CRLF
    auto rest = text.substr(head_end + 4);
    // A bare LF anywhere in the head is refused (no LF-only line endings).
    for (std::size_t i = 0; i < head.size(); ++i) {
        if (head[i] == '\n' && (i == 0 || head[i - 1] != '\r')) {
            return std::unexpected(RedfishError::bad_header);
        }
        if (head[i] == '\r' && (i + 1 >= head.size() || head[i + 1] != '\n')) {
            return std::unexpected(RedfishError::bad_header);
        }
    }

    auto lines = head;
    const auto first_eol = lines.find(crlf);
    const auto status_line = lines.substr(0, first_eol);
    lines.remove_prefix(first_eol + crlf.size());

    // "HTTP/1.x NNN reason"
    if (status_line.size() < 12 || !status_line.starts_with("HTTP/1.") ||
        (status_line[7] != '0' && status_line[7] != '1') || status_line[8] != ' ' ||
        !is_digit(status_line[9]) || !is_digit(status_line[10]) || !is_digit(status_line[11]) ||
        (status_line.size() > 12 && status_line[12] != ' ')) {
        return std::unexpected(RedfishError::bad_status_line);
    }
    HttpReply reply;
    reply.status = static_cast<unsigned>(status_line[9] - '0') * 100U +
                   static_cast<unsigned>(status_line[10] - '0') * 10U +
                   static_cast<unsigned>(status_line[11] - '0');
    if (reply.status < 200) {
        return std::unexpected(RedfishError::bad_status_line);
    }
    for (const char c : status_line.substr(12)) {
        if (is_ctl(c) && c != '\t') {
            return std::unexpected(RedfishError::bad_status_line);
        }
    }

    std::optional<std::uint64_t> content_length;
    bool chunked = false;
    while (!lines.empty()) {
        const auto eol = lines.find(crlf);
        const auto line = lines.substr(0, eol);
        lines.remove_prefix(eol + crlf.size());
        if (line.empty()) {
            break;
        }
        if (line.front() == ' ' || line.front() == '\t') {
            return std::unexpected(RedfishError::bad_header);  // obsolete folding
        }
        const auto colon = line.find(':');
        if (colon == 0 || colon == std::string_view::npos) {
            return std::unexpected(RedfishError::bad_header);
        }
        const auto name = line.substr(0, colon);
        if (!std::ranges::all_of(name, is_tchar)) {
            return std::unexpected(RedfishError::bad_header);
        }
        const auto value = trim_ows(line.substr(colon + 1));
        if (std::ranges::any_of(value, [](char c) { return is_ctl(c) && c != '\t'; })) {
            return std::unexpected(RedfishError::bad_header);
        }
        if (iequals(name, "content-length")) {
            const auto n = parse_decimal(value, max_reply_bytes * 16);
            if (!n || (content_length && *content_length != *n)) {
                return std::unexpected(RedfishError::bad_content_length);
            }
            content_length = n;
        } else if (iequals(name, "transfer-encoding")) {
            if (chunked || !iequals(value, "chunked")) {
                return std::unexpected(RedfishError::transfer_encoding);
            }
            chunked = true;
        } else if (iequals(name, "etag")) {
            if (reply.etag) {
                return std::unexpected(RedfishError::bad_header);
            }
            reply.etag = std::string{value};
        }
    }
    if (chunked && content_length) {
        return std::unexpected(RedfishError::transfer_encoding);
    }

    // 204 and 304 carry no body whatever the fields say.
    if (reply.status == 204 || reply.status == 304) {
        if (!rest.empty()) {
            return std::unexpected(RedfishError::bad_content_length);
        }
        return reply;
    }
    if (chunked) {
        auto body = dechunk(rest, max_body);
        if (!body) {
            return std::unexpected(body.error());
        }
        reply.body = std::move(*body);
        return reply;
    }
    if (content_length) {
        if (*content_length > max_body) {
            return std::unexpected(RedfishError::too_large);
        }
        if (rest.size() < *content_length) {
            return std::unexpected(RedfishError::truncated);
        }
        if (rest.size() > *content_length) {
            return std::unexpected(RedfishError::bad_content_length);
        }
        reply.body = std::string{rest};
        return reply;
    }
    if (rest.size() > max_body) {
        return std::unexpected(RedfishError::too_large);
    }
    reply.body = std::string{rest};
    return reply;
}

auto valid_redfish_path(std::string_view path) noexcept -> bool {
    if (path.size() > max_redfish_path || !path.starts_with("/redfish/v1")) {
        return false;
    }
    if (path.size() > 11 && path[11] != '/') {
        return false;
    }
    // RFC 3986 pchar and '/': unreserved, sub-delims, ':', '@', and
    // percent-encoding.
    for (std::size_t i = 0; i < path.size(); ++i) {
        const char c = path[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || is_digit(c)) {
            continue;
        }
        if (std::string_view{"-._~!$&'()*+,;=:@/"}.find(c) != std::string_view::npos) {
            continue;
        }
        if (c == '%' && i + 2 < path.size() && hex_value(path[i + 1]) >= 0 &&
            hex_value(path[i + 2]) >= 0) {
            i += 2;
            continue;
        }
        return false;
    }
    return true;
}

auto base64_encode(std::span<const std::byte> bytes) -> std::string {
    static constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 3 <= bytes.size(); i += 3) {
        const auto n = (std::to_integer<std::uint32_t>(bytes[i]) << 16U) |
                       (std::to_integer<std::uint32_t>(bytes[i + 1]) << 8U) |
                       std::to_integer<std::uint32_t>(bytes[i + 2]);
        out.push_back(alphabet[(n >> 18U) & 0x3fU]);
        out.push_back(alphabet[(n >> 12U) & 0x3fU]);
        out.push_back(alphabet[(n >> 6U) & 0x3fU]);
        out.push_back(alphabet[n & 0x3fU]);
    }
    const auto left = bytes.size() - i;
    if (left > 0) {
        std::uint32_t n = std::to_integer<std::uint32_t>(bytes[i]) << 16U;
        if (left == 2) {
            n |= std::to_integer<std::uint32_t>(bytes[i + 1]) << 8U;
        }
        out.push_back(alphabet[(n >> 18U) & 0x3fU]);
        out.push_back(alphabet[(n >> 12U) & 0x3fU]);
        out.push_back(left == 2 ? alphabet[(n >> 6U) & 0x3fU] : '=');
        out.push_back('=');
    }
    return out;
}

auto build_request(const RedfishRequest& r) -> std::string {
    const auto has_ctl = [](std::string_view s) { return std::ranges::any_of(s, is_ctl); };
    if (!valid_redfish_path(r.path) || r.host.empty() || has_ctl(r.host) ||
        r.host.find(' ') != std::string_view::npos || has_ctl(r.username) ||
        r.username.find(':') != std::string_view::npos || has_ctl(r.password) ||
        has_ctl(r.if_match)) {
        return {};
    }
    std::string_view verb = "GET";
    bool body = false;
    switch (r.verb) {
        case HttpVerb::get:
            break;
        case HttpVerb::post:
            verb = "POST";
            body = true;
            break;
        case HttpVerb::patch:
            verb = "PATCH";
            body = true;
            break;
    }
    std::string credentials;
    credentials.reserve(r.username.size() + 1 + r.password.size());
    credentials.append(r.username).append(":").append(r.password);
    auto token = base64_encode(std::as_bytes(std::span{credentials}));
    std::ranges::fill(credentials, '\0');

    std::string out;
    out.reserve(256 + r.path.size() + token.size() + r.body.size());
    out.append(verb).append(" ").append(r.path).append(" HTTP/1.1\r\n");
    out.append("Host: ").append(r.host).append(crlf);
    out.append("Accept: application/json\r\n");
    out.append("OData-Version: 4.0\r\n");
    out.append("Authorization: Basic ").append(token).append(crlf);
    std::ranges::fill(token, '\0');
    if (!r.if_match.empty()) {
        out.append("If-Match: ").append(r.if_match).append(crlf);
    }
    if (body) {
        out.append("Content-Type: application/json\r\n");
        out.append("Content-Length: ").append(std::to_string(r.body.size())).append(crlf);
    }
    out.append("Connection: close\r\n\r\n");
    if (body) {
        out.append(r.body);
    }
    return out;
}

// ---- JSON -------------------------------------------------------------------

auto JsonValue::find(std::string_view key) const noexcept -> const JsonValue* {
    if (kind != Kind::object) {
        return nullptr;
    }
    for (std::size_t i = 0; i < keys.size(); ++i) {
        if (keys[i] == key) {
            return &items[i];
        }
    }
    return nullptr;
}

auto JsonValue::string_at(std::string_view key) const -> std::optional<std::string_view> {
    const auto* v = find(key);
    if (v == nullptr || v->kind != Kind::string) {
        return std::nullopt;
    }
    return std::string_view{v->text};
}

namespace {

class JsonParser {
public:
    explicit JsonParser(std::string_view text) noexcept : _text{text} {}

    auto parse() -> std::expected<JsonValue, RedfishError> {
        auto v = value(0);
        if (!v) {
            return v;
        }
        skip_ws();
        if (_pos != _text.size()) {
            return std::unexpected(RedfishError::bad_json);
        }
        return v;
    }

private:
    auto skip_ws() noexcept -> void {
        while (_pos < _text.size() && (_text[_pos] == ' ' || _text[_pos] == '\t' ||
                                       _text[_pos] == '\n' || _text[_pos] == '\r')) {
            ++_pos;
        }
    }

    auto literal(std::string_view word) noexcept -> bool {
        if (_text.substr(_pos, word.size()) != word) {
            return false;
        }
        _pos += word.size();
        return true;
    }

    auto value(std::size_t depth) -> std::expected<JsonValue, RedfishError> {
        if (depth >= max_json_depth) {
            return std::unexpected(RedfishError::too_deep);
        }
        skip_ws();
        if (_pos >= _text.size()) {
            return std::unexpected(RedfishError::bad_json);
        }
        JsonValue v;
        const char c = _text[_pos];
        switch (c) {
            case '{':
                return object(depth);
            case '[':
                return array(depth);
            case '"': {
                auto s = string();
                if (!s) {
                    return std::unexpected(s.error());
                }
                v.kind = JsonValue::Kind::string;
                v.text = std::move(*s);
                return v;
            }
            case 't':
            case 'f':
                if (literal("true")) {
                    v.kind = JsonValue::Kind::boolean;
                    v.boolean = true;
                    return v;
                }
                if (literal("false")) {
                    v.kind = JsonValue::Kind::boolean;
                    return v;
                }
                return std::unexpected(RedfishError::bad_json);
            case 'n':
                if (literal("null")) {
                    return v;
                }
                return std::unexpected(RedfishError::bad_json);
            default:
                return number();
        }
    }

    auto object(std::size_t depth) -> std::expected<JsonValue, RedfishError> {
        JsonValue v;
        v.kind = JsonValue::Kind::object;
        ++_pos;  // '{'
        skip_ws();
        if (_pos < _text.size() && _text[_pos] == '}') {
            ++_pos;
            return v;
        }
        for (;;) {
            skip_ws();
            if (_pos >= _text.size() || _text[_pos] != '"') {
                return std::unexpected(RedfishError::bad_json);
            }
            auto key = string();
            if (!key) {
                return std::unexpected(key.error());
            }
            if (std::ranges::find(v.keys, *key) != v.keys.end()) {
                return std::unexpected(RedfishError::bad_json);  // duplicate key
            }
            skip_ws();
            if (_pos >= _text.size() || _text[_pos] != ':') {
                return std::unexpected(RedfishError::bad_json);
            }
            ++_pos;
            auto member = value(depth + 1);
            if (!member) {
                return member;
            }
            v.keys.push_back(std::move(*key));
            v.items.push_back(std::move(*member));
            skip_ws();
            if (_pos >= _text.size()) {
                return std::unexpected(RedfishError::bad_json);
            }
            if (_text[_pos] == ',') {
                ++_pos;
                continue;
            }
            if (_text[_pos] == '}') {
                ++_pos;
                return v;
            }
            return std::unexpected(RedfishError::bad_json);
        }
    }

    auto array(std::size_t depth) -> std::expected<JsonValue, RedfishError> {
        JsonValue v;
        v.kind = JsonValue::Kind::array;
        ++_pos;  // '['
        skip_ws();
        if (_pos < _text.size() && _text[_pos] == ']') {
            ++_pos;
            return v;
        }
        for (;;) {
            auto item = value(depth + 1);
            if (!item) {
                return item;
            }
            v.items.push_back(std::move(*item));
            skip_ws();
            if (_pos >= _text.size()) {
                return std::unexpected(RedfishError::bad_json);
            }
            if (_text[_pos] == ',') {
                ++_pos;
                continue;
            }
            if (_text[_pos] == ']') {
                ++_pos;
                return v;
            }
            return std::unexpected(RedfishError::bad_json);
        }
    }

    auto hex4() noexcept -> std::optional<std::uint32_t> {
        if (_text.size() - _pos < 4) {
            return std::nullopt;
        }
        std::uint32_t n = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            const int h = hex_value(_text[_pos + i]);
            if (h < 0) {
                return std::nullopt;
            }
            n = n * 16 + static_cast<std::uint32_t>(h);
        }
        _pos += 4;
        return n;
    }

    static auto append_utf8(std::string& out, std::uint32_t cp) -> void {
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xc0U | (cp >> 6U)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3fU)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xe0U | (cp >> 12U)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3fU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3fU)));
        } else {
            out.push_back(static_cast<char>(0xf0U | (cp >> 18U)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3fU)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3fU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3fU)));
        }
    }

    auto string() -> std::expected<std::string, RedfishError> {
        ++_pos;  // '"'
        std::string out;
        while (_pos < _text.size()) {
            const char c = _text[_pos++];
            if (c == '"') {
                return out;
            }
            if (static_cast<unsigned char>(c) < 0x20) {
                return std::unexpected(RedfishError::bad_json);
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (_pos >= _text.size()) {
                break;
            }
            const char e = _text[_pos++];
            switch (e) {
                case '"':
                case '\\':
                case '/':
                    out.push_back(e);
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                case 'u': {
                    auto cp = hex4();
                    if (!cp) {
                        return std::unexpected(RedfishError::bad_json);
                    }
                    if (*cp >= 0xdc00 && *cp <= 0xdfff) {
                        return std::unexpected(RedfishError::bad_json);  // lone low surrogate
                    }
                    if (*cp >= 0xd800 && *cp <= 0xdbff) {
                        if (_text.substr(_pos, 2) != "\\u") {
                            return std::unexpected(RedfishError::bad_json);
                        }
                        _pos += 2;
                        auto low = hex4();
                        if (!low || *low < 0xdc00 || *low > 0xdfff) {
                            return std::unexpected(RedfishError::bad_json);
                        }
                        cp = 0x10000 + ((*cp - 0xd800) << 10U) + (*low - 0xdc00);
                    }
                    append_utf8(out, *cp);
                    break;
                }
                default:
                    return std::unexpected(RedfishError::bad_json);
            }
        }
        return std::unexpected(RedfishError::bad_json);
    }

    auto number() -> std::expected<JsonValue, RedfishError> {
        const auto start = _pos;
        const auto digits = [this] {
            const auto from = _pos;
            while (_pos < _text.size() && is_digit(_text[_pos])) {
                ++_pos;
            }
            return _pos - from;
        };
        if (_pos < _text.size() && _text[_pos] == '-') {
            ++_pos;
        }
        if (_pos >= _text.size()) {
            return std::unexpected(RedfishError::bad_json);
        }
        if (_text[_pos] == '0') {
            ++_pos;
        } else if (digits() == 0) {
            return std::unexpected(RedfishError::bad_json);
        }
        if (_pos < _text.size() && _text[_pos] == '.') {
            ++_pos;
            if (digits() == 0) {
                return std::unexpected(RedfishError::bad_json);
            }
        }
        if (_pos < _text.size() && (_text[_pos] == 'e' || _text[_pos] == 'E')) {
            ++_pos;
            if (_pos < _text.size() && (_text[_pos] == '+' || _text[_pos] == '-')) {
                ++_pos;
            }
            if (digits() == 0) {
                return std::unexpected(RedfishError::bad_json);
            }
        }
        JsonValue v;
        v.kind = JsonValue::Kind::number;
        v.text = std::string{_text.substr(start, _pos - start)};
        return v;
    }

    std::string_view _text;
    std::size_t _pos{0};
};

}  // namespace

auto parse_json(std::string_view text) -> std::expected<JsonValue, RedfishError> {
    if (text.size() > max_reply_bytes) {
        return std::unexpected(RedfishError::too_large);
    }
    return JsonParser{text}.parse();
}

// ---- Redfish resources ------------------------------------------------------

auto parse_systems(std::string_view body) -> std::expected<std::vector<std::string>, RedfishError> {
    auto doc = parse_json(body);
    if (!doc) {
        return std::unexpected(doc.error());
    }
    const auto* members = doc->find("Members");
    if (members == nullptr || members->kind != JsonValue::Kind::array) {
        return std::unexpected(RedfishError::missing_field);
    }
    std::vector<std::string> out;
    for (const auto& m : members->items) {
        const auto id = m.string_at("@odata.id");
        if (!id) {
            return std::unexpected(RedfishError::missing_field);
        }
        if (!valid_redfish_path(*id)) {
            return std::unexpected(RedfishError::bad_value);
        }
        out.emplace_back(*id);
    }
    return out;
}

auto parse_system(std::string_view body) -> std::expected<RedfishSystem, RedfishError> {
    auto doc = parse_json(body);
    if (!doc) {
        return std::unexpected(doc.error());
    }
    if (doc->kind != JsonValue::Kind::object) {
        return std::unexpected(RedfishError::missing_field);
    }
    RedfishSystem sys;
    const auto state = doc->string_at("PowerState");
    if (!state) {
        return std::unexpected(RedfishError::missing_field);
    }
    static constexpr std::array<std::pair<std::string_view, RedfishPowerState>, 5> states{{
        {"Off", RedfishPowerState::off},
        {"On", RedfishPowerState::on},
        {"PoweringOn", RedfishPowerState::powering_on},
        {"PoweringOff", RedfishPowerState::powering_off},
        {"Paused", RedfishPowerState::paused},
    }};
    const auto* it =
        std::ranges::find(states, *state, &std::pair<std::string_view, RedfishPowerState>::first);
    if (it == states.end()) {
        return std::unexpected(RedfishError::bad_value);
    }
    sys.power_state = it->second;

    if (const auto* actions = doc->find("Actions"); actions != nullptr) {
        if (const auto* reset = actions->find("#ComputerSystem.Reset"); reset != nullptr) {
            if (const auto target = reset->string_at("target"); target) {
                if (!valid_redfish_path(*target)) {
                    return std::unexpected(RedfishError::bad_value);
                }
                sys.reset_target = std::string{*target};
            }
        }
    }
    if (const auto* boot = doc->find("Boot"); boot != nullptr) {
        const auto* allowed = boot->find("BootSourceOverrideTarget@Redfish.AllowableValues");
        if (allowed != nullptr && allowed->kind == JsonValue::Kind::array) {
            sys.uefi_http_allowed = std::ranges::any_of(allowed->items, [](const JsonValue& v) {
                return v.kind == JsonValue::Kind::string && v.text == "UefiHttp";
            });
        }
    }
    if (const auto cause = doc->string_at("LastResetCause"); cause) {
        sys.last_reset_cause = std::string{*cause};
    }
    if (const auto* bios = doc->find("Bios"); bios != nullptr) {
        if (const auto id = bios->string_at("@odata.id"); id) {
            if (!valid_redfish_path(*id)) {
                return std::unexpected(RedfishError::bad_value);
            }
            sys.bios = std::string{*id};
        }
    }
    // The boot order (helm-kvm-guests task 10d) only matters on a kvm host
    // whose firmware rewrites its efivars, so an odd one is ignored here
    // instead of failing the power calls that also read this resource.
    if (const auto* boot = doc->find("Boot"); boot != nullptr) {
        const auto* order = boot->find("BootOrder");
        if (order != nullptr && order->kind == JsonValue::Kind::array &&
            order->items.size() <= max_redfish_boot_order &&
            std::ranges::all_of(order->items, [](const JsonValue& v) {
                return v.kind == JsonValue::Kind::string && valid_boot_reference(v.text);
            })) {
            std::vector<std::string> refs;
            refs.reserve(order->items.size());
            for (const auto& v : order->items) {
                refs.push_back(v.text);
            }
            sys.boot_order = std::move(refs);
        }
        if (const auto* options = boot->find("BootOptions"); options != nullptr) {
            if (const auto id = options->string_at("@odata.id"); id && valid_redfish_path(*id)) {
                sys.boot_options = std::string{*id};
            }
        }
    }
    return sys;
}

auto valid_boot_reference(std::string_view ref) noexcept -> bool {
    return ref.size() == 8 && ref.starts_with("Boot") &&
           std::ranges::all_of(ref.substr(4), [](char c) { return hex_value(c) >= 0; });
}

auto parse_boot_option(std::string_view body) -> std::expected<RedfishBootOption, RedfishError> {
    auto doc = parse_json(body);
    if (!doc) {
        return std::unexpected(doc.error());
    }
    if (doc->kind != JsonValue::Kind::object) {
        return std::unexpected(RedfishError::missing_field);
    }
    const auto ref = doc->string_at("BootOptionReference");
    if (!ref) {
        return std::unexpected(RedfishError::missing_field);
    }
    if (!valid_boot_reference(*ref)) {
        return std::unexpected(RedfishError::bad_value);
    }
    RedfishBootOption out{.reference = std::string{*ref}, .display_name = {}};
    if (const auto name = doc->string_at("DisplayName"); name) {
        if (name->size() > max_boot_display_name) {
            return std::unexpected(RedfishError::bad_value);
        }
        out.display_name = std::string{*name};
    }
    return out;
}

auto helm_first_boot_order(std::span<const std::string> order,
                           std::span<const RedfishBootOption> options,
                           std::span<const std::string_view> first)
    -> std::optional<std::vector<std::string>> {
    std::vector<std::string> out;
    for (const auto name : first) {
        const auto option = std::ranges::find(options, name, &RedfishBootOption::display_name);
        if (option == options.end() || !std::ranges::contains(order, option->reference) ||
            std::ranges::contains(out, option->reference)) {
            return std::nullopt;
        }
        out.push_back(option->reference);
    }
    for (const auto& ref : order) {
        if (!std::ranges::contains(out, ref)) {
            out.push_back(ref);
        }
    }
    return out;
}

auto boot_order_body(std::span<const std::string> order) -> std::string {
    std::string body = R"({"Boot":{"BootOrder":[)";
    bool first = true;
    for (const auto& ref : order) {
        if (!valid_boot_reference(ref)) {
            return {};
        }
        if (!first) {
            body += ',';
        }
        first = false;
        body.append("\"").append(ref).append("\"");
    }
    body += "]}}";
    return body;
}

namespace {

auto valid_bios_name(std::string_view name) noexcept -> bool {
    return !name.empty() && name.size() <= max_bios_name && std::ranges::all_of(name, [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '_' || c == '.';
    });
}

}  // namespace

auto parse_bios(std::string_view body) -> std::expected<RedfishBios, RedfishError> {
    auto doc = parse_json(body);
    if (!doc) {
        return std::unexpected(doc.error());
    }
    const auto* attrs = doc->find("Attributes");
    if (attrs == nullptr || attrs->kind != JsonValue::Kind::object) {
        return std::unexpected(RedfishError::missing_field);
    }
    if (attrs->keys.size() > max_bios_attributes) {
        return std::unexpected(RedfishError::too_large);
    }
    RedfishBios out;
    for (std::size_t i = 0; i < attrs->keys.size(); ++i) {
        const auto& name = attrs->keys[i];
        const auto& v = attrs->items[i];
        if (!valid_bios_name(name)) {
            return std::unexpected(RedfishError::bad_value);
        }
        std::string text;
        switch (v.kind) {
            case JsonValue::Kind::null:
                break;
            case JsonValue::Kind::boolean:
                text = v.boolean ? "true" : "false";
                break;
            case JsonValue::Kind::number:
            case JsonValue::Kind::string:
                text = v.text;
                break;
            case JsonValue::Kind::array:
            case JsonValue::Kind::object:
                return std::unexpected(RedfishError::bad_value);
        }
        out.attributes.emplace(name, std::move(text));
    }
    if (const auto* settings = doc->find("@Redfish.Settings"); settings != nullptr) {
        if (const auto* object = settings->find("SettingsObject"); object != nullptr) {
            if (const auto id = object->string_at("@odata.id"); id) {
                if (!valid_redfish_path(*id)) {
                    return std::unexpected(RedfishError::bad_value);
                }
                out.settings = std::string{*id};
            }
        }
    }
    return out;
}

auto bios_settings_body(std::span<const BiosSetting> settings) -> std::string {
    std::string body = R"({"@Redfish.SettingsApplyTime":{"ApplyTime":"OnReset"},"Attributes":{)";
    bool first = true;
    for (const auto& s : settings) {
        if (!valid_bios_name(s.name)) {
            return {};
        }
        if (!first) {
            body += ',';
        }
        first = false;
        body.append("\"").append(s.name).append("\":");
        if (s.number) {
            if (s.value.empty() ||
                !std::ranges::all_of(s.value, [](char c) { return c >= '0' && c <= '9'; })) {
                return {};
            }
            body += s.value;
            continue;
        }
        body += '"';
        for (const char c : s.value) {
            if (static_cast<unsigned char>(c) < 0x20 || c == 0x7F) {
                return {};
            }
            if (c == '"' || c == '\\') {
                body += '\\';
            }
            body += c;
        }
        body += '"';
    }
    body += "}}";
    return body;
}

}  // namespace ak::helm
