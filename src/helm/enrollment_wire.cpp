// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/enrollment_wire.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

namespace ak::helm::enroll {

namespace {

// ---- JSON ---------------------------------------------------------------------

struct Value;
using Array = std::vector<Value>;
using Object = std::vector<std::pair<std::string, Value>>;

struct Number {
    std::optional<std::uint64_t> whole;  // set for a non-negative integer that fits
};

struct Value {
    std::variant<std::nullptr_t, bool, Number, std::string, Array, Object> v;
};

class Parser {
public:
    explicit Parser(std::string_view in) noexcept : _in{in} {}

    auto document() -> std::optional<Value> {
        auto v = value(0);
        skip_ws();
        if (!v || _pos != _in.size()) {
            return std::nullopt;
        }
        return v;
    }

private:
    auto skip_ws() -> void {
        while (_pos < _in.size() &&
               (_in[_pos] == ' ' || _in[_pos] == '\t' || _in[_pos] == '\n' || _in[_pos] == '\r')) {
            ++_pos;
        }
    }

    auto literal(std::string_view word) -> bool {
        if (_in.substr(_pos, word.size()) != word) {
            return false;
        }
        _pos += word.size();
        return true;
    }

    auto value(std::size_t depth) -> std::optional<Value> {
        skip_ws();
        if (_pos >= _in.size()) {
            return std::nullopt;
        }
        switch (_in[_pos]) {
            case '{':
                return depth >= max_depth ? std::nullopt : object(depth + 1);
            case '[':
                return depth >= max_depth ? std::nullopt : array(depth + 1);
            case '"': {
                auto s = string();
                return s ? std::optional{Value{std::move(*s)}} : std::nullopt;
            }
            case 't':
                return literal("true") ? std::optional{Value{true}} : std::nullopt;
            case 'f':
                return literal("false") ? std::optional{Value{false}} : std::nullopt;
            case 'n':
                return literal("null") ? std::optional{Value{nullptr}} : std::nullopt;
            default:
                return number();
        }
    }

    auto object(std::size_t depth) -> std::optional<Value> {
        ++_pos;  // '{'
        Object out;
        skip_ws();
        if (_pos < _in.size() && _in[_pos] == '}') {
            ++_pos;
            return Value{std::move(out)};
        }
        while (true) {
            skip_ws();
            if (_pos >= _in.size() || _in[_pos] != '"') {
                return std::nullopt;
            }
            auto key = string();
            skip_ws();
            if (!key || _pos >= _in.size() || _in[_pos] != ':') {
                return std::nullopt;
            }
            ++_pos;
            auto v = value(depth);
            if (!v || std::ranges::any_of(out, [&](const auto& kv) { return kv.first == *key; })) {
                return std::nullopt;  // malformed, or a duplicate key
            }
            out.emplace_back(std::move(*key), std::move(*v));
            skip_ws();
            if (_pos >= _in.size()) {
                return std::nullopt;
            }
            if (_in[_pos] == '}') {
                ++_pos;
                return Value{std::move(out)};
            }
            if (_in[_pos] != ',') {
                return std::nullopt;
            }
            ++_pos;
        }
    }

    auto array(std::size_t depth) -> std::optional<Value> {
        ++_pos;  // '['
        Array out;
        skip_ws();
        if (_pos < _in.size() && _in[_pos] == ']') {
            ++_pos;
            return Value{std::move(out)};
        }
        while (true) {
            auto v = value(depth);
            if (!v) {
                return std::nullopt;
            }
            out.push_back(std::move(*v));
            skip_ws();
            if (_pos >= _in.size()) {
                return std::nullopt;
            }
            if (_in[_pos] == ']') {
                ++_pos;
                return Value{std::move(out)};
            }
            if (_in[_pos] != ',') {
                return std::nullopt;
            }
            ++_pos;
        }
    }

    auto number() -> std::optional<Value> {
        const auto digits = [&] {
            const auto from = _pos;
            while (_pos < _in.size() && _in[_pos] >= '0' && _in[_pos] <= '9') {
                ++_pos;
            }
            return _pos - from;
        };
        const bool negative = _pos < _in.size() && _in[_pos] == '-';
        if (negative) {
            ++_pos;
        }
        const auto int_start = _pos;
        const auto n = digits();
        if (n == 0 || (n > 1 && _in[int_start] == '0')) {
            return std::nullopt;
        }
        bool whole = !negative;
        if (_pos < _in.size() && _in[_pos] == '.') {
            ++_pos;
            if (digits() == 0) {
                return std::nullopt;
            }
            whole = false;
        }
        if (_pos < _in.size() && (_in[_pos] == 'e' || _in[_pos] == 'E')) {
            ++_pos;
            if (_pos < _in.size() && (_in[_pos] == '+' || _in[_pos] == '-')) {
                ++_pos;
            }
            if (digits() == 0) {
                return std::nullopt;
            }
            whole = false;
        }
        Number out;
        if (whole) {
            std::uint64_t v = 0;
            const auto* first = _in.data() + int_start;
            const auto* last = _in.data() + _pos;
            const auto [ptr, ec] = std::from_chars(first, last, v);
            if (ec == std::errc{} && ptr == last) {
                out.whole = v;
            }
        }
        return Value{out};
    }

    auto hex4() -> std::optional<std::uint32_t> {
        if (_in.size() - _pos < 4) {
            return std::nullopt;
        }
        std::uint32_t v = 0;
        const auto* first = _in.data() + _pos;
        const auto [ptr, ec] = std::from_chars(first, first + 4, v, 16);
        if (ec != std::errc{} || ptr != first + 4) {
            return std::nullopt;
        }
        _pos += 4;
        return v;
    }

    static auto put_utf8(std::string& out, std::uint32_t cp) -> void {
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6U)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3FU)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12U)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3FU)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18U)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6U) & 0x3FU)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3FU)));
        }
    }

    // One UTF-8 sequence at _pos, copied to `out`; false if invalid.
    auto utf8(std::string& out) -> bool {
        const auto b0 = static_cast<unsigned char>(_in[_pos]);
        std::size_t len = 0;
        std::uint32_t cp = 0;
        if (b0 < 0x80) {
            len = 1;
            cp = b0;
        } else if ((b0 & 0xE0U) == 0xC0) {
            len = 2;
            cp = b0 & 0x1FU;
        } else if ((b0 & 0xF0U) == 0xE0) {
            len = 3;
            cp = b0 & 0x0FU;
        } else if ((b0 & 0xF8U) == 0xF0) {
            len = 4;
            cp = b0 & 0x07U;
        } else {
            return false;
        }
        if (_in.size() - _pos < len) {
            return false;
        }
        for (std::size_t i = 1; i < len; ++i) {
            const auto b = static_cast<unsigned char>(_in[_pos + i]);
            if ((b & 0xC0U) != 0x80) {
                return false;
            }
            cp = (cp << 6U) | (b & 0x3FU);
        }
        constexpr std::array<std::uint32_t, 5> min{0, 0, 0x80, 0x800, 0x10000};
        if (cp < min.at(len) || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            return false;  // overlong, out of range or a surrogate
        }
        out.append(_in.substr(_pos, len));
        _pos += len;
        return true;
    }

    auto string() -> std::optional<std::string> {
        ++_pos;  // '"'
        std::string out;
        while (_pos < _in.size()) {
            const char c = _in[_pos];
            if (c == '"') {
                ++_pos;
                return out;
            }
            if (static_cast<unsigned char>(c) < 0x20) {
                return std::nullopt;  // control characters must be escaped
            }
            if (c != '\\') {
                if (!utf8(out)) {
                    return std::nullopt;
                }
                continue;
            }
            ++_pos;
            if (_pos >= _in.size()) {
                return std::nullopt;
            }
            const char e = _in[_pos++];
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
                        return std::nullopt;
                    }
                    if (*cp >= 0xD800 && *cp <= 0xDBFF) {
                        if (!literal("\\u")) {
                            return std::nullopt;
                        }
                        const auto low = hex4();
                        if (!low || *low < 0xDC00 || *low > 0xDFFF) {
                            return std::nullopt;
                        }
                        *cp = 0x10000 + ((*cp - 0xD800) << 10U) + (*low - 0xDC00);
                    } else if (*cp >= 0xDC00 && *cp <= 0xDFFF) {
                        return std::nullopt;
                    }
                    put_utf8(out, *cp);
                    break;
                }
                default:
                    return std::nullopt;
            }
        }
        return std::nullopt;
    }

    std::string_view _in;
    std::size_t _pos{0};
};

auto parse(std::string_view body) -> std::expected<Object, WireError> {
    if (body.size() > max_body) {
        return std::unexpected(WireError::too_large);
    }
    auto doc = Parser{body}.document();
    if (!doc) {
        return std::unexpected(WireError::not_json);
    }
    auto* o = std::get_if<Object>(&doc->v);
    if (o == nullptr) {
        return std::unexpected(WireError::not_object);
    }
    return std::move(*o);
}

auto find(const Object& o, std::string_view key) -> const Value* {
    const auto it = std::ranges::find_if(o, [&](const auto& kv) { return kv.first == key; });
    return it == o.end() ? nullptr : &it->second;
}

auto get_string(const Object& o, std::string_view key) -> std::expected<std::string, WireError> {
    const auto* v = find(o, key);
    if (v == nullptr) {
        return std::unexpected(WireError::missing_field);
    }
    const auto* s = std::get_if<std::string>(&v->v);
    if (s == nullptr) {
        return std::unexpected(WireError::wrong_type);
    }
    return *s;
}

auto get_bytes(const Object& o, std::string_view key) -> std::expected<tpm2::Bytes, WireError> {
    auto s = get_string(o, key);
    if (!s) {
        return std::unexpected(s.error());
    }
    return base64_decode(*s);
}

auto get_u64(const Object& o, std::string_view key) -> std::expected<std::uint64_t, WireError> {
    const auto* v = find(o, key);
    if (v == nullptr) {
        return std::unexpected(WireError::missing_field);
    }
    const auto* n = std::get_if<Number>(&v->v);
    if (n == nullptr || !n->whole) {
        return std::unexpected(WireError::wrong_type);
    }
    return *n->whole;
}

auto get_object(const Object& o, std::string_view key) -> std::expected<const Object*, WireError> {
    const auto* v = find(o, key);
    if (v == nullptr) {
        return std::unexpected(WireError::missing_field);
    }
    const auto* inner = std::get_if<Object>(&v->v);
    if (inner == nullptr) {
        return std::unexpected(WireError::wrong_type);
    }
    return inner;
}

// ---- encoding -----------------------------------------------------------------

auto quoted(std::string_view s) -> std::string {
    std::string out = "\"";
    for (const char c : s) {
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    constexpr std::string_view hex = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(hex[static_cast<unsigned char>(c) >> 4U]);
                    out.push_back(hex[static_cast<unsigned char>(c) & 0xFU]);
                } else {
                    out.push_back(c);
                }
        }
    }
    out.push_back('"');
    return out;
}

auto b64(std::span<const std::byte> b) -> std::string {
    return quoted(base64_encode(b));
}

constexpr std::string_view alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

auto sextet(char c) -> int {
    const auto at = alphabet.find(c);
    return at == std::string_view::npos ? -1 : static_cast<int>(at);
}

}  // namespace

auto to_string(WireError e) noexcept -> const char* {
    switch (e) {
        case WireError::too_large:
            return "body too large";
        case WireError::not_json:
            return "not JSON";
        case WireError::not_object:
            return "not a JSON object";
        case WireError::missing_field:
            return "missing field";
        case WireError::wrong_type:
            return "field of the wrong type";
        case WireError::bad_base64:
            return "bad base64";
    }
    return "unknown";
}

auto base64_encode(std::span<const std::byte> in) -> std::string {
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < in.size(); i += 3) {
        const std::size_t n = std::min<std::size_t>(3, in.size() - i);
        std::uint32_t v = std::to_integer<std::uint32_t>(in[i]) << 16U;
        if (n > 1) {
            v |= std::to_integer<std::uint32_t>(in[i + 1]) << 8U;
        }
        if (n > 2) {
            v |= std::to_integer<std::uint32_t>(in[i + 2]);
        }
        out.push_back(alphabet[(v >> 18U) & 0x3FU]);
        out.push_back(alphabet[(v >> 12U) & 0x3FU]);
        out.push_back(n > 1 ? alphabet[(v >> 6U) & 0x3FU] : '=');
        out.push_back(n > 2 ? alphabet[v & 0x3FU] : '=');
    }
    return out;
}

auto base64_decode(std::string_view in) -> std::expected<tpm2::Bytes, WireError> {
    if (in.size() % 4 != 0) {
        return std::unexpected(WireError::bad_base64);
    }
    tpm2::Bytes out;
    out.reserve((in.size() / 4) * 3);
    for (std::size_t i = 0; i < in.size(); i += 4) {
        const bool last = i + 4 == in.size();
        const std::size_t pad = !last ? 0 : (in[i + 3] == '=' ? (in[i + 2] == '=' ? 2 : 1) : 0);
        std::uint32_t v = 0;
        for (std::size_t j = 0; j < 4 - pad; ++j) {
            const int s = sextet(in[i + j]);
            if (s < 0) {
                return std::unexpected(WireError::bad_base64);
            }
            v |= static_cast<std::uint32_t>(s) << (18U - (6U * static_cast<unsigned>(j)));
        }
        // Padding only at the very end, and no bits set past the data.
        if ((pad == 2 && (v & 0xFFFFU) != 0) || (pad == 1 && (v & 0xFFU) != 0)) {
            return std::unexpected(WireError::bad_base64);
        }
        out.push_back(static_cast<std::byte>(v >> 16U));
        if (pad < 2) {
            out.push_back(static_cast<std::byte>(v >> 8U));
        }
        if (pad < 1) {
            out.push_back(static_cast<std::byte>(v));
        }
    }
    return out;
}

auto encode_begin(std::uint64_t host_id, std::span<const std::byte> ek_public,
                  std::span<const std::byte> ak_public) -> std::string {
    return R"({"host_id":)" + std::to_string(host_id) + R"(,"ek_public":)" + b64(ek_public) +
           R"(,"ak_public":)" + b64(ak_public) + "}";
}

auto encode_renew_begin(std::uint64_t host_id) -> std::string {
    return R"({"host_id":)" + std::to_string(host_id) + "}";
}

auto encode_finish(std::uint64_t host_id, const Evidence& e) -> std::string {
    std::string out = R"({"host_id":)" + std::to_string(host_id);
    if (!e.credential.empty()) {
        out += R"(,"credential":)" + b64(e.credential);
    }
    out += R"(,"quote":{"attest":)" + b64(e.quote_attest) + R"(,"signature":)" +
           b64(e.quote_signature) + "}";
    out += R"(,"pcrs":{)";
    bool first = true;
    for (const auto& [pcr, value] : e.pcrs) {
        out += (first ? "" : ",") + quoted(std::to_string(pcr)) + ":" + b64(value);
        first = false;
    }
    out += "}";
    out += R"(,"key":{"public":)" + b64(e.key_public) + R"(,"certify_attest":)" +
           b64(e.certify_attest) + R"(,"certify_signature":)" + b64(e.certify_signature) + "}";
    out += R"(,"csr":)" + quoted(e.csr_pem) + "}";
    return out;
}

auto decode_challenge(std::string_view body) -> std::expected<Challenge, WireError> {
    auto o = parse(body);
    if (!o) {
        return std::unexpected(o.error());
    }
    Challenge c;
    // The credential's two halves come together, or not at all (renewal).
    const bool has_id = find(*o, "id_object") != nullptr;
    if (has_id != (find(*o, "encrypted_secret") != nullptr)) {
        return std::unexpected(WireError::missing_field);
    }
    if (has_id) {
        auto id = get_bytes(*o, "id_object");
        auto secret = get_bytes(*o, "encrypted_secret");
        if (!id || !secret) {
            return std::unexpected(!id ? id.error() : secret.error());
        }
        c.id_object = std::move(*id);
        c.encrypted_secret = std::move(*secret);
    }
    auto nonce = get_bytes(*o, "nonce");
    if (!nonce) {
        return std::unexpected(nonce.error());
    }
    c.nonce = std::move(*nonce);
    auto expires = get_u64(*o, "expires_in");
    if (!expires) {
        return std::unexpected(expires.error());
    }
    c.expires_in = *expires;
    const auto* pcrs = find(*o, "pcrs");
    if (pcrs == nullptr) {
        return std::unexpected(WireError::missing_field);
    }
    const auto* list = std::get_if<Array>(&pcrs->v);
    if (list == nullptr || list->empty()) {
        return std::unexpected(WireError::wrong_type);
    }
    for (const auto& p : *list) {
        const auto* n = std::get_if<Number>(&p.v);
        if (n == nullptr || !n->whole || *n->whole >= tpm2::pcr_count) {
            return std::unexpected(WireError::wrong_type);
        }
        c.selection |= 1U << *n->whole;
    }
    if (find(*o, "host_id") != nullptr) {
        auto id = get_u64(*o, "host_id");
        if (!id) {
            return std::unexpected(id.error());
        }
        if (*id == 0) {
            return std::unexpected(WireError::wrong_type);
        }
        c.host_id = *id;
    }
    return c;
}

auto decode_issued(std::string_view body) -> std::expected<Issued, WireError> {
    auto o = parse(body);
    if (!o) {
        return std::unexpected(o.error());
    }
    auto cert = get_string(*o, "certificate");
    auto chain = cert ? get_string(*o, "chain") : cert;
    auto not_after = chain ? get_string(*o, "not_after") : chain;
    if (!not_after) {
        return std::unexpected(not_after.error());
    }
    return Issued{.certificate = std::move(*cert),
                  .chain = std::move(*chain),
                  .not_after = std::move(*not_after)};
}

auto decode_refusal(std::string_view body) -> std::expected<Refusal, WireError> {
    auto o = parse(body);
    if (!o) {
        return std::unexpected(o.error());
    }
    auto error = get_string(*o, "error");
    auto message = error ? get_string(*o, "message") : error;
    if (!message) {
        return std::unexpected(message.error());
    }
    return Refusal{.error = std::move(*error), .message = std::move(*message)};
}

auto decode_begin(std::string_view body) -> std::expected<BeginRequest, WireError> {
    auto o = parse(body);
    if (!o) {
        return std::unexpected(o.error());
    }
    auto host = get_u64(*o, "host_id");
    if (!host) {
        return std::unexpected(host.error());
    }
    auto ek = get_bytes(*o, "ek_public");
    auto ak = ek ? get_bytes(*o, "ak_public") : ek;
    if (!ak) {
        return std::unexpected(ak.error());
    }
    return BeginRequest{.host_id = *host, .ek_public = std::move(*ek), .ak_public = std::move(*ak)};
}

auto decode_renew_begin(std::string_view body) -> std::expected<std::uint64_t, WireError> {
    auto o = parse(body);
    if (!o) {
        return std::unexpected(o.error());
    }
    return get_u64(*o, "host_id");
}

auto decode_finish(std::string_view body) -> std::expected<FinishRequest, WireError> {
    auto o = parse(body);
    if (!o) {
        return std::unexpected(o.error());
    }
    FinishRequest out;
    auto host = get_u64(*o, "host_id");
    if (!host) {
        return std::unexpected(host.error());
    }
    out.host_id = *host;
    auto& e = out.evidence;
    // A renewal carries no credential.
    if (find(*o, "credential") != nullptr) {
        auto c = get_bytes(*o, "credential");
        if (!c) {
            return std::unexpected(c.error());
        }
        e.credential = std::move(*c);
    }
    auto quote = get_object(*o, "quote");
    if (!quote) {
        return std::unexpected(quote.error());
    }
    auto attest = get_bytes(**quote, "attest");
    auto signature = attest ? get_bytes(**quote, "signature") : attest;
    if (!signature) {
        return std::unexpected(signature.error());
    }
    e.quote_attest = std::move(*attest);
    e.quote_signature = std::move(*signature);
    auto pcrs = get_object(*o, "pcrs");
    if (!pcrs) {
        return std::unexpected(pcrs.error());
    }
    for (const auto& [name, value] : **pcrs) {
        // "N", N a PCR index written as encode_finish() writes it.
        unsigned pcr = 0;
        const auto* end = name.data() + name.size();
        const auto [at, ec] = std::from_chars(name.data(), end, pcr);
        if (ec != std::errc{} || at != end || name.empty() || pcr >= tpm2::pcr_count ||
            (name.size() > 1 && name.front() == '0')) {
            return std::unexpected(WireError::wrong_type);
        }
        const auto* text = std::get_if<std::string>(&value.v);
        if (text == nullptr) {
            return std::unexpected(WireError::wrong_type);
        }
        auto bytes = base64_decode(*text);
        if (!bytes) {
            return std::unexpected(bytes.error());
        }
        if (bytes->size() != tpm2::digest_size) {
            return std::unexpected(WireError::wrong_type);
        }
        tpm2::Digest d{};
        std::ranges::copy(*bytes, d.begin());
        e.pcrs.emplace(pcr, d);
    }
    auto key = get_object(*o, "key");
    if (!key) {
        return std::unexpected(key.error());
    }
    auto pub = get_bytes(**key, "public");
    auto cattest = pub ? get_bytes(**key, "certify_attest") : pub;
    auto csig = cattest ? get_bytes(**key, "certify_signature") : cattest;
    if (!csig) {
        return std::unexpected(csig.error());
    }
    e.key_public = std::move(*pub);
    e.certify_attest = std::move(*cattest);
    e.certify_signature = std::move(*csig);
    auto csr = get_string(*o, "csr");
    if (!csr) {
        return std::unexpected(csr.error());
    }
    e.csr_pem = std::move(*csr);
    return out;
}

auto encode_challenge(const Challenge& c) -> std::string {
    std::string out = "{";
    if (!c.id_object.empty()) {
        out += R"("id_object":)" + b64(c.id_object) + R"(,"encrypted_secret":)" +
               b64(c.encrypted_secret) + ",";
    }
    out += R"("nonce":)" + b64(c.nonce) + R"(,"pcrs":[)";
    bool first = true;
    for (unsigned p = 0; p < tpm2::pcr_count; ++p) {
        if ((c.selection & (1U << p)) != 0) {
            out += (first ? "" : ",") + std::to_string(p);
            first = false;
        }
    }
    out += R"(],"expires_in":)" + std::to_string(c.expires_in);
    if (c.host_id != 0) {
        out += R"(,"host_id":)" + std::to_string(c.host_id);
    }
    out += "}";
    return out;
}

auto encode_issued(const Issued& i) -> std::string {
    return R"({"certificate":)" + quoted(i.certificate) + R"(,"chain":)" + quoted(i.chain) +
           R"(,"not_after":)" + quoted(i.not_after) + "}";
}

auto encode_refusal(const Refusal& r) -> std::string {
    return R"({"error":)" + quoted(r.error) + R"(,"message":)" + quoted(r.message) + "}";
}

}  // namespace ak::helm::enroll
