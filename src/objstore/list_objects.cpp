// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "objstore/list_objects.hpp"

#include <limits>
#include <optional>

namespace ak::objstore {

namespace {

constexpr std::size_t max_depth = 8;
constexpr unsigned max_char_ref = 0x80;
constexpr unsigned decimal_base = 10;
constexpr unsigned hex_base = 16;
constexpr std::size_t max_ref_digits = 8;
constexpr std::size_t max_ref_length = 16;

// One element as parsed: its name, its own text (decoded), its children.
struct Node {
    std::string_view name;
    std::string text;
    std::vector<Node> children;
};

class Parser {
public:
    explicit Parser(std::string_view in) noexcept : _in{in} {}

    auto document() -> std::expected<Node, ListError> {
        if (_in.starts_with("<?xml")) {
            const auto end = _in.find("?>");
            if (end == std::string_view::npos) {
                return std::unexpected(ListError::malformed);
            }
            _pos = end + 2;
        }
        skip_space();
        auto root = element(0);
        if (!root) {
            return root;
        }
        skip_space();
        if (_pos != _in.size()) {
            return std::unexpected(ListError::malformed);
        }
        return root;
    }

private:
    static auto is_space(char c) noexcept -> bool {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    }
    static auto name_start(char c) noexcept -> bool {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c == ':';
    }
    static auto name_char(char c) noexcept -> bool {
        return name_start(c) || (c >= '0' && c <= '9') || c == '.' || c == '-';
    }

    auto skip_space() noexcept -> void {
        while (_pos < _in.size() && is_space(_in[_pos])) {
            ++_pos;
        }
    }

    auto name() -> std::optional<std::string_view> {
        if (_pos >= _in.size() || !name_start(_in[_pos])) {
            return std::nullopt;
        }
        const std::size_t start = _pos;
        while (_pos < _in.size() && name_char(_in[_pos])) {
            ++_pos;
        }
        return _in.substr(start, _pos - start);
    }

    // Attributes up to '>' or '/>'; their values are not needed.
    auto attributes() -> std::expected<void, ListError> {
        while (true) {
            skip_space();
            if (_pos >= _in.size()) {
                return std::unexpected(ListError::malformed);
            }
            const char c = _in[_pos];
            if (c == '>' || c == '/') {
                return {};
            }
            if (!name()) {
                return std::unexpected(ListError::malformed);
            }
            skip_space();
            if (_pos >= _in.size() || _in[_pos] != '=') {
                return std::unexpected(ListError::malformed);
            }
            ++_pos;
            skip_space();
            if (_pos >= _in.size() || (_in[_pos] != '"' && _in[_pos] != '\'')) {
                return std::unexpected(ListError::malformed);
            }
            const char quote = _in[_pos++];
            const auto end = _in.find(quote, _pos);
            if (end == std::string_view::npos ||
                _in.substr(_pos, end - _pos).find('<') != std::string_view::npos) {
                return std::unexpected(ListError::malformed);
            }
            _pos = end + 1;
        }
    }

    // A reference after '&', appended to `out`.
    auto reference(std::string& out) -> std::expected<void, ListError> {
        const auto end = _in.find(';', _pos);
        if (end == std::string_view::npos || end == _pos || end - _pos > max_ref_length) {
            return std::unexpected(ListError::malformed);
        }
        const std::string_view ref = _in.substr(_pos, end - _pos);
        for (const char c : ref) {
            if (!name_char(c) && c != '#') {
                return std::unexpected(ListError::malformed);  // a bare '&'
            }
        }
        _pos = end + 1;
        if (ref == "amp") {
            out.push_back('&');
        } else if (ref == "lt") {
            out.push_back('<');
        } else if (ref == "gt") {
            out.push_back('>');
        } else if (ref == "quot") {
            out.push_back('"');
        } else if (ref == "apos") {
            out.push_back('\'');
        } else if (ref.starts_with('#')) {
            std::string_view digits = ref.substr(1);
            unsigned base = decimal_base;
            if (digits.starts_with('x')) {
                digits.remove_prefix(1);
                base = hex_base;
            }
            if (digits.empty() || digits.size() > max_ref_digits) {
                return std::unexpected(ListError::malformed);
            }
            unsigned value = 0;
            for (const char c : digits) {
                unsigned d = 0;
                if (c >= '0' && c <= '9') {
                    d = static_cast<unsigned>(c - '0');
                } else if (base == hex_base && c >= 'a' && c <= 'f') {
                    d = static_cast<unsigned>(c - 'a') + decimal_base;
                } else if (base == hex_base && c >= 'A' && c <= 'F') {
                    d = static_cast<unsigned>(c - 'A') + decimal_base;
                } else {
                    return std::unexpected(ListError::malformed);
                }
                value = (value * base) + d;
            }
            if (value == 0 || value >= max_char_ref) {
                return std::unexpected(ListError::unsupported);
            }
            out.push_back(static_cast<char>(value));
        } else {
            return std::unexpected(ListError::unsupported);
        }
        return {};
    }

    auto element(std::size_t depth) -> std::expected<Node, ListError> {
        if (depth >= max_depth) {
            return std::unexpected(ListError::malformed);
        }
        if (_pos >= _in.size() || _in[_pos] != '<') {
            return std::unexpected(ListError::malformed);
        }
        ++_pos;
        if (_pos < _in.size() && (_in[_pos] == '!' || _in[_pos] == '?')) {
            return std::unexpected(ListError::unsupported);
        }
        Node node;
        auto n = name();
        if (!n) {
            return std::unexpected(ListError::malformed);
        }
        node.name = *n;
        if (auto a = attributes(); !a) {
            return std::unexpected(a.error());
        }
        if (_in[_pos] == '/') {
            if (_pos + 1 >= _in.size() || _in[_pos + 1] != '>') {
                return std::unexpected(ListError::malformed);
            }
            _pos += 2;
            return node;
        }
        ++_pos;  // '>'
        while (true) {
            if (_pos >= _in.size()) {
                return std::unexpected(ListError::malformed);
            }
            const char c = _in[_pos];
            if (c == '<') {
                if (_pos + 1 < _in.size() && _in[_pos + 1] == '/') {
                    _pos += 2;
                    auto close = name();
                    if (!close || *close != node.name) {
                        return std::unexpected(ListError::malformed);
                    }
                    skip_space();
                    if (_pos >= _in.size() || _in[_pos] != '>') {
                        return std::unexpected(ListError::malformed);
                    }
                    ++_pos;
                    return node;
                }
                auto child = element(depth + 1);
                if (!child) {
                    return child;
                }
                node.children.push_back(std::move(*child));
            } else if (c == '&') {
                ++_pos;
                if (auto r = reference(node.text); !r) {
                    return std::unexpected(r.error());
                }
            } else if (c == '>') {
                return std::unexpected(ListError::malformed);
            } else {
                node.text.push_back(c);
                ++_pos;
            }
        }
    }

    std::string_view _in;
    std::size_t _pos{0};
};

// The one child named `name`, if exactly one.
auto only_child(const Node& n, std::string_view name) -> const Node* {
    const Node* found = nullptr;
    for (const auto& c : n.children) {
        if (c.name == name) {
            if (found != nullptr) {
                return nullptr;
            }
            found = &c;
        }
    }
    return found;
}

auto parse_size(const std::string& s) -> std::optional<std::uint64_t> {
    if (s.empty()) {
        return std::nullopt;
    }
    std::uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
        const auto d = static_cast<std::uint64_t>(c - '0');
        if (v > (std::numeric_limits<std::uint64_t>::max() - d) / decimal_base) {
            return std::nullopt;
        }
        v = (v * decimal_base) + d;
    }
    return v;
}

}  // namespace

auto to_string(ListError e) noexcept -> const char* {
    switch (e) {
        case ListError::too_large:
            return "too_large";
        case ListError::malformed:
            return "malformed";
        case ListError::unsupported:
            return "unsupported";
        case ListError::missing:
            return "missing";
        case ListError::bad_value:
            return "bad_value";
        case ListError::out_of_order:
            return "out_of_order";
        case ListError::off_prefix:
            return "off_prefix";
        case ListError::too_many:
            return "too_many";
        case ListError::empty_truncated:
            return "empty_truncated";
    }
    return "unknown";
}

auto parse_list_objects(std::span<const std::byte> body, std::string_view prefix,
                        std::string_view start_after) -> std::expected<ListPage, ListError> {
    if (body.size() > max_list_body) {
        return std::unexpected(ListError::too_large);
    }
    const std::string_view text{reinterpret_cast<const char*>(body.data()), body.size()};
    auto root = Parser{text}.document();
    if (!root) {
        return std::unexpected(root.error());
    }
    if (root->name != "ListBucketResult") {
        return std::unexpected(ListError::malformed);
    }
    ListPage page;
    const Node* truncated = only_child(*root, "IsTruncated");
    if (truncated == nullptr) {
        return std::unexpected(ListError::missing);
    }
    if (truncated->text == "true") {
        page.truncated = true;
    } else if (truncated->text != "false") {
        return std::unexpected(ListError::bad_value);
    }
    std::string last{start_after};
    for (const auto& c : root->children) {
        if (c.name != "Contents") {
            continue;
        }
        if (page.objects.size() == max_list_keys) {
            return std::unexpected(ListError::too_many);
        }
        const Node* key = only_child(c, "Key");
        const Node* size = only_child(c, "Size");
        if (key == nullptr || size == nullptr || key->text.empty()) {
            return std::unexpected(ListError::missing);
        }
        if (key->text.size() > max_key_bytes) {
            return std::unexpected(ListError::too_many);
        }
        if (!key->text.starts_with(prefix)) {
            return std::unexpected(ListError::off_prefix);
        }
        if (key->text <= last) {
            return std::unexpected(ListError::out_of_order);
        }
        auto bytes = parse_size(size->text);
        if (!bytes) {
            return std::unexpected(ListError::bad_value);
        }
        page.objects.push_back({.key = key->text, .size = *bytes});
        last = key->text;
    }
    if (page.truncated && page.objects.empty()) {
        return std::unexpected(ListError::empty_truncated);
    }
    return page;
}

}  // namespace ak::objstore
