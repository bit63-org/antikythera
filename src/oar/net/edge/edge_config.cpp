// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/net/edge/edge_config.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <format>
#include <fstream>
#include <set>
#include <sstream>

#include <arpa/inet.h>
#include <net/if.h>

namespace ak::oar::net::edge {

namespace {

constexpr std::uint8_t max_prefix4 = 32;
constexpr std::uint8_t max_prefix6 = 128;
constexpr std::uint64_t max_xdp_queue = 63;  // XdpProgram::max_queues - 1
constexpr std::size_t mac_text_size = 17;
constexpr int base_hex = 16;

auto words(std::string_view line) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
            ++i;
        }
        const std::size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t') {
            ++i;
        }
        if (i > start) {
            out.push_back(line.substr(start, i - start));
        }
    }
    return out;
}

auto number(std::string_view s, std::uint64_t min, std::uint64_t max)
    -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || p != s.data() + s.size() || v < min || v > max) {
        return std::nullopt;
    }
    return v;
}

auto ipv4(std::string_view s) -> std::optional<Ipv4Address> {
    const std::string text{s};
    in_addr a{};
    if (::inet_pton(AF_INET, text.c_str(), &a) != 1) {
        return std::nullopt;
    }
    Ipv4Address out{};
    std::memcpy(out.data(), &a, out.size());
    return out;
}

auto ipv6(std::string_view s) -> std::optional<Ipv6Address> {
    const std::string text{s};
    in6_addr a{};
    if (::inet_pton(AF_INET6, text.c_str(), &a) != 1) {
        return std::nullopt;
    }
    Ipv6Address out{};
    std::memcpy(out.data(), &a, out.size());
    return out;
}

// ADDR/LEN, split.
auto split_prefix(std::string_view s) -> std::optional<std::pair<std::string_view, std::uint8_t>> {
    const auto slash = s.find('/');
    if (slash == std::string_view::npos) {
        return std::nullopt;
    }
    auto len = number(s.substr(slash + 1), 0, max_prefix6);
    if (!len) {
        return std::nullopt;
    }
    return std::pair{s.substr(0, slash), static_cast<std::uint8_t>(*len)};
}

auto mac(std::string_view s) -> std::optional<MacAddress> {
    if (s.size() != mac_text_size) {
        return std::nullopt;
    }
    MacAddress out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        if (i > 0 && s[(3 * i) - 1] != ':') {
            return std::nullopt;
        }
        std::uint8_t b = 0;
        const char* first = s.data() + (3 * i);
        const auto [p, ec] = std::from_chars(first, first + 2, b, base_hex);
        if (ec != std::errc{} || p != first + 2) {
            return std::nullopt;
        }
        out[i] = std::byte{b};
    }
    return out;
}

// A unicast, non-zero IPv4 address that is not loopback or multicast.
auto usable4(const Ipv4Address& a) -> bool {
    const auto first = std::to_integer<unsigned>(a[0]);
    return std::ranges::any_of(a, [](std::byte b) { return b != std::byte{0}; }) && first != 127 &&
           first < 224;
}

auto usable6(const Ipv6Address& a) -> bool {
    return std::ranges::any_of(a, [](std::byte b) { return b != std::byte{0}; }) &&
           a[0] != std::byte{0xFF};
}

}  // namespace

auto parse_edge_config(std::string_view text) -> std::expected<EdgeConfig, std::string> {
    EdgeConfig c;
    std::set<std::string, std::less<>> seen;
    bool has_outside4 = false;
    bool has_next_hop4 = false;
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const auto end = std::min(text.find('\n', pos), text.size());
        const std::string_view line = text.substr(pos, end - pos);
        pos = end + 1;
        ++line_no;
        const auto w = words(line);
        if (w.empty() || w[0].starts_with('#')) {
            if (end == text.size()) {
                break;
            }
            continue;
        }
        const auto fail = [&](std::string_view what) {
            return std::unexpected(std::format("line {}: {}: {}", line_no, w[0], what));
        };
        const std::string_view key = w[0];
        const bool repeatable = key == "lan-edge" || key == "bogon";
        if (!repeatable && !seen.emplace(key).second) {
            return fail("set twice");
        }
        const std::size_t want = key == "inbound-rate" ? 3 : 2;
        if (w.size() != want) {
            return fail(want == 3 ? "takes two values" : "takes one value");
        }
        const std::string_view v = w[1];
        if (key == "interface") {
            if (v.size() >= IFNAMSIZ) {
                return fail("name too long");
            }
            c.interface = v;
        } else if (key == "outside4") {
            auto p = split_prefix(v);
            auto a = p ? ipv4(p->first) : std::nullopt;
            if (!a || !usable4(*a) || p->second == 0 || p->second > max_prefix4) {
                return fail("expected a unicast A.B.C.D/LEN");
            }
            c.outside4 = *a;
            c.prefix4 = p->second;
            has_outside4 = true;
        } else if (key == "outside6") {
            auto p = split_prefix(v);
            auto a = p ? ipv6(p->first) : std::nullopt;
            if (!a || !usable6(*a) || p->second == 0) {
                return fail("expected a unicast ADDR/LEN");
            }
            c.outside6 = *a;
            c.prefix6 = p->second;
        } else if (key == "mode") {
            if (v == "routed") {
                c.mode = EdgeMode::routed;
            } else if (v == "on-link") {
                c.mode = EdgeMode::on_link;
            } else {
                return fail("expected routed or on-link");
            }
        } else if (key == "next-hop4") {
            auto a = ipv4(v);
            if (!a || !usable4(*a)) {
                return fail("expected a unicast IPv4 address");
            }
            c.next_hop4 = *a;
            has_next_hop4 = true;
        } else if (key == "next-hop6") {
            auto a = ipv6(v);
            if (!a || !usable6(*a)) {
                return fail("expected a unicast IPv6 address");
            }
            c.next_hop6 = *a;
        } else if (key == "mtu") {
            auto n = number(v, min_outside_mtu, max_outside_mtu);
            if (!n) {
                return fail(std::format("expected {}-{}", min_outside_mtu, max_outside_mtu));
            }
            c.mtu = *n;
        } else if (key == "lan-edge") {
            auto a = ipv6(v);
            if (!a || !usable6(*a)) {
                return fail("expected a VTEP's IPv6 address");
            }
            c.lan_edges.push_back(*a);
        } else if (key == "bogon") {
            auto p = split_prefix(v);
            if (!p) {
                return fail("expected a prefix");
            }
            if (auto a4 = ipv4(p->first)) {
                if (p->second > max_prefix4) {
                    return fail("IPv4 prefix length over 32");
                }
                c.bogons4.push_back({.address = *a4, .length = p->second});
            } else if (auto a6 = ipv6(p->first)) {
                c.bogons6.push_back({.address = *a6, .length = p->second});
            } else {
                return fail("expected a prefix");
            }
        } else if (key == "inbound-rate") {
            auto rate = number(v, 1, UINT32_MAX);
            auto burst = number(w[2], 1, UINT32_MAX);
            if (!rate || !burst) {
                return fail("expected RATE BURST, both 1 or more");
            }
            c.inbound = {.rate = static_cast<std::uint32_t>(*rate),
                         .burst = static_cast<std::uint32_t>(*burst)};
        } else if (key == "capacity") {
            auto n = number(v, 1, std::uint64_t{1} << 26U);
            if (!n) {
                return fail("expected 1-67108864");
            }
            c.capacity = *n;
        } else if (key == "gateway-mac") {
            auto m = mac(v);
            if (!m || (std::to_integer<unsigned>((*m)[0]) & 1U) != 0) {
                return fail("expected a unicast MAC");
            }
            c.gateway_mac = *m;
        } else if (key == "io") {
            if (v == "auto") {
                c.io = EdgeIo::automatic;
            } else if (v == "packet") {
                c.io = EdgeIo::packet;
            } else if (v == "xdp") {
                c.io = EdgeIo::xdp;
            } else {
                return fail("expected auto, packet or xdp");
            }
        } else if (key == "queue") {
            auto n = number(v, 0, max_xdp_queue);
            if (!n) {
                return fail("expected 0-63");
            }
            c.queue = static_cast<std::uint32_t>(*n);
        } else {
            return fail("unknown setting");
        }
        if (end == text.size()) {
            break;
        }
    }
    if (c.interface.empty()) {
        return std::unexpected("interface is required");
    }
    if (!has_outside4 || !has_next_hop4) {
        return std::unexpected("outside4 and next-hop4 are required");
    }
    if (c.outside6.has_value() != c.next_hop6.has_value()) {
        return std::unexpected("outside6 and next-hop6 go together");
    }
    if (c.next_hop4 == c.outside4 || (c.outside6 && *c.next_hop6 == *c.outside6)) {
        return std::unexpected("the next hop is the role's own address");
    }
    if (c.mode == EdgeMode::routed && !c.lan_edges.empty()) {
        return std::unexpected("lan-edge is for on-link mode");
    }
    std::ranges::sort(c.lan_edges);
    const auto dup = std::ranges::unique(c.lan_edges);
    c.lan_edges.erase(dup.begin(), dup.end());
    return c;
}

auto load_edge_config(const std::string& path) -> std::expected<EdgeConfig, std::string> {
    std::ifstream in{path};
    if (!in) {
        return std::unexpected(std::format("{}: cannot open", path));
    }
    std::ostringstream text;
    text << in.rdbuf();
    auto c = parse_edge_config(text.str());
    if (!c) {
        return std::unexpected(std::format("{}: {}", path, c.error()));
    }
    return c;
}

}  // namespace ak::oar::net::edge
