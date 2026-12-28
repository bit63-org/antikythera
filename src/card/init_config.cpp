// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/init_config.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <ranges>
#include <span>
#include <string>
#include <vector>
#include <system_error>

#include "hull/cpu_topology.hpp"

namespace ak::card {

namespace {

auto is_space(char c) -> bool {
    return c == ' ' || c == '\t';
}

auto split_fields(std::string_view line) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && is_space(line[i])) {
            ++i;
        }
        const auto start = i;
        while (i < line.size() && !is_space(line[i])) {
            ++i;
        }
        if (i > start) {
            out.push_back(line.substr(start, i - start));
        }
    }
    return out;
}

auto good_name(std::string_view s) -> bool {
    return !s.empty() && s.size() <= max_init_name && std::ranges::all_of(s, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    });
}

// Absolute, printable, with no "." or ".." component.
auto good_path(std::string_view s) -> bool {
    if (s.size() < 2 || s.front() != '/' || s.size() > 4096) {
        return false;
    }
    if (!std::ranges::all_of(s, [](char c) { return c > ' ' && c < 0x7F; })) {
        return false;
    }
    for (auto part : std::views::split(s.substr(1), '/')) {
        const std::string_view p{part.begin(), part.end()};
        if (p.empty() || p == "." || p == "..") {
            return false;
        }
    }
    return true;
}

auto good_arg(std::string_view s) -> bool {
    return s.size() <= 4096 && std::ranges::all_of(s, [](char c) { return c > ' ' && c < 0x7F; });
}

auto parse_u64(std::string_view s) -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    if (s.empty() || s.front() == '+') {
        return std::nullopt;
    }
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || p != s.data() + s.size()) {
        return std::nullopt;
    }
    return v;
}

// An interface name: 1-15 of [a-z0-9_-] (IFNAMSIZ less the NUL).
auto good_ifname(std::string_view s) -> bool {
    constexpr std::size_t max_ifname = 15;
    return s.size() <= max_ifname && good_name(s);
}

// "aa:bb:cc:dd:ee:ff", lower or upper case hex.
auto parse_mac(std::string_view s) -> std::optional<std::array<std::uint8_t, 6>> {
    constexpr std::size_t mac_text = 17;
    constexpr int hex = 16;
    std::array<std::uint8_t, 6> mac{};
    if (s.size() != mac_text) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < mac.size(); ++i) {
        if (i + 1 < mac.size() && s[(3 * i) + 2] != ':') {
            return std::nullopt;
        }
        const char* first = s.data() + (3 * i);
        const auto [p, ec] = std::from_chars(first, first + 2, mac.at(i), hex);
        if (ec != std::errc{} || p != first + 2) {
            return std::nullopt;
        }
    }
    return mac;
}

// Dotted quad, each part 0-255 in decimal without leading zeros.
auto parse_ipv4(std::string_view s) -> std::optional<std::array<std::uint8_t, 4>> {
    std::array<std::uint8_t, 4> a{};
    std::size_t i = 0;
    for (auto part : std::views::split(s, '.')) {
        const std::string_view p{part.begin(), part.end()};
        if (i == a.size() || p.empty() || p.size() > 3 || (p.size() > 1 && p.front() == '0')) {
            return std::nullopt;
        }
        const auto v = parse_u64(p);
        if (!v || *v > 255) {
            return std::nullopt;
        }
        a.at(i++) = static_cast<std::uint8_t>(*v);
    }
    if (i != a.size()) {
        return std::nullopt;
    }
    return a;
}

auto canonical_cpus(std::string_view s) -> std::optional<std::string> {
    const auto cpus = hull::parse_cpu_list(s);
    if (!cpus || cpus->empty()) {
        return std::nullopt;
    }
    return hull::format_cpu_list(*cpus);
}

}  // namespace

auto to_string(InitConfigError e) -> std::string_view {
    switch (e) {
        case InitConfigError::too_large:
            return "configuration too large";
        case InitConfigError::unknown_directive:
            return "unknown directive";
        case InitConfigError::missing_field:
            return "missing field";
        case InitConfigError::bad_name:
            return "bad name";
        case InitConfigError::duplicate_name:
            return "duplicate name";
        case InitConfigError::unknown_cgroup:
            return "cgroup not declared";
        case InitConfigError::bad_path:
            return "path not absolute";
        case InitConfigError::bad_option:
            return "bad cgroup option";
        case InitConfigError::bad_cpus:
            return "bad CPU list";
        case InitConfigError::bad_size:
            return "bad size";
        case InitConfigError::bad_count:
            return "bad count";
        case InitConfigError::too_many:
            return "too many entries";
        case InitConfigError::second_console:
            return "more than one console";
        case InitConfigError::unknown_part:
            return "unknown or repeated placement part";
        case InitConfigError::unknown_program:
            return "not a service declared above";
        case InitConfigError::bad_address:
            return "bad MAC, interface name, address, prefix or gateway";
    }
    return "unknown error";
}

auto parse_size(std::string_view text) -> std::optional<std::uint64_t> {
    std::uint64_t scale = 1;
    if (!text.empty()) {
        switch (text.back()) {
            case 'K':
                scale = std::uint64_t{1} << 10;
                break;
            case 'M':
                scale = std::uint64_t{1} << 20;
                break;
            case 'G':
                scale = std::uint64_t{1} << 30;
                break;
            default:
                break;
        }
    }
    if (scale != 1) {
        text.remove_suffix(1);
    }
    const auto v = parse_u64(text);
    if (!v || *v == 0 || *v > std::numeric_limits<std::uint64_t>::max() / scale) {
        return std::nullopt;
    }
    return *v * scale;
}

auto parse_init_config(std::string_view text) -> std::expected<InitConfig, InitConfigProblem> {
    if (text.size() > max_init_config_size) {
        return std::unexpected(InitConfigProblem{.line = 0, .error = InitConfigError::too_large});
    }
    InitConfig config;
    std::size_t line_no = 0;
    bool console = false;
    auto fail = [&](InitConfigError e) {
        return std::unexpected(InitConfigProblem{.line = line_no, .error = e});
    };
    for (auto raw : std::views::split(text, '\n')) {
        ++line_no;
        std::string_view line{raw.begin(), raw.end()};
        if (const auto hash = line.find('#'); hash != std::string_view::npos) {
            line = line.substr(0, hash);
        }
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        const auto f = split_fields(line);
        if (f.empty()) {
            continue;
        }
        if (f[0] == "cgroup") {
            if (f.size() < 2) {
                return fail(InitConfigError::missing_field);
            }
            if (!good_name(f[1])) {
                return fail(InitConfigError::bad_name);
            }
            if (std::ranges::any_of(config.cgroups,
                                    [&](const CgroupBudget& c) { return c.name == f[1]; })) {
                return fail(InitConfigError::duplicate_name);
            }
            if (config.cgroups.size() == max_init_cgroups) {
                return fail(InitConfigError::too_many);
            }
            CgroupBudget c;
            c.name = std::string{f[1]};
            bool seen_cpus = false, seen_mems = false;
            for (auto opt : std::span{f}.subspan(2)) {
                const auto eq = opt.find('=');
                if (eq == std::string_view::npos) {
                    return fail(InitConfigError::bad_option);
                }
                const auto key = opt.substr(0, eq);
                const auto value = opt.substr(eq + 1);
                if (key == "cpus" && !seen_cpus) {
                    auto cpus = canonical_cpus(value);
                    if (!cpus) {
                        return fail(InitConfigError::bad_cpus);
                    }
                    c.cpus = std::move(*cpus);
                    seen_cpus = true;
                } else if (key == "mems" && !seen_mems) {
                    auto mems = canonical_cpus(value);  // the same list syntax
                    if (!mems) {
                        return fail(InitConfigError::bad_cpus);
                    }
                    c.mems = std::move(*mems);
                    seen_mems = true;
                } else if (key == "memory-min" && !c.memory_min) {
                    c.memory_min = parse_size(value);
                    if (!c.memory_min) {
                        return fail(InitConfigError::bad_size);
                    }
                } else if (key == "memory-max" && !c.memory_max) {
                    c.memory_max = parse_size(value);
                    if (!c.memory_max) {
                        return fail(InitConfigError::bad_size);
                    }
                } else if (key == "weight" && !c.cpu_weight) {
                    c.cpu_weight = parse_u64(value);
                    if (!c.cpu_weight || *c.cpu_weight == 0 || *c.cpu_weight > max_cpu_weight) {
                        return fail(InitConfigError::bad_count);
                    }
                } else if (key == "pids" && !c.pids_max) {
                    c.pids_max = parse_u64(value);
                    if (!c.pids_max || *c.pids_max == 0 || *c.pids_max > max_pids) {
                        return fail(InitConfigError::bad_count);
                    }
                } else {
                    return fail(InitConfigError::bad_option);
                }
            }
            config.cgroups.push_back(std::move(c));
            continue;
        }
        if (f[0] == "link") {
            if (f.size() != 3) {
                return fail(InitConfigError::missing_field);
            }
            const auto mac = parse_mac(f[1]);
            if (!mac || !good_ifname(f[2]) ||
                std::ranges::any_of(config.links, [&](const NetLink& l) {
                    return l.mac == *mac || l.name == f[2];
                })) {
                return fail(InitConfigError::bad_address);
            }
            if (config.links.size() == max_init_links) {
                return fail(InitConfigError::too_many);
            }
            config.links.push_back({.mac = *mac, .name = std::string{f[2]}});
            continue;
        }
        if (f[0] == "address") {
            if (f.size() != 3 && f.size() != 5) {
                return fail(InitConfigError::missing_field);
            }
            NetAddress a{.interface = std::string{f[1]}, .address = {}, .prefix = 0, .gateway = {}};
            const auto slash = f[2].find('/');
            const auto addr = parse_ipv4(f[2].substr(0, slash));
            const auto prefix =
                slash == std::string_view::npos ? std::nullopt : parse_u64(f[2].substr(slash + 1));
            if (!good_ifname(f[1]) || !addr || !prefix || *prefix == 0 || *prefix > 32 ||
                std::ranges::any_of(config.addresses,
                                    [&](const NetAddress& o) { return o.interface == f[1]; })) {
                return fail(InitConfigError::bad_address);
            }
            a.address = *addr;
            a.prefix = static_cast<std::uint8_t>(*prefix);
            if (f.size() == 5) {
                a.gateway = f[3] == "via" ? parse_ipv4(f[4]) : std::nullopt;
                if (!a.gateway || std::ranges::any_of(config.addresses, [](const NetAddress& o) {
                        return o.gateway.has_value();
                    })) {
                    return fail(InitConfigError::bad_address);
                }
            }
            if (config.addresses.size() == max_init_links) {
                return fail(InitConfigError::too_many);
            }
            config.addresses.push_back(std::move(a));
            continue;
        }
        if (f[0] == "hotplug-wait") {
            if (f.size() != 2) {
                return fail(InitConfigError::missing_field);
            }
            if (!good_name(f[1])) {
                return fail(InitConfigError::bad_name);
            }
            if (config.hotplug_partition) {
                return fail(InitConfigError::duplicate_name);
            }
            config.hotplug_partition = std::string{f[1]};
            continue;
        }
        if (f[0] == "roles") {
            if (f.size() < 2) {
                return fail(InitConfigError::missing_field);
            }
            if (std::ranges::find(card_parts, f[1]) == card_parts.end() ||
                std::ranges::any_of(config.roles,
                                    [&](const RoleSet& r) { return r.part == f[1]; })) {
                return fail(InitConfigError::unknown_part);
            }
            RoleSet r{.part = std::string{f[1]}, .names = {}};
            for (auto n : std::span{f}.subspan(2)) {
                const bool service = std::ranges::any_of(config.programs, [&](const Program& p) {
                    return p.name == n && p.kind == RunKind::service;
                });
                if (!service) {
                    return fail(InitConfigError::unknown_program);
                }
                if (std::ranges::find(r.names, n) != r.names.end()) {
                    return fail(InitConfigError::duplicate_name);
                }
                r.names.emplace_back(n);
            }
            config.roles.push_back(std::move(r));
            continue;
        }
        RunKind kind{};
        if (f[0] == "oneshot") {
            kind = RunKind::oneshot;
        } else if (f[0] == "service") {
            kind = RunKind::service;
        } else if (f[0] == "console") {
            kind = RunKind::console;
        } else {
            return fail(InitConfigError::unknown_directive);
        }
        if (f.size() < 4) {
            return fail(InitConfigError::missing_field);
        }
        if (!good_name(f[1]) || !good_name(f[2])) {
            return fail(InitConfigError::bad_name);
        }
        if (std::ranges::any_of(config.programs,
                                [&](const Program& p) { return p.name == f[1]; })) {
            return fail(InitConfigError::duplicate_name);
        }
        if (std::ranges::none_of(config.cgroups,
                                 [&](const CgroupBudget& c) { return c.name == f[2]; })) {
            return fail(InitConfigError::unknown_cgroup);
        }
        if (!good_path(f[3])) {
            return fail(InitConfigError::bad_path);
        }
        if (config.programs.size() == max_init_programs || f.size() - 3 > max_program_args) {
            return fail(InitConfigError::too_many);
        }
        if (!std::ranges::all_of(std::span{f}.subspan(4), good_arg)) {
            return fail(InitConfigError::bad_option);
        }
        if (kind == RunKind::console) {
            if (console) {
                return fail(InitConfigError::second_console);
            }
            console = true;
        }
        Program p{.kind = kind, .name = std::string{f[1]}, .cgroup = std::string{f[2]}, .argv = {}};
        for (auto a : std::span{f}.subspan(3)) {
            p.argv.emplace_back(a);
        }
        config.programs.push_back(std::move(p));
    }
    return config;
}

namespace {

// Each line of `text` with its comment and a trailing CR removed, split
// into fields, with its 1-based number; f(number, fields) stops the walk
// with a problem.
template<typename F>
auto each_line(std::string_view text, F&& f) -> std::expected<void, InitConfigProblem> {
    std::size_t line_no = 0;
    for (auto raw : std::views::split(text, '\n')) {
        ++line_no;
        std::string_view line{raw.begin(), raw.end()};
        if (const auto hash = line.find('#'); hash != std::string_view::npos) {
            line = line.substr(0, hash);
        }
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        if (auto e = f(line_no, line, split_fields(line))) {
            return std::unexpected(InitConfigProblem{.line = line_no, .error = *e});
        }
    }
    return {};
}

auto card_parts_named(std::string_view section) -> std::vector<std::string> {
    std::vector<std::string> parts;
    (void)each_line(section,
                    [&](std::size_t, std::string_view,
                        const std::vector<std::string_view>& f) -> std::optional<InitConfigError> {
                        if (f.size() >= 2 && f[0] == "roles") {
                            parts.emplace_back(f[1]);
                        }
                        return std::nullopt;
                    });
    return parts;
}

}  // namespace

auto check_card_section(std::string_view section) -> std::expected<void, InitConfigProblem> {
    if (section.size() > max_init_config_size) {
        return std::unexpected(InitConfigProblem{.line = 0, .error = InitConfigError::too_large});
    }
    // The link and address lines in full, by the real parser, with the
    // roles lines blanked so the numbering stays the section's.
    std::string net;
    std::vector<std::string> parts;
    auto walk =
        each_line(section,
                  [&](std::size_t, std::string_view line,
                      const std::vector<std::string_view>& f) -> std::optional<InitConfigError> {
                      if (f.empty()) {
                          net += '\n';
                          return std::nullopt;
                      }
                      if (f[0] == "link" || f[0] == "address") {
                          net.append(line);
                          net += '\n';
                          return std::nullopt;
                      }
                      if (f[0] != "roles") {
                          return InitConfigError::unknown_directive;
                      }
                      if (f.size() < 2) {
                          return InitConfigError::missing_field;
                      }
                      if (std::ranges::find(card_parts, f[1]) == card_parts.end() ||
                          std::ranges::find(parts, f[1]) != parts.end()) {
                          return InitConfigError::unknown_part;
                      }
                      parts.emplace_back(f[1]);
                      if (!std::ranges::all_of(std::span{f}.subspan(2), good_name)) {
                          return InitConfigError::bad_name;
                      }
                      net += '\n';
                      return std::nullopt;
                  });
    if (!walk) {
        return std::unexpected(walk.error());
    }
    if (auto c = parse_init_config(net); !c) {
        return std::unexpected(c.error());
    }
    return {};
}

auto with_card_section(std::string_view image_text, std::string_view section)
    -> std::expected<std::string, InitConfigProblem> {
    if (auto ok = check_card_section(section); !ok) {
        return std::unexpected(ok.error());
    }
    const auto replaced = card_parts_named(section);
    std::string out;
    out.reserve(image_text.size() + section.size() + 1);
    for (auto raw : std::views::split(image_text, '\n')) {
        const std::string_view line{raw.begin(), raw.end()};
        auto fields = split_fields(line.substr(0, line.find('#')));
        const bool drop = fields.size() >= 2 && fields[0] == "roles" &&
                          std::ranges::find(replaced, fields[1]) != replaced.end();
        // Kept as an empty line, so the image's line numbers still hold.
        if (!drop) {
            out.append(line);
        }
        out += '\n';
    }
    if (!out.empty()) {
        out.pop_back();  // split gave one line more than the newlines
    }
    if (!out.empty() && out.back() != '\n') {
        out += '\n';
    }
    out.append(section);
    return out;
}

auto starts_in(const InitConfig& config, std::string_view part, const Program& p) -> bool {
    if (p.kind != RunKind::service) {
        return true;
    }
    const auto it =
        std::ranges::find_if(config.roles, [&](const RoleSet& r) { return r.part == part; });
    return it == config.roles.end() || std::ranges::find(it->names, p.name) != it->names.end();
}

}  // namespace ak::card
