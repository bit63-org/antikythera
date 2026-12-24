// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/init_config.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <ranges>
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

auto starts_in(const InitConfig& config, std::string_view part, const Program& p) -> bool {
    if (p.kind != RunKind::service) {
        return true;
    }
    const auto it =
        std::ranges::find_if(config.roles, [&](const RoleSet& r) { return r.part == part; });
    return it == config.roles.end() || std::ranges::find(it->names, p.name) != it->names.end();
}

}  // namespace ak::card
