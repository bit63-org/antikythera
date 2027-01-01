// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The identity file (.kiro/specs/server-provisioning/ Requirement 2.7,
// design "Identity from outside the image"): what helm writes once it
// knows which server it is, so that the roles beside it, which a fleet's
// shared image cannot name either, take the same server ID instead of
// one on their command line. helm learns the ID at enrollment and keeps
// it in its sealed enrollment record; the file is only a copy in a tmpfs
// (/run/ak/identity), rewritten at every start.
//
// The format, one directive per line, nothing else (no comments, no blank
// lines, each directive at most once, in any order):
//
//   server-id N     the server, 1 to 2^64-1 (required)
//   vtep ADDR       this board's underlay IPv6 address, from helm's host
//                   section (optional: a role that needs it and finds
//                   none takes it from its command line)
//
// A role given `--identity FILE` waits for the file, then adds the
// file's values to its command line where the command line has none,
// and refuses to start where the two disagree: a stale or mistaken
// command line must not silently win over the server helm enrolled as.

#include <arpa/inet.h>
#include <netinet/in.h>

#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

namespace ak {

inline constexpr std::size_t max_identity_file_size = 4096;
inline constexpr std::string_view default_identity_file = "/run/ak/identity";
inline constexpr std::string_view arg_identity = "--identity";

struct IdentityFile {
    std::uint64_t server_id = 0;
    std::string vtep;  // empty: none

    auto operator==(const IdentityFile&) const -> bool = default;
};

namespace detail {

inline auto identity_ipv6_ok(std::string_view text) -> bool {
    if (text.empty() || text.size() >= INET6_ADDRSTRLEN) {
        return false;
    }
    const std::string s{text};
    in6_addr addr{};
    return ::inet_pton(AF_INET6, s.c_str(), &addr) == 1;
}

inline auto identity_u64(std::string_view text) -> std::optional<std::uint64_t> {
    std::uint64_t v = 0;
    const auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (text.empty() || ec != std::errc{} || p != text.data() + text.size()) {
        return std::nullopt;
    }
    return v;
}

}  // namespace detail

/// Parses the file's text; the error names the line.
inline auto parse_identity_file(std::string_view text) -> std::expected<IdentityFile, std::string> {
    if (text.size() > max_identity_file_size) {
        return std::unexpected("identity file is over " + std::to_string(max_identity_file_size) +
                               " bytes");
    }
    IdentityFile out;
    bool have_id = false;
    bool have_vtep = false;
    std::size_t line_no = 0;
    while (!text.empty()) {
        ++line_no;
        const auto nl = text.find('\n');
        if (nl == std::string_view::npos) {
            return std::unexpected("identity file line " + std::to_string(line_no) +
                                   ": no newline at its end");
        }
        const auto line = text.substr(0, nl);
        text.remove_prefix(nl + 1);
        const auto fail = [&](std::string_view why) {
            return std::unexpected("identity file line " + std::to_string(line_no) + ": " +
                                   std::string{why});
        };
        const auto sp = line.find(' ');
        if (sp == std::string_view::npos || sp == 0 || sp + 1 == line.size()) {
            return fail("not NAME VALUE");
        }
        const auto name = line.substr(0, sp);
        const auto value = line.substr(sp + 1);
        if (name == "server-id") {
            const auto id = detail::identity_u64(value);
            if (have_id) {
                return fail("server-id twice");
            }
            if (!id || *id == 0) {
                return fail("server-id must be 1 to 2^64-1");
            }
            out.server_id = *id;
            have_id = true;
        } else if (name == "vtep") {
            if (have_vtep) {
                return fail("vtep twice");
            }
            if (!detail::identity_ipv6_ok(value)) {
                return fail("vtep must be an IPv6 address");
            }
            out.vtep = std::string{value};
            have_vtep = true;
        } else {
            return fail("unknown directive");
        }
    }
    if (!have_id) {
        return std::unexpected("identity file has no server-id");
    }
    return out;
}

/// The file's text: parse_identity_file() of it gives `id` back.
inline auto format_identity_file(const IdentityFile& id) -> std::string {
    std::string out = "server-id " + std::to_string(id.server_id) + "\n";
    if (!id.vtep.empty()) {
        out += "vtep " + id.vtep + "\n";
    }
    return out;
}

/// The file at `path`, or nullopt while it does not exist yet; an error
/// once it exists and does not parse.
inline auto read_identity_file(const std::string& path)
    -> std::expected<std::optional<IdentityFile>, std::string> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::optional<IdentityFile>{};
    }
    std::string text;
    text.resize(max_identity_file_size + 1);
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    text.resize(static_cast<std::size_t>(in.gcount()));
    auto parsed = parse_identity_file(text);
    if (!parsed) {
        return std::unexpected(path + ": " + parsed.error());
    }
    return std::optional<IdentityFile>{std::move(*parsed)};
}

/// Writes `id` to `path` (creating its directory), replacing the file
/// whole: a role reading it never sees half of it.
inline auto write_identity_file(const std::filesystem::path& path, const IdentityFile& id)
    -> std::expected<void, std::string> {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) {
        return std::unexpected(path.parent_path().string() + ": " + ec.message());
    }
    auto tmp = path;
    tmp += ".tmp";
    {
        std::ofstream out{tmp, std::ios::binary | std::ios::trunc};
        out << format_identity_file(id);
        out.flush();
        if (!out) {
            return std::unexpected("cannot write " + tmp.string());
        }
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        return std::unexpected(path.string() + ": " + ec.message());
    }
    return {};
}

/// The values a role's arguments take from an identity file: `args` with
/// `--identity FILE` removed, and `--server-id N` (and, when `vtep_arg` is
/// given and the file has one, `VTEP_ARG ADDR`) appended where `args` has
/// none. An argument that is there already must equal the file's.
inline auto merge_identity_args(std::vector<std::string> args, const IdentityFile& id,
                                std::string_view server_id_arg,
                                std::optional<std::string_view> vtep_arg)
    -> std::expected<std::vector<std::string>, std::string> {
    std::vector<std::string> out;
    bool have_id = false;
    bool have_vtep = false;
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (args[i] == arg_identity) {
            ++i;  // checked by the caller: it has a value
            continue;
        }
        if (i + 1 < args.size() && args[i] == server_id_arg) {
            const auto given = detail::identity_u64(args[i + 1]);
            if (!given || *given != id.server_id) {
                return std::unexpected(std::string{server_id_arg} + " " + args[i + 1] +
                                       " but helm is server " + std::to_string(id.server_id));
            }
            have_id = true;
        } else if (vtep_arg && !id.vtep.empty() && i + 1 < args.size() && args[i] == *vtep_arg) {
            if (args[i + 1] != id.vtep) {
                return std::unexpected(std::string{*vtep_arg} + " " + args[i + 1] +
                                       " but the identity file's vtep is " + id.vtep);
            }
            have_vtep = true;
        }
        out.push_back(std::move(args[i]));
    }
    if (!have_id) {
        out.emplace_back(server_id_arg);
        out.push_back(std::to_string(id.server_id));
    }
    if (vtep_arg && !id.vtep.empty() && !have_vtep) {
        out.emplace_back(*vtep_arg);
        out.push_back(id.vtep);
    }
    return out;
}

/// A role's main: when argv names `--identity FILE` (once), waits for the
/// file and returns argv with its values merged in (merge_identity_args);
/// without it, argv as it is. `log` prefixes the one line printed while
/// waiting and any refusal.
inline auto identity_argv(std::span<char*> argv, std::string_view log,
                          std::string_view server_id_arg, std::optional<std::string_view> vtep_arg)
    -> std::expected<std::vector<std::string>, std::string> {
    std::vector<std::string> args;
    std::optional<std::string> path;
    for (std::size_t i = 0; i < argv.size(); ++i) {
        args.emplace_back(argv[i]);
        if (i > 0 && args.back() == arg_identity) {
            if (path || i + 1 >= argv.size() || argv[i + 1][0] == '\0') {
                return std::unexpected(std::string{arg_identity} + " needs one FILE, once");
            }
            path = argv[i + 1];
        }
    }
    if (!path) {
        return args;
    }
    bool said = false;
    while (true) {
        auto read = read_identity_file(*path);
        if (!read) {
            return std::unexpected(read.error());
        }
        if (*read) {
            std::vector<std::string> rest(args.begin() + 1, args.end());
            auto merged = merge_identity_args(std::move(rest), **read, server_id_arg, vtep_arg);
            if (!merged) {
                return std::unexpected(merged.error());
            }
            merged->insert(merged->begin(), args.front());
            std::println(stderr, "{}: server {} (from {})", log, (*read)->server_id, *path);
            return merged;
        }
        if (!said) {
            std::println(stderr, "{}: waiting for {}: helm writes it once it knows its server", log,
                         *path);
            said = true;
        }
        std::this_thread::sleep_for(std::chrono::seconds{1});
    }
}

/// `args` as a main's argv (null-terminated), pointing into `args`.
inline auto argv_of(std::vector<std::string>& args) -> std::vector<char*> {
    std::vector<char*> out;
    out.reserve(args.size() + 1);
    for (auto& a : args) {
        out.push_back(a.data());
    }
    out.push_back(nullptr);
    return out;
}

}  // namespace ak
