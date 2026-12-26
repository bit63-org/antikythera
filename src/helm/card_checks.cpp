// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/card_checks.hpp"

#include "helm/efi_vars.hpp"

#include <algorithm>
#include <fstream>
#include <iterator>
#include <utility>

namespace ak::helm {

namespace {

constexpr std::string_view spaces = " \t\r";

auto trim(std::string_view s) -> std::string_view {
    const auto first = s.find_first_not_of(spaces);
    if (first == std::string_view::npos) {
        return {};
    }
    const auto last = s.find_last_not_of(spaces);
    return s.substr(first, last - first + 1);
}

// Calls f(line) for every line of text.
template<typename F> auto each_line(std::string_view text, F f) -> void {
    while (!text.empty()) {
        const auto end = text.find('\n');
        f(text.substr(0, end));
        if (end == std::string_view::npos) {
            break;
        }
        text.remove_prefix(end + 1);
    }
}

// The whitespace-separated words of a line.
auto words(std::string_view line) -> std::vector<std::string_view> {
    std::vector<std::string_view> out;
    for (;;) {
        const auto start = line.find_first_not_of(spaces);
        if (start == std::string_view::npos) {
            break;
        }
        line.remove_prefix(start);
        const auto end = line.find_first_of(spaces);
        out.push_back(line.substr(0, end));
        if (end == std::string_view::npos) {
            break;
        }
        line.remove_prefix(end);
    }
    return out;
}

// Printable ASCII only, at most identity_text_size characters: what the
// report can carry.
auto text(std::string_view s) -> proto::IdentityText {
    std::string clean;
    for (const char c : trim(s)) {
        if (c >= 0x20 && c <= 0x7E) {
            clean.push_back(c);
        }
    }
    return proto::identity_text(clean);
}

auto read_file(const std::filesystem::path& path) -> std::optional<std::string> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

}  // namespace

auto to_string(CardCheckError e) noexcept -> std::string_view {
    switch (e) {
        case CardCheckError::tool_failed:
            return "a card tool failed";
        case CardCheckError::bad_output:
            return "a card tool's output was not understood";
        case CardCheckError::unreadable:
            return "a card file could not be read";
    }
    return "unknown";
}

// ---- parsers -------------------------------------------------------------------

auto has_arm_crypto(std::string_view cpuinfo) -> bool {
    bool any = false;
    bool all = true;
    each_line(cpuinfo, [&](std::string_view line) {
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || trim(line.substr(0, colon)) != "Features") {
            return;
        }
        any = true;
        const auto w = words(line.substr(colon + 1));
        for (const std::string_view need : {"aes", "pmull", "sha2"}) {
            if (std::ranges::find(w, need) == w.end()) {
                all = false;
            }
        }
    });
    return any && all;
}

auto parse_cpu_model(std::string_view mlxconfig) -> std::expected<proto::CardMode, CardCheckError> {
    std::optional<proto::CardMode> mode;
    each_line(mlxconfig, [&](std::string_view line) {
        const auto w = words(line);
        if (w.size() >= 2 && w[0] == "INTERNAL_CPU_MODEL") {
            mode = w[1].starts_with("EMBEDDED_CPU") ? proto::CardMode::dpu : proto::CardMode::nic;
        }
    });
    if (!mode) {
        return std::unexpected(CardCheckError::bad_output);
    }
    return *mode;
}

auto colon_field(std::string_view text, std::string_view key) -> std::optional<std::string> {
    std::optional<std::string> out;
    each_line(text, [&](std::string_view line) {
        const auto colon = line.find(':');
        if (!out && colon != std::string_view::npos && trim(line.substr(0, colon)) == key) {
            out = std::string{trim(line.substr(colon + 1))};
        }
    });
    return out;
}

auto vpd_field(std::string_view mlxvpd, std::string_view keyword) -> std::optional<std::string> {
    // Rows are `  KW   Description words   value`, the value the last word.
    std::optional<std::string> out;
    each_line(mlxvpd, [&](std::string_view line) {
        const auto w = words(line);
        if (!out && w.size() >= 2 && w[0] == keyword) {
            out = std::string{w.back()};
        }
    });
    return out;
}

auto parse_privhost(std::string_view mlxprivhost) -> proto::HostRestriction {
    const auto level = colon_field(mlxprivhost, "level");
    if (!level) {
        return proto::HostRestriction::unknown;
    }
    bool restricted = *level == "RESTRICTED";
    for (const std::string_view key :
         {"disable_rshim", "disable_tracer", "disable_counter_rd", "disable_port_owner"}) {
        const auto v = colon_field(mlxprivhost, key);
        if (!v) {
            return proto::HostRestriction::unknown;
        }
        restricted = restricted && *v == "TRUE";
    }
    return restricted ? proto::HostRestriction::restricted : proto::HostRestriction::unrestricted;
}

auto parse_virtnet_version(std::string_view output) -> std::string {
    const auto digit = [](char c) { return c >= '0' && c <= '9'; };
    std::size_t i = 0;
    while (i < output.size()) {
        if (!digit(output[i]) || (i > 0 && (digit(output[i - 1]) || output[i - 1] == '.'))) {
            ++i;
            continue;
        }
        std::size_t end = i;
        while (end < output.size() && (digit(output[end]) || output[end] == '.')) {
            ++end;
        }
        auto v = output.substr(i, end - i);
        while (!v.empty() && v.back() == '.') {
            v.remove_suffix(1);
        }
        // A bare number (a count, a port) is not a version.
        if (v.find('.') != std::string_view::npos) {
            return std::string{v};
        }
        i = end;
    }
    return {};
}

auto parse_card_facts(std::string_view text_in) -> std::expected<CardFacts, CardCheckError> {
    CardFacts f;
    bool have_mode = false;
    bool bad = false;
    each_line(text_in, [&](std::string_view line) {
        line = trim(line);
        if (line.empty() || line.front() == '#') {
            return;
        }
        const auto gap = line.find_first_of(spaces);
        const auto key = line.substr(0, gap);
        const auto value =
            gap == std::string_view::npos ? std::string_view{} : trim(line.substr(gap));
        if (key == "mode") {
            have_mode = value == "dpu" || value == "nic";
            bad = bad || !have_mode;
            f.mode = value == "dpu" ? proto::CardMode::dpu : proto::CardMode::nic;
        } else if (key == "crypto" || key == "secure_boot" || key == "debug_image") {
            bad = bad || (value != "yes" && value != "no");
            (key == "crypto"        ? f.crypto
             : key == "secure_boot" ? f.secure_boot
                                    : f.debug_image) = value == "yes";
        } else if (key == "model") {
            f.model = text(value);
        } else if (key == "psid") {
            f.psid = text(value);
        } else if (key == "serial") {
            f.serial = text(value);
        } else if (key == "nic_firmware") {
            f.nic_firmware = text(value);
        } else if (key == "atf") {
            f.atf = text(value);
        } else if (key == "uefi") {
            f.uefi = text(value);
        } else if (key == "emulation") {
            f.emulation = text(value);
        }
    });
    if (bad || !have_mode) {
        return std::unexpected(CardCheckError::bad_output);
    }
    return f;
}

// ---- bluefield2 ----------------------------------------------------------------

Bluefield2CardChecks::Bluefield2CardChecks(Bluefield2CardConfig config, CommandRunner& runner)
    : _config{std::move(config)}, _runner{&runner} {}

auto Bluefield2CardChecks::output(std::vector<std::string> argv)
    -> std::expected<std::string, CardCheckError> {
    auto r = _runner->run(argv, {}, _config.timeout);
    if (!r || r->exit_code != 0) {
        return std::unexpected(CardCheckError::tool_failed);
    }
    return std::move(r->output);
}

auto Bluefield2CardChecks::read() -> std::expected<CardFacts, CardCheckError> {
    CardFacts f;
    auto cfg = output({"mlxconfig", "-d", _config.device, "q", "INTERNAL_CPU_MODEL"});
    if (!cfg) {
        return std::unexpected(cfg.error());
    }
    auto mode = parse_cpu_model(*cfg);
    if (!mode) {
        return std::unexpected(mode.error());
    }
    f.mode = *mode;
    auto cpuinfo = read_file(_config.cpuinfo);
    if (!cpuinfo) {
        return std::unexpected(CardCheckError::unreadable);
    }
    f.crypto = has_arm_crypto(*cpuinfo);
    EfivarfsVariables vars{_config.efivars};
    f.secure_boot = read_secure_boot(vars).value_or(false);
    f.debug_image = cmdline_debug(read_file(_config.cmdline).value_or(""));
    // The identity: a field that cannot be read stays empty, which the
    // report allows for firmware versions, not for model, PSID or serial.
    auto flint = output({"flint", "-d", _config.device, "q"});
    auto vpd = output({"mlxvpd", "-d", _config.device});
    if (!flint || !vpd) {
        return std::unexpected(CardCheckError::tool_failed);
    }
    const auto psid = colon_field(*flint, "PSID");
    const auto model = vpd_field(*vpd, "PN");
    const auto serial = vpd_field(*vpd, "SN");
    if (!psid || !model || !serial || psid->empty() || model->empty() || serial->empty()) {
        return std::unexpected(CardCheckError::bad_output);
    }
    f.psid = text(*psid);
    f.model = text(*model);
    f.serial = text(*serial);
    f.nic_firmware = text(colon_field(*flint, "FW Version").value_or(""));
    if (auto ver = output({"bfver"})) {
        // `ATF: v2.2(release):4.2.0-...` and `UEFI: 4.2.0-...`: the text
        // after the first colon, which may itself hold colons.
        f.atf = text(colon_field(*ver, "ATF").value_or(""));
        f.uefi = text(colon_field(*ver, "UEFI").value_or(""));
    }
    // No controller (the tool is missing, or exits non-zero because the
    // controller is not running) is an answer, not a failed check: the
    // card's guest NICs are then VFs.
    if (auto ver = output({"virtnet", "version"})) {
        f.emulation = text(parse_virtnet_version(*ver));
    }
    return f;
}

MlxHostRestriction::MlxHostRestriction(Bluefield2CardConfig config, CommandRunner& runner)
    : _config{std::move(config)}, _runner{&runner} {}

auto MlxHostRestriction::apply() -> std::expected<void, CardCheckError> {
    auto r = _runner->run({"mlxprivhost", "-d", _config.device, "r", "--disable_rshim",
                           "--disable_tracer", "--disable_counter_rd", "--disable_port_owner"},
                          {}, _config.timeout);
    if (!r || r->exit_code != 0) {
        return std::unexpected(CardCheckError::tool_failed);
    }
    return {};
}

auto MlxHostRestriction::read_back() -> proto::HostRestriction {
    auto r = _runner->run({"mlxprivhost", "-d", _config.device, "q"}, {}, _config.timeout);
    if (!r || r->exit_code != 0) {
        return proto::HostRestriction::unknown;
    }
    return parse_privhost(r->output);
}

// ---- harbor --------------------------------------------------------------------

auto FileCardChecks::read() -> std::expected<CardFacts, CardCheckError> {
    auto t = read_file(_path);
    if (!t) {
        return std::unexpected(CardCheckError::unreadable);
    }
    return parse_card_facts(*t);
}

auto FileHostRestriction::read_back() -> proto::HostRestriction {
    auto t = read_file(_path);
    if (!t) {
        return proto::HostRestriction::unknown;
    }
    const auto v = trim(*t);
    const auto line = trim(v.substr(0, v.find('\n')));
    if (line == "restricted") {
        return proto::HostRestriction::restricted;
    }
    if (line == "unrestricted") {
        return proto::HostRestriction::unrestricted;
    }
    return proto::HostRestriction::unknown;
}

// ---- the gate ------------------------------------------------------------------

auto CardGate::faults() const -> std::vector<proto::HostFaultReport> {
    constexpr std::uint8_t helm_board = 0xFF;
    std::vector<proto::HostFaultReport> out;
    if (!facts || facts->mode != proto::CardMode::dpu) {
        out.push_back({.code = proto::FaultCode::card_mode,
                       .slot = helm_board,
                       .detail = facts ? static_cast<std::uint64_t>(facts->mode) : 0});
    }
    if (restriction != proto::HostRestriction::restricted) {
        out.push_back({.code = proto::FaultCode::host_unrestricted,
                       .slot = helm_board,
                       .detail = static_cast<std::uint64_t>(restriction)});
    }
    if (facts && !facts->crypto) {
        out.push_back({.code = proto::FaultCode::card_no_crypto, .slot = helm_board, .detail = 0});
    }
    if (firmware) {
        if (auto f = firmware->fault()) {
            out.push_back(*f);
        }
    }
    return out;
}

auto CardGate::identity(proto::CardUse use) const -> std::optional<proto::IdentityCard> {
    if (!facts || facts->model[0] == '\0' || facts->psid[0] == '\0' || facts->serial[0] == '\0') {
        return std::nullopt;
    }
    return proto::IdentityCard{.use = use,
                               .slot = std::nullopt,
                               .mode = facts->mode,
                               .restriction = restriction,
                               .flags = static_cast<std::uint8_t>(
                                   (facts->crypto ? proto::card_crypto : 0U) |
                                   (facts->secure_boot ? proto::card_secure_boot : 0U) |
                                   (facts->debug_image ? proto::card_debug_image : 0U) |
                                   (facts->emulation[0] != '\0' ? proto::card_virtio_net : 0U)),
                               .image_digest = {},
                               .model = facts->model,
                               .psid = facts->psid,
                               .serial = facts->serial,
                               .nic_firmware = facts->nic_firmware,
                               .atf = facts->atf,
                               .uefi = facts->uefi,
                               .emulation = facts->emulation};
}

auto read_secure_boot(EfiVariables& vars) -> std::optional<bool> {
    const auto sb = vars.read("SecureBoot");
    const auto setup = vars.read("SetupMode");
    if (!sb || !setup || (!*sb && !*setup)) {
        return std::nullopt;
    }
    const auto one = [](const std::optional<std::vector<std::byte>>& v, std::byte want) {
        return v && v->size() == 1 && v->front() == want;
    };
    return one(*sb, std::byte{1}) && one(*setup, std::byte{0});
}

auto cmdline_debug(std::string_view cmdline) -> bool {
    std::size_t pos = 0;
    while (pos < cmdline.size()) {
        while (pos < cmdline.size() && (cmdline[pos] == ' ' || cmdline[pos] == '\n')) {
            ++pos;
        }
        const auto end = cmdline.find_first_of(" \n", pos);
        const auto word = cmdline.substr(pos, end == std::string_view::npos ? end : end - pos);
        if (word == "ak.debug") {
            return true;
        }
        if (end == std::string_view::npos) {
            break;
        }
        pos = end;
    }
    return false;
}

auto run_card_gate(CardChecks& checks, HostRestrictionControl& restriction) -> CardGate {
    CardGate g;
    // Restrict first, so the window the host has before it is closed is as
    // short as this process can make it (design "Isolation from the host").
    (void)restriction.apply();
    g.restriction = restriction.read_back();
    auto facts = checks.read();
    if (facts) {
        g.facts = *facts;
    } else {
        g.facts_error = facts.error();
    }
    return g;
}

}  // namespace ak::helm
