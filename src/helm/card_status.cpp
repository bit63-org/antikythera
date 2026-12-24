// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/card_status.hpp"

#include <fcntl.h>
#include <linux/watchdog.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fstream>
#include <limits>
#include <set>
#include <sstream>
#include <utility>

namespace ak::helm {

namespace {

auto read_small(const std::filesystem::path& path, std::size_t limit = 64 * 1024)
    -> std::optional<std::string> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    std::string text(limit + 1, '\0');
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    const auto got = static_cast<std::size_t>(in.gcount());
    if (got > limit || in.bad()) {
        return std::nullopt;
    }
    text.resize(got);
    return text;
}

auto split(std::string_view line) -> std::vector<std::string_view> {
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

template<class T> auto parse_number(std::string_view text, int base = 10) -> std::optional<T> {
    if (text.empty() || text.front() == '+' || text.front() == '-') {
        return std::nullopt;
    }
    T v{};
    const char* const begin = text.data();
    const char* const end = begin + text.size();
    const auto [p, ec] = std::from_chars(begin, end, v, base);
    if (ec != std::errc{} || p != end) {
        return std::nullopt;
    }
    return v;
}

auto good_name(std::string_view n) -> bool {
    return !n.empty() && n.size() <= 32 && std::ranges::all_of(n, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    });
}

auto trim_newline(std::string_view t) -> std::string_view {
    if (!t.empty() && t.back() == '\n') {
        t.remove_suffix(1);
    }
    return t;
}

// "0x0b" -> 11; sysfs prints the eMMC's EXT_CSD bytes this way.
auto parse_hex_byte(std::string_view t) -> std::optional<std::uint8_t> {
    if (t.size() < 3 || t.size() > 4 || t[0] != '0' || (t[1] != 'x' && t[1] != 'X')) {
        return std::nullopt;
    }
    return parse_number<std::uint8_t>(t.substr(2), 16);
}

// memory.max: "max" (no limit) or bytes.
auto parse_memory(std::string_view t) -> std::optional<std::uint64_t> {
    t = trim_newline(t);
    if (t == "max") {
        return 0;
    }
    return parse_number<std::uint64_t>(t);
}

}  // namespace

auto to_string(CardStatusError e) -> std::string_view {
    switch (e) {
        case CardStatusError::too_large:
            return "too large";
        case CardStatusError::bad_line:
            return "bad line";
        case CardStatusError::bad_name:
            return "bad name";
        case CardStatusError::bad_count:
            return "bad restart count";
        case CardStatusError::duplicate:
            return "duplicate role";
        case CardStatusError::too_many:
            return "too many roles";
    }
    return "unknown";
}

auto encode_init_status(std::span<const InitRoleStatus> roles) -> std::string {
    std::string out;
    for (const auto& r : roles) {
        out += "role " + r.name + " " + r.cgroup + " " + std::to_string(r.restarts) + "\n";
    }
    return out;
}

auto parse_init_status(std::string_view text)
    -> std::expected<std::vector<InitRoleStatus>, CardStatusError> {
    if (text.size() > max_init_status_size) {
        return std::unexpected(CardStatusError::too_large);
    }
    std::vector<InitRoleStatus> out;
    std::set<std::string_view> names;
    while (!text.empty()) {
        const auto nl = text.find('\n');
        if (nl == std::string_view::npos) {
            return std::unexpected(CardStatusError::bad_line);  // every line ends
        }
        const auto line = text.substr(0, nl);
        text.remove_prefix(nl + 1);
        const auto f = split(line);
        if (f.size() != 4 || f[0] != "role") {
            return std::unexpected(CardStatusError::bad_line);
        }
        if (!good_name(f[1]) || !good_name(f[2])) {
            return std::unexpected(CardStatusError::bad_name);
        }
        const auto restarts = parse_number<std::uint32_t>(f[3]);
        if (!restarts) {
            return std::unexpected(CardStatusError::bad_count);
        }
        // Exactly as init writes it: single spaces, no leading zeros.
        if (line != "role " + std::string{f[1]} + " " + std::string{f[2]} + " " +
                        std::to_string(*restarts)) {
            return std::unexpected(CardStatusError::bad_line);
        }
        if (!names.insert(f[1]).second) {
            return std::unexpected(CardStatusError::duplicate);
        }
        if (out.size() == max_init_status_roles) {
            return std::unexpected(CardStatusError::too_many);
        }
        out.push_back(
            {.name = std::string{f[1]}, .cgroup = std::string{f[2]}, .restarts = *restarts});
    }
    return out;
}

auto card_role_for(std::string_view name) -> std::optional<proto::CardRole> {
    if (name == "helm") {
        return proto::CardRole::helm;
    }
    if (name == "oar-net") {
        return proto::CardRole::oar_net;
    }
    if (name == "oar-blk") {
        return proto::CardRole::oar_blk;
    }
    if (name == "virtio-net") {
        return proto::CardRole::virtio_net_controller;
    }
    if (name == "system") {
        return proto::CardRole::system;
    }
    return std::nullopt;
}

auto parse_emmc_life(std::string_view text)
    -> std::optional<std::pair<std::uint8_t, std::uint8_t>> {
    const auto f = split(trim_newline(text));
    if (f.size() != 2) {
        return std::nullopt;
    }
    const auto a = parse_hex_byte(f[0]);
    const auto b = parse_hex_byte(f[1]);
    if (!a || !b || *a == 0 || *b == 0 || *a > proto::max_emmc_life || *b > proto::max_emmc_life) {
        return std::nullopt;
    }
    return std::pair{*a, *b};
}

auto parse_emmc_pre_eol(std::string_view text) -> std::optional<std::uint8_t> {
    const auto v = parse_hex_byte(trim_newline(text));
    if (!v || *v == 0 || *v > proto::max_emmc_pre_eol) {
        return std::nullopt;
    }
    return v;
}

auto parse_millidegrees(std::string_view text) -> std::optional<std::int16_t> {
    text = trim_newline(text);
    const bool negative = !text.empty() && text.front() == '-';
    const auto v = parse_number<std::int64_t>(negative ? text.substr(1) : text);
    if (!v) {
        return std::nullopt;
    }
    const std::int64_t tenths = (negative ? -*v : *v) / 100;
    if (tenths < std::numeric_limits<std::int16_t>::min() ||
        tenths > std::numeric_limits<std::int16_t>::max()) {
        return std::nullopt;
    }
    return static_cast<std::int16_t>(tenths);
}

auto parse_uptime(std::string_view text) -> std::optional<std::uint64_t> {
    const auto f = split(trim_newline(text));
    if (f.size() != 2) {
        return std::nullopt;
    }
    const auto dot = f[0].find('.');
    return parse_number<std::uint64_t>(f[0].substr(0, dot));
}

auto parse_proc_stat(std::string_view text) -> std::optional<std::vector<CpuTimes>> {
    std::vector<CpuTimes> out;
    while (!text.empty()) {
        const auto nl = text.find('\n');
        const auto line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        if (!line.starts_with("cpu") || line.size() < 4 || line[3] == ' ') {
            continue;  // the "cpu" total, or not a cpu line
        }
        const auto f = split(line);
        const auto core = parse_number<std::size_t>(f[0].substr(3));
        if (!core || *core != out.size() || f.size() < 9 || out.size() == proto::max_card_cores) {
            return std::nullopt;
        }
        std::uint64_t v[8]{};
        for (std::size_t i = 0; i < 8; ++i) {
            const auto n = parse_number<std::uint64_t>(f[i + 1]);
            if (!n) {
                return std::nullopt;
            }
            v[i] = *n;
        }
        // user nice system idle iowait irq softirq steal
        const std::uint64_t busy = v[0] + v[1] + v[2] + v[5] + v[6] + v[7];
        out.push_back({.busy = busy, .total = busy + v[3] + v[4]});
    }
    if (out.empty()) {
        return std::nullopt;
    }
    return out;
}

auto core_loads(std::span<const CpuTimes> before, std::span<const CpuTimes> after)
    -> std::vector<std::uint16_t> {
    std::vector<std::uint16_t> out;
    out.reserve(after.size());
    for (std::size_t i = 0; i < after.size(); ++i) {
        const CpuTimes b = i < before.size() ? before[i] : CpuTimes{};
        const auto& a = after[i];
        if (a.total <= b.total || a.busy < b.busy) {
            out.push_back(0);
            continue;
        }
        const auto busy = std::min(a.busy - b.busy, a.total - b.total);
        out.push_back(
            static_cast<std::uint16_t>((busy * proto::max_core_load) / (a.total - b.total)));
    }
    return out;
}

auto CardStatusReporter::Key::operator==(const Key& o) const -> bool {
    const auto same_slots =
        slots.has_value() == o.slots.has_value() &&
        (!slots || (slots->running == o.slots->running && slots->fallback == o.slots->fallback));
    return same_slots && restarts == o.restarts && life_a == o.life_a && life_b == o.life_b &&
           pre_eol == o.pre_eol;
}

CardStatusReporter::CardStatusReporter(CardStatusConfig config, ReportSink& reports)
    : _config{std::move(config)}, _reports{&reports} {}

auto CardStatusReporter::now() const -> Clock::time_point {
    return _config.clock ? _config.clock() : Clock::now();
}

auto CardStatusReporter::read_key(std::vector<InitRoleStatus>& roles) -> Key {
    Key k;
    k.slots = _config.slots ? _config.slots() : std::nullopt;
    if (const auto text = read_small(_config.init_status, max_init_status_size)) {
        if (auto parsed = parse_init_status(*text)) {
            roles = std::move(*parsed);
        } else {
            ++_stats.status_unread;
        }
    } else {
        ++_stats.status_unread;
    }
    for (const auto& r : roles) {
        if (const auto role = card_role_for(r.name)) {
            k.restarts.try_emplace(*role, r.restarts);
        }
    }
    if (const auto life = read_small(_config.emmc_device / "life_time")) {
        if (const auto ab = parse_emmc_life(*life)) {
            k.life_a = ab->first;
            k.life_b = ab->second;
        }
    }
    if (const auto eol = read_small(_config.emmc_device / "pre_eol_info")) {
        k.pre_eol = parse_emmc_pre_eol(*eol).value_or(0);
    }
    return k;
}

auto CardStatusReporter::report(const Key& key, std::span<const InitRoleStatus> roles) -> void {
    proto::CardStatus s;
    s.running_slot = key.slots->running;
    s.fallback_slot = key.slots->fallback;
    s.emmc_life_a = key.life_a;
    s.emmc_life_b = key.life_b;
    s.emmc_pre_eol = key.pre_eol;
    s.capacity = _config.capacity;
    if (const auto up = read_small(_config.proc / "uptime")) {
        s.uptime_s = parse_uptime(*up).value_or(0);
    }
    // One entry per role, by role; the system cgroup counts as the system
    // role when no service is named system.
    std::map<proto::CardRole, proto::CardRoleStatus> by_role;
    const auto add = [&](proto::CardRole role, const std::string& cgroup, std::uint32_t restarts) {
        if (by_role.contains(role) || by_role.size() == proto::max_card_roles) {
            return;
        }
        proto::CardRoleStatus r{.role = role, .restarts = restarts};
        const auto dir = _config.cgroup_root / cgroup;
        if (const auto cur = read_small(dir / "memory.current")) {
            r.memory_bytes = parse_memory(*cur).value_or(0);
        }
        if (const auto max = read_small(dir / "memory.max")) {
            r.memory_limit = parse_memory(*max).value_or(0);
        }
        by_role.emplace(role, r);
    };
    for (const auto& r : roles) {
        if (const auto role = card_role_for(r.name)) {
            add(*role, r.cgroup, r.restarts);
        }
    }
    if (std::filesystem::exists(_config.cgroup_root / "system")) {
        add(proto::CardRole::system, "system", 0);
    }
    for (const auto& [role, r] : by_role) {
        s.roles.push_back(r);
    }
    for (const auto& sensor : _config.sensors) {
        const auto t = read_small(sensor.temp);
        const auto tenths = t ? parse_millidegrees(*t) : std::nullopt;
        if (!tenths) {
            ++_stats.sensors_unread;
            continue;
        }
        if (s.temperatures.size() < proto::max_card_sensors &&
            (s.temperatures.empty() || s.temperatures.back().sensor < sensor.sensor)) {
            s.temperatures.push_back({.sensor = sensor.sensor, .decidegrees = *tenths});
        }
    }
    const auto stat = read_small(_config.proc / "stat", 256 * 1024);
    auto cpu = stat ? parse_proc_stat(*stat) : std::nullopt;
    if (cpu) {
        s.core_loads = core_loads(_cpu, *cpu);
        _cpu = std::move(*cpu);
    } else {
        ++_stats.loads_unread;
        s.core_loads.assign(std::max<std::size_t>(_cpu.size(), 1), 0);
    }
    _reports->report(s);
    _last = std::move(s);
    _reported = key;
    ++_stats.reports;
}

auto CardStatusReporter::poll() -> void {
    const auto t = now();
    if (t < _next_check) {
        return;
    }
    _next_check = t + _config.check;
    std::vector<InitRoleStatus> roles;
    const auto key = read_key(roles);
    if (!key.slots) {
        ++_stats.slots_unread;
        return;
    }
    const bool changed = _reported && !(*_reported == key);
    if (!_reported || changed || t >= _next_report) {
        if (changed && t < _next_report) {
            ++_stats.on_change;
        }
        report(key, roles);
        _next_report = t + _config.interval;
    }
}

auto CardWatchdog::open(const std::filesystem::path& device, std::chrono::seconds timeout,
                        std::chrono::milliseconds pet_every)
    -> std::expected<CardWatchdog, std::string> {
    const int fd = ::open(device.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return std::unexpected("cannot open " + device.string() + ": " + std::strerror(errno));
    }
    struct stat st{};
    if (::fstat(fd, &st) == 0 && S_ISCHR(st.st_mode)) {
        int seconds = static_cast<int>(timeout.count());
        if (::ioctl(fd, WDIOC_SETTIMEOUT, &seconds) != 0) {
            const int e = errno;
            ::close(fd);
            return std::unexpected("cannot set the watchdog timeout: " +
                                   std::string{std::strerror(e)});
        }
        // A driver may round the timeout; petting must stay well inside it.
        if (std::chrono::seconds{seconds} <=
            std::chrono::duration_cast<std::chrono::seconds>(pet_every * 2)) {
            ::close(fd);
            return std::unexpected("watchdog timeout " + std::to_string(seconds) +
                                   " s is too short to pet every " +
                                   std::to_string(pet_every.count()) + " ms");
        }
    }
    return CardWatchdog{fd, pet_every};
}

CardWatchdog::CardWatchdog(CardWatchdog&& o) noexcept
    : _fd{std::exchange(o._fd, -1)},
      _pet_every{o._pet_every},
      _last{o._last},
      _pets{o._pets},
      _failures{o._failures} {}

auto CardWatchdog::operator=(CardWatchdog&& o) noexcept -> CardWatchdog& {
    if (this != &o) {
        if (_fd >= 0) {
            ::close(_fd);
        }
        _fd = std::exchange(o._fd, -1);
        _pet_every = o._pet_every;
        _last = o._last;
        _pets = o._pets;
        _failures = o._failures;
    }
    return *this;
}

// Never writes the magic close character 'V': closing must not stop the
// watchdog, or helm exiting would leave the card unwatched.
CardWatchdog::~CardWatchdog() {
    if (_fd >= 0) {
        ::close(_fd);
    }
}

auto CardWatchdog::pet(Clock::time_point now) -> bool {
    if (_last && now - *_last < _pet_every) {
        return true;
    }
    const char k = 'k';
    if (::write(_fd, &k, 1) != 1) {
        ++_failures;
        return false;
    }
    _last = now;
    ++_pets;
    return true;
}

}  // namespace ak::helm
