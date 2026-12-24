// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The card's own health, from helm on a BlueField card (.kiro/specs/
// bluefield2-control-card/ Requirements 6.3-6.6, design "Sharing eight
// cores and 16 GB"; task 8).
//
// CardStatusReporter reports card_status (kind 40): the running and
// fallback slots, each role's restarts and memory, the temperatures,
// per-core load, the eMMC's wear and what the card can carry. It reads
// the cheap parts (slots, restarts, wear) every `check` interval and
// reports when one of them changed, and otherwise once every `interval`
// (a minute), so a role that dies is reported within seconds and a quiet
// card once a minute (Requirement 6.5). Per-core load is over the time
// since the last report.
//
// Restarts come from ak-card-init's role status file
// (/run/ak-card/roles), which init rewrites whenever it starts a
// service:
//
//   role NAME CGROUP RESTARTS
//
// one line per service in init.conf order, NAME and CGROUP as in
// init.conf, RESTARTS the times init restarted it since the card booted.
// It is parsed strictly: a file that does not parse is counted and the
// roles are reported without restarts, never guessed.
//
// CardWatchdog pets the card's SBSA watchdog from helm's main loop
// (Requirement 6.4): opened once with a 30 s timeout, petted at most
// every `pet_every`. The card kernel sets WATCHDOG_NOWAYOUT, so helm
// exiting or hanging resets the card unless init restarts helm and it
// pets again within the timeout.
//
// Not thread-safe: one thread, like the router.

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/card_slots.hpp"
#include "helm/command_router.hpp"
#include "proto/report.hpp"

namespace ak::helm {

inline constexpr std::size_t max_init_status_size = 16 * 1024;
inline constexpr std::size_t max_init_status_roles = 32;

struct InitRoleStatus {
    std::string name;
    std::string cgroup;
    std::uint32_t restarts{0};
    friend auto operator==(const InitRoleStatus&, const InitRoleStatus&) -> bool = default;
};

enum class CardStatusError : std::uint8_t {
    too_large,
    bad_line,
    bad_name,
    bad_count,
    duplicate,
    too_many,
};

[[nodiscard]] auto to_string(CardStatusError e) -> std::string_view;

// The role status file, as init writes it and helm reads it: exactly
// that text (single spaces, every line ending in a newline). Names are
// 1-32 of [a-z0-9_-], unique; RESTARTS is decimal without leading zeros,
// at most u32.
[[nodiscard]] auto encode_init_status(std::span<const InitRoleStatus> roles) -> std::string;
[[nodiscard]] auto parse_init_status(std::string_view text)
    -> std::expected<std::vector<InitRoleStatus>, CardStatusError>;

// The card role a service of init.conf runs as, by its name: helm,
// oar-net, oar-blk, virtio-net (NVIDIA's controller) and system.
[[nodiscard]] auto card_role_for(std::string_view name) -> std::optional<proto::CardRole>;

// The eMMC's life_time ("0x01 0x02\n": DEVICE_LIFE_TIME_EST_TYP_A and _B)
// and pre_eol_info ("0x01\n") from sysfs. nullopt unless every value is
// in range (1..max_emmc_life, 1..max_emmc_pre_eol).
[[nodiscard]] auto parse_emmc_life(std::string_view text)
    -> std::optional<std::pair<std::uint8_t, std::uint8_t>>;
[[nodiscard]] auto parse_emmc_pre_eol(std::string_view text) -> std::optional<std::uint8_t>;

// A thermal zone's temp (millidegrees Celsius, "71500\n") in tenths of a
// degree; nullopt outside what an i16 of tenths holds.
[[nodiscard]] auto parse_millidegrees(std::string_view text) -> std::optional<std::int16_t>;

// /proc/uptime's first field, whole seconds.
[[nodiscard]] auto parse_uptime(std::string_view text) -> std::optional<std::uint64_t>;

struct CpuTimes {
    std::uint64_t busy{0};   // user + nice + system + irq + softirq + steal
    std::uint64_t total{0};  // busy + idle + iowait
    friend auto operator==(const CpuTimes&, const CpuTimes&) -> bool = default;
};

// The per-core "cpuN" lines of /proc/stat, core 0 first; nullopt if they
// do not parse, skip a core, or there are none or more than
// max_card_cores.
[[nodiscard]] auto parse_proc_stat(std::string_view text) -> std::optional<std::vector<CpuTimes>>;

// Per-mille load of each core between two readings (0 for a core idle
// or absent from `before`).
[[nodiscard]] auto core_loads(std::span<const CpuTimes> before, std::span<const CpuTimes> after)
    -> std::vector<std::uint16_t>;

struct CardSensorFile {
    proto::CardSensor sensor{proto::CardSensor::soc};
    std::filesystem::path temp;  // e.g. /sys/class/thermal/thermal_zone0/temp
};

struct CardStatusConfig {
    using Clock = std::chrono::steady_clock;

    std::filesystem::path proc{"/proc"};
    std::filesystem::path cgroup_root{"/sys/fs/cgroup"};
    std::filesystem::path init_status{"/run/ak-card/roles"};
    std::filesystem::path emmc_device{"/sys/block/mmcblk0/device"};
    std::vector<CardSensorFile> sensors;  // strictly increasing sensor
    proto::CardCapacity capacity;         // from helm's configuration
    std::chrono::milliseconds interval{std::chrono::minutes{1}};
    std::chrono::milliseconds check{std::chrono::seconds{5}};
    // The slots (CardUpdater::status). Empty or nullopt: not reported,
    // because card_status always names the running slot.
    std::function<std::optional<CardSlotStatus>()> slots;
    // Empty: steady_clock::now.
    std::function<Clock::time_point()> clock;
};

struct CardStatusStats {
    std::uint64_t reports{0};
    std::uint64_t on_change{0};       // reports sent early for a change
    std::uint64_t slots_unread{0};    // checks with no slot status
    std::uint64_t status_unread{0};   // init's role status did not parse
    std::uint64_t sensors_unread{0};  // sensor reads that failed
    std::uint64_t loads_unread{0};    // /proc/stat did not parse
};

class CardStatusReporter {
public:
    using Clock = CardStatusConfig::Clock;

    // `reports` must outlive the reporter.
    CardStatusReporter(CardStatusConfig config, ReportSink& reports);

    // Reads and reports when due. Call it at least as often as `check`.
    auto poll() -> void;

    // The last status reported.
    [[nodiscard]] auto last() const noexcept -> const std::optional<proto::CardStatus>& {
        return _last;
    }
    [[nodiscard]] auto stats() const noexcept -> const CardStatusStats& { return _stats; }

private:
    // What a change of reports at once.
    struct Key {
        std::optional<CardSlotStatus> slots;
        std::map<proto::CardRole, std::uint32_t> restarts;
        std::uint8_t life_a{0};
        std::uint8_t life_b{0};
        std::uint8_t pre_eol{0};
        auto operator==(const Key& o) const -> bool;
    };

    [[nodiscard]] auto now() const -> Clock::time_point;
    [[nodiscard]] auto read_key(std::vector<InitRoleStatus>& roles) -> Key;
    auto report(const Key& key, std::span<const InitRoleStatus> roles) -> void;

    CardStatusConfig _config;
    ReportSink* _reports;
    std::optional<Key> _reported;
    std::optional<proto::CardStatus> _last;
    std::vector<CpuTimes> _cpu;
    Clock::time_point _next_check{};
    Clock::time_point _next_report{};
    CardStatusStats _stats;
};

inline constexpr std::chrono::seconds card_watchdog_timeout{30};

class CardWatchdog {
public:
    using Clock = std::chrono::steady_clock;

    // Opens `device` (the SBSA watchdog, /dev/watchdog0) and, when it is
    // a watchdog, sets its timeout. A regular file or FIFO is accepted
    // and only written, for tests.
    [[nodiscard]] static auto open(const std::filesystem::path& device,
                                   std::chrono::seconds timeout = card_watchdog_timeout,
                                   std::chrono::milliseconds pet_every = std::chrono::seconds{5})
        -> std::expected<CardWatchdog, std::string>;

    CardWatchdog(const CardWatchdog&) = delete;
    auto operator=(const CardWatchdog&) -> CardWatchdog& = delete;
    CardWatchdog(CardWatchdog&& o) noexcept;
    auto operator=(CardWatchdog&& o) noexcept -> CardWatchdog&;
    ~CardWatchdog();

    // Pets the watchdog if pet_every has passed since the last pet.
    // Returns false if a pet failed.
    auto pet(Clock::time_point now) -> bool;

    [[nodiscard]] auto pets() const noexcept -> std::uint64_t { return _pets; }
    [[nodiscard]] auto failures() const noexcept -> std::uint64_t { return _failures; }

private:
    CardWatchdog(int fd, std::chrono::milliseconds pet_every) noexcept
        : _fd{fd}, _pet_every{pet_every} {}

    int _fd{-1};
    std::chrono::milliseconds _pet_every;
    std::optional<Clock::time_point> _last;
    std::uint64_t _pets{0};
    std::uint64_t _failures{0};
};

}  // namespace ak::helm
