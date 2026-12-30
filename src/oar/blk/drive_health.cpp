// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/drive_health.hpp"

#include <limits>

#include "common/wire.hpp"

namespace ak::oar::blk {

namespace {

// SMART / Health Information (log page 02h).
constexpr std::size_t smart_counters_at = 32;  // Data Units Read, the first 128-bit counter
// Byte offsets of the 128-bit counters kept, from smart_counters_at:
// data units read/written, host read/write commands, busy time, power
// cycles, power on hours, unsafe shutdowns, media errors, error log
// entries.
constexpr std::size_t counter_bytes = 16;
enum Counter : std::uint8_t {
    units_read = 0,
    units_written = 1,
    on_hours = 6,
    shutdowns = 7,
    media = 8,
    log_entries = 9,
    counter_count = 10,
};

// Identify Controller.
constexpr std::size_t serial_at = 4;
constexpr std::size_t serial_bytes = 20;
constexpr std::size_t model_bytes = 40;
constexpr std::size_t firmware_bytes = 8;
constexpr std::size_t tnvmcap_at = 280;
constexpr std::size_t sanicap_at = 328;
constexpr std::uint32_t sanicap_crypto = 0x1;
constexpr std::uint32_t sanicap_block = 0x2;
constexpr std::uint32_t sanicap_overwrite = 0x4;

// Sanitize Status (log page 81h).
constexpr std::uint16_t sstat_state_mask = 0x7;
constexpr std::uint16_t sstat_global_erased = 0x100;

constexpr auto truncated = std::unexpected(DriveLogError::truncated);

// A 128-bit little-endian counter, saturated to 64 bits.
auto counter(wire::Reader& r) -> std::expected<std::uint64_t, wire::WireError> {
    auto low = r.le64();
    auto high = r.le64();
    if (!low || !high) {
        return std::unexpected(wire::WireError::truncated);
    }
    return *high != 0 ? std::numeric_limits<std::uint64_t>::max() : *low;
}

// A fixed-width ASCII field: trailing spaces and NULs go, anything not
// printable becomes '?', so a drive cannot put control characters in a
// report or a log line.
auto ascii(std::span<const std::byte> field) -> std::string {
    constexpr auto space = 0x20U;
    constexpr auto last_printable = 0x7EU;
    auto end = field.size();
    while (end > 0 && (std::to_integer<unsigned>(field[end - 1]) == space ||
                       std::to_integer<unsigned>(field[end - 1]) == 0)) {
        --end;
    }
    std::string s;
    s.reserve(end);
    for (const auto b : field.first(end)) {
        const auto c = std::to_integer<unsigned>(b);
        s.push_back(c >= space && c <= last_printable ? static_cast<char>(c) : '?');
    }
    return s;
}

}  // namespace

auto decode_smart_log(std::span<const std::byte> page) -> std::expected<SmartLog, DriveLogError> {
    if (page.size() < nvme_log_page_bytes) {
        return truncated;
    }
    wire::Reader r{page};
    SmartLog log;
    auto warning = r.u8();
    auto temperature = r.le16();
    auto spare = r.u8();
    auto threshold = r.u8();
    auto used = r.u8();
    if (!warning || !temperature || !spare || !threshold || !used ||
        !r.skip(smart_counters_at - r.position())) {
        return truncated;
    }
    log.critical_warning = *warning;
    log.temperature_kelvin = *temperature;
    log.available_spare = *spare;
    log.spare_threshold = *threshold;
    log.percentage_used = *used;
    std::array<std::uint64_t, counter_count> counters{};
    for (auto& c : counters) {
        auto v = counter(r);
        if (!v) {
            return truncated;
        }
        c = *v;
    }
    static_assert(smart_counters_at + counter_count * counter_bytes <= nvme_log_page_bytes);
    log.data_units_read = counters[units_read];
    log.data_units_written = counters[units_written];
    log.power_on_hours = counters[on_hours];
    log.unsafe_shutdowns = counters[shutdowns];
    log.media_errors = counters[media];
    log.error_log_entries = counters[log_entries];
    return log;
}

auto decode_controller_identity(std::span<const std::byte> data)
    -> std::expected<ControllerIdentity, DriveLogError> {
    if (data.size() < nvme_identify_bytes) {
        return truncated;
    }
    wire::Reader r{data};
    auto vendor = r.le16();
    if (!vendor || !r.skip(serial_at - r.position())) {
        return truncated;
    }
    auto serial = r.bytes(serial_bytes);
    auto model = r.bytes(model_bytes);
    auto firmware = r.bytes(firmware_bytes);
    if (!serial || !model || !firmware || !r.skip(tnvmcap_at - r.position())) {
        return truncated;
    }
    auto tnvmcap_low = r.le64();
    auto tnvmcap_high = r.le64();
    if (!tnvmcap_low || !tnvmcap_high || !r.skip(sanicap_at - r.position())) {
        return truncated;
    }
    auto sanicap = r.le32();
    if (!sanicap) {
        return truncated;
    }
    ControllerIdentity id;
    id.pci_vendor = *vendor;
    id.serial = ascii(*serial);
    id.model = ascii(*model);
    id.firmware = ascii(*firmware);
    id.sanitize.crypto_erase = (*sanicap & sanicap_crypto) != 0;
    id.sanitize.block_erase = (*sanicap & sanicap_block) != 0;
    id.sanitize.overwrite = (*sanicap & sanicap_overwrite) != 0;
    id.total_bytes = *tnvmcap_high != 0 ? UINT64_MAX : *tnvmcap_low;
    return id;
}

auto sanitize_plan(const SanitizeCaps& caps) -> std::vector<SanitizeAction> {
    std::vector<SanitizeAction> plan;
    if (caps.crypto_erase) {
        plan.push_back(SanitizeAction::crypto_erase);
    }
    if (caps.block_erase) {
        plan.push_back(SanitizeAction::block_erase);
    }
    if (plan.empty() && caps.overwrite) {
        plan.push_back(SanitizeAction::overwrite);
    }
    return plan;
}

auto decode_sanitize_status(std::span<const std::byte> page)
    -> std::expected<SanitizeStatus, DriveLogError> {
    if (page.size() < nvme_log_page_bytes) {
        return truncated;
    }
    wire::Reader r{page};
    auto progress = r.le16();
    auto sstat = r.le16();
    auto dw10 = r.le32();
    if (!progress || !sstat || !dw10) {
        return truncated;
    }
    const auto state = static_cast<std::uint8_t>(*sstat & sstat_state_mask);
    if (state > static_cast<std::uint8_t>(SanitizeState::succeeded_no_deallocate)) {
        return std::unexpected(DriveLogError::bad_state);
    }
    SanitizeStatus status;
    status.progress = *progress;
    status.state = static_cast<SanitizeState>(state);
    status.global_data_erased = (*sstat & sstat_global_erased) != 0;
    status.command_dw10 = *dw10;
    return status;
}

}  // namespace ak::oar::blk
