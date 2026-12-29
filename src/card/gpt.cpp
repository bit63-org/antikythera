// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/gpt.hpp"

#include <algorithm>
#include <array>
#include <span>
#include <cstdio>

#include "common/wire.hpp"
#include "helm/card_slots.hpp"
#include "helm/helm_disk.hpp"

namespace ak::card {

namespace {

constexpr std::array<std::byte, 8> gpt_signature{std::byte{'E'}, std::byte{'F'}, std::byte{'I'},
                                                 std::byte{' '}, std::byte{'P'}, std::byte{'A'},
                                                 std::byte{'R'}, std::byte{'T'}};
constexpr std::uint32_t gpt_revision = 0x0001'0000;
constexpr std::uint32_t gpt_header_size = 92;
constexpr std::uint64_t entries_sectors = gpt_entry_count * gpt_entry_size / sector_size;

constexpr auto crc_table() {
    std::array<std::uint32_t, 256> t{};
    for (std::uint32_t i = 0; i < 256; ++i) {
        std::uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1U) != 0 ? 0xEDB8'8320U ^ (c >> 1) : c >> 1;
        }
        t.at(i) = c;
    }
    return t;
}
constexpr auto crc_lookup = crc_table();

auto hex(char c) -> int {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

auto align_up(std::uint64_t v) -> std::uint64_t {
    return (v + gpt_alignment - 1) / gpt_alignment * gpt_alignment;
}

auto encode_entries(const GptLayout& layout) -> std::vector<std::byte> {
    std::vector<std::byte> out(gpt_entry_count * gpt_entry_size);
    for (std::size_t i = 0; i < layout.partitions.size(); ++i) {
        const auto& p = layout.partitions[i];
        std::vector<std::byte> e;
        wire::Writer w{e};
        w.bytes(p.type);
        w.bytes(p.unique);
        w.le64(p.first_lba);
        w.le64(p.last_lba);
        w.le64(0);  // attributes
        for (std::size_t c = 0; c < gpt_name_chars; ++c) {
            w.le16(c < p.name.size() ? static_cast<std::uint16_t>(p.name[c]) : 0);
        }
        std::ranges::copy(e, out.begin() + static_cast<std::ptrdiff_t>(i * gpt_entry_size));
    }
    return out;
}

auto encode_header(const GptLayout& layout, std::uint64_t my_lba, std::uint64_t alternate,
                   std::uint64_t entries_lba, std::uint32_t entries_crc) -> std::vector<std::byte> {
    std::vector<std::byte> h;
    wire::Writer w{h};
    w.bytes(gpt_signature);
    w.le32(gpt_revision);
    w.le32(gpt_header_size);
    w.le32(0);  // CRC, filled below
    w.le32(0);
    w.le64(my_lba);
    w.le64(alternate);
    w.le64(gpt_primary_sectors);
    w.le64(layout.disk_sectors - gpt_primary_sectors);
    w.bytes(layout.disk);
    w.le64(entries_lba);
    w.le32(gpt_entry_count);
    w.le32(gpt_entry_size);
    w.le32(entries_crc);
    const auto crc = crc32(h);
    for (std::size_t i = 0; i < 4; ++i) {
        h[16 + i] = static_cast<std::byte>((crc >> (8 * i)) & 0xFF);
    }
    h.resize(sector_size);
    return h;
}

auto good_name(std::string_view n) -> bool {
    return !n.empty() && n.size() <= gpt_name_chars &&
           std::ranges::all_of(n, [](char c) { return c > ' ' && c < 0x7F; });
}

}  // namespace

auto crc32(std::span<const std::byte> data) noexcept -> std::uint32_t {
    std::uint32_t c = 0xFFFF'FFFFU;
    for (const auto b : data) {
        c = crc_lookup.at((c ^ static_cast<std::uint32_t>(b)) & 0xFFU) ^ (c >> 8);
    }
    return c ^ 0xFFFF'FFFFU;
}

auto parse_guid(std::string_view text) -> std::optional<Guid> {
    if (text.size() != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' ||
        text[23] != '-') {
        return std::nullopt;
    }
    std::array<std::uint8_t, 16> be{};
    std::size_t n = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            continue;
        }
        const int hi = hex(text[i]);
        const int lo = i + 1 < text.size() ? hex(text[i + 1]) : -1;
        if (hi < 0 || lo < 0 || n == be.size()) {
            return std::nullopt;
        }
        be.at(n++) = static_cast<std::uint8_t>((hi << 4) | lo);
        ++i;
    }
    if (n != be.size()) {
        return std::nullopt;
    }
    // Data1 (4 bytes), Data2 and Data3 (2 each) are little-endian on disk.
    constexpr std::array<std::size_t, 16> order{3, 2, 1,  0,  5,  4,  7,  6,
                                                8, 9, 10, 11, 12, 13, 14, 15};
    Guid g{};
    for (std::size_t i = 0; i < g.size(); ++i) {
        g.at(i) = static_cast<std::byte>(be.at(order.at(i)));
    }
    return g;
}

auto format_guid(const Guid& g) -> std::string {
    constexpr std::array<std::size_t, 16> order{3, 2, 1,  0,  5,  4,  7,  6,
                                                8, 9, 10, 11, 12, 13, 14, 15};
    std::string out;
    std::array<char, 3> buf{};
    for (std::size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        std::snprintf(buf.data(), buf.size(), "%02X", static_cast<unsigned>(g.at(order.at(i))));
        out += buf.data();
    }
    return out;
}

auto to_string(GptError e) noexcept -> const char* {
    switch (e) {
        case GptError::disk_too_small:
            return "disk too small for the layout";
        case GptError::truncated:
            return "truncated";
        case GptError::bad_mbr:
            return "no protective MBR";
        case GptError::bad_signature:
            return "no GPT signature";
        case GptError::bad_header:
            return "GPT header not of this layout";
        case GptError::bad_header_crc:
            return "GPT header CRC mismatch";
        case GptError::bad_entries_crc:
            return "GPT entries CRC mismatch";
        case GptError::bad_entry:
            return "bad GPT entry";
    }
    return "unknown";
}

auto GptLayout::find(std::string_view name) const -> const GptPartition* {
    const auto it = std::ranges::find(partitions, name, &GptPartition::name);
    return it == partitions.end() ? nullptr : &*it;
}

namespace {

// Fixed partitions in order from the first aligned sector (the first one
// the ESP), then `cache` taking the rest, at least `min_cache` bytes.
auto plan_layout(std::uint64_t disk_bytes,
                 std::span<const std::pair<std::string_view, std::uint64_t>> fixed,
                 std::string_view cache, std::uint64_t min_cache,
                 const std::function<Guid()>& guids) -> std::expected<GptLayout, GptError> {
    GptLayout l;
    l.disk_sectors = disk_bytes / sector_size;
    if (l.disk_sectors < 2 * gpt_primary_sectors + gpt_alignment) {
        return std::unexpected(GptError::disk_too_small);
    }
    l.disk = guids();
    const std::uint64_t last_usable = l.disk_sectors - gpt_primary_sectors;
    std::uint64_t next = gpt_alignment;
    for (const auto& [name, bytes] : fixed) {
        const auto sectors = align_up(bytes / sector_size);
        if (sectors == 0 || next + sectors - 1 > last_usable) {
            return std::unexpected(GptError::disk_too_small);
        }
        l.partitions.push_back({.name = std::string{name},
                                .type = name == fixed.front().first ? esp_type : linux_data_type,
                                .unique = guids(),
                                .first_lba = next,
                                .last_lba = next + sectors - 1});
        next += sectors;
    }
    // The cache: the rest, ending on an alignment boundary.
    const auto end = (last_usable + 1) / gpt_alignment * gpt_alignment;
    if (end <= next || (end - next) * sector_size < min_cache) {
        return std::unexpected(GptError::disk_too_small);
    }
    l.partitions.push_back({.name = std::string{cache},
                            .type = linux_data_type,
                            .unique = guids(),
                            .first_lba = next,
                            .last_lba = end - 1});
    return l;
}

}  // namespace

auto plan_card_layout(std::uint64_t disk_bytes, const CardLayoutSizes& sizes,
                      const std::function<Guid()>& guids) -> std::expected<GptLayout, GptError> {
    const std::array<std::pair<std::string_view, std::uint64_t>, 6> fixed{{
        {helm::card_esp_label, sizes.esp},
        {helm::card_root_label_a, sizes.root},
        {helm::card_root_label_b, sizes.root},
        {helm::card_store_label, sizes.store},
        {helm::card_state_label, sizes.state},
        {helm::card_provisioning_label, sizes.provisioning},
    }};
    return plan_layout(disk_bytes, fixed, helm::card_cache_label, sizes.min_cache, guids);
}

auto plan_helm_disk_layout(std::uint64_t disk_bytes, const HelmDiskLayoutSizes& sizes,
                           const std::function<Guid()>& guids)
    -> std::expected<GptLayout, GptError> {
    const std::array<std::pair<std::string_view, std::uint64_t>, 3> fixed{{
        {helm::helm_esp_label, sizes.esp},
        {helm::helm_store_label, sizes.store},
        {helm::helm_state_label, sizes.state},
    }};
    return plan_layout(disk_bytes, fixed, helm::helm_cache_label, sizes.min_cache, guids);
}

auto encode_gpt(const GptLayout& layout) -> std::expected<GptImage, GptError> {
    if (layout.disk_sectors < 2 * gpt_primary_sectors + 1 ||
        layout.partitions.size() > gpt_entry_count) {
        return std::unexpected(GptError::disk_too_small);
    }
    for (const auto& p : layout.partitions) {
        if (!good_name(p.name) || p.first_lba < gpt_primary_sectors || p.last_lba < p.first_lba ||
            p.last_lba > layout.disk_sectors - gpt_primary_sectors) {
            return std::unexpected(GptError::bad_entry);
        }
    }
    const auto entries = encode_entries(layout);
    const auto entries_crc = crc32(entries);
    const std::uint64_t last = layout.disk_sectors - 1;
    const std::uint64_t backup_entries = last - entries_sectors;
    GptImage img;
    // Protective MBR: one partition of type 0xEE over the whole disk.
    img.primary.assign(sector_size, std::byte{0});
    {
        std::vector<std::byte> e;
        wire::Writer w{e};
        w.u8(0x00);  // not bootable
        w.u8(0x00);  // CHS start 0/0/2
        w.u8(0x02);
        w.u8(0x00);
        w.u8(0xEE);  // GPT protective
        w.u8(0xFF);  // CHS end: past the CHS range
        w.u8(0xFF);
        w.u8(0xFF);
        w.le32(1);
        w.le32(static_cast<std::uint32_t>(std::min<std::uint64_t>(last, 0xFFFF'FFFFU)));
        std::ranges::copy(e, img.primary.begin() + 446);
        img.primary[510] = std::byte{0x55};
        img.primary[511] = std::byte{0xAA};
    }
    const auto primary_header = encode_header(layout, 1, last, 2, entries_crc);
    img.primary.insert(img.primary.end(), primary_header.begin(), primary_header.end());
    img.primary.insert(img.primary.end(), entries.begin(), entries.end());
    img.backup = entries;
    const auto backup_header = encode_header(layout, last, 1, backup_entries, entries_crc);
    img.backup.insert(img.backup.end(), backup_header.begin(), backup_header.end());
    img.backup_lba = backup_entries;
    return img;
}

auto decode_gpt(std::span<const std::byte> primary) -> std::expected<GptLayout, GptError> {
    if (primary.size() < gpt_primary_sectors * sector_size) {
        return std::unexpected(GptError::truncated);
    }
    if (primary[510] != std::byte{0x55} || primary[511] != std::byte{0xAA} ||
        primary[446 + 4] != std::byte{0xEE}) {
        return std::unexpected(GptError::bad_mbr);
    }
    const auto hdr = primary.subspan(sector_size, gpt_header_size);
    if (!std::ranges::equal(hdr.first(8), gpt_signature)) {
        return std::unexpected(GptError::bad_signature);
    }
    wire::Reader r{hdr.subspan(8)};
    const auto revision = r.le32().value_or(0);
    const auto size = r.le32().value_or(0);
    const auto crc = r.le32().value_or(0);
    (void)r.le32();
    const auto my_lba = r.le64().value_or(0);
    const auto alternate = r.le64().value_or(0);
    const auto first_usable = r.le64().value_or(0);
    const auto last_usable = r.le64().value_or(0);
    GptLayout l;
    std::ranges::copy(r.bytes(16).value_or(std::span<const std::byte>{}), l.disk.begin());
    const auto entries_lba = r.le64().value_or(0);
    const auto count = r.le32().value_or(0);
    const auto entry_size = r.le32().value_or(0);
    const auto entries_crc = r.le32().value_or(0);
    if (revision != gpt_revision || size != gpt_header_size || my_lba != 1 ||
        alternate < 2 * gpt_primary_sectors || first_usable != gpt_primary_sectors ||
        last_usable != alternate + 1 - gpt_primary_sectors || entries_lba != 2 ||
        count != gpt_entry_count || entry_size != gpt_entry_size) {
        return std::unexpected(GptError::bad_header);
    }
    std::vector<std::byte> copy{hdr.begin(), hdr.end()};
    std::fill_n(copy.begin() + 16, 4, std::byte{0});
    if (crc32(copy) != crc) {
        return std::unexpected(GptError::bad_header_crc);
    }
    const auto entries = primary.subspan(2 * sector_size, gpt_entry_count * gpt_entry_size);
    if (crc32(entries) != entries_crc) {
        return std::unexpected(GptError::bad_entries_crc);
    }
    l.disk_sectors = alternate + 1;
    bool ended = false;
    for (std::uint32_t i = 0; i < gpt_entry_count; ++i) {
        wire::Reader e{entries.subspan(i * gpt_entry_size, gpt_entry_size)};
        GptPartition p;
        std::ranges::copy(e.bytes(16).value_or(std::span<const std::byte>{}), p.type.begin());
        std::ranges::copy(e.bytes(16).value_or(std::span<const std::byte>{}), p.unique.begin());
        p.first_lba = e.le64().value_or(0);
        p.last_lba = e.le64().value_or(0);
        (void)e.le64();
        if (std::ranges::all_of(p.type, [](std::byte b) { return b == std::byte{0}; })) {
            ended = true;
            continue;
        }
        // Entries after an empty one are not of this layout.
        if (ended) {
            return std::unexpected(GptError::bad_entry);
        }
        bool done = false;
        for (std::size_t c = 0; c < gpt_name_chars; ++c) {
            const auto ch = e.le16().value_or(0);
            if (ch == 0) {
                done = true;
            } else if (done || ch <= ' ' || ch >= 0x7F) {
                return std::unexpected(GptError::bad_entry);
            } else {
                p.name.push_back(static_cast<char>(ch));
            }
        }
        if (p.name.empty() || p.first_lba < first_usable || p.last_lba < p.first_lba ||
            p.last_lba > last_usable) {
            return std::unexpected(GptError::bad_entry);
        }
        for (const auto& q : l.partitions) {
            if (p.first_lba <= q.last_lba && q.first_lba <= p.last_lba) {
                return std::unexpected(GptError::bad_entry);
            }
        }
        l.partitions.push_back(std::move(p));
    }
    return l;
}

}  // namespace ak::card
