// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The card's eMMC partition table (.kiro/specs/bluefield2-control-card/
// Requirements 4.4 and 5.2, design "The card image"; task 7): planned
// and written by the factory installer, ak-card-install, which has no
// sgdisk. A plain GPT: protective MBR, primary header and 128 entries at
// the start, their backup at the end, 512-byte sectors, partitions
// aligned to 1 MiB.
//
// decode_gpt reads a table the installer finds on the disk (a reinstall
// that keeps the sealed store checks its extents against the plan), so
// it is strict, checks both CRCs, and has a fuzz target.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ak::card {

inline constexpr std::uint64_t sector_size = 512;
inline constexpr std::uint64_t gpt_alignment = (std::uint64_t{1} << 20) / sector_size;
inline constexpr std::uint32_t gpt_entry_count = 128;
inline constexpr std::uint32_t gpt_entry_size = 128;
// The protective MBR, the header and 128 entries of 128 bytes.
inline constexpr std::uint64_t gpt_primary_sectors =
    2 + (gpt_entry_count * gpt_entry_size / sector_size);
inline constexpr std::size_t gpt_name_chars = 36;

// A GUID in its on-disk byte order (the first three fields little-endian).
using Guid = std::array<std::byte, 16>;

// "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" to on-disk bytes; nullopt when
// it is not 36 characters of that shape.
[[nodiscard]] auto parse_guid(std::string_view text) -> std::optional<Guid>;
[[nodiscard]] auto format_guid(const Guid& g) -> std::string;

inline const Guid esp_type = *parse_guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
inline const Guid linux_data_type = *parse_guid("0FC63DAF-8483-4772-8E79-3D69D8477DE4");

struct GptPartition {
    std::string name;  // ASCII, at most gpt_name_chars
    Guid type{};
    Guid unique{};
    std::uint64_t first_lba{0};
    std::uint64_t last_lba{0};  // inclusive
    [[nodiscard]] auto sectors() const noexcept -> std::uint64_t {
        return last_lba - first_lba + 1;
    }
    friend auto operator==(const GptPartition&, const GptPartition&) -> bool = default;
};

struct GptLayout {
    std::uint64_t disk_sectors{0};
    Guid disk{};
    std::vector<GptPartition> partitions;  // in table order: entry i is partition i + 1
    [[nodiscard]] auto find(std::string_view name) const -> const GptPartition*;
};

enum class GptError : std::uint8_t {
    disk_too_small,  // the layout does not fit
    truncated,       // fewer bytes than the table needs
    bad_mbr,         // no protective MBR
    bad_signature,   // no "EFI PART"
    bad_header,      // revision, size, LBAs or entry geometry not ours
    bad_header_crc,
    bad_entries_crc,
    bad_entry,  // an extent outside the usable area, overlapping, or a bad name
};

[[nodiscard]] auto to_string(GptError e) noexcept -> const char*;

// The card layout (card_slots.hpp names): ESP, two roots, the sealed
// store, helm's files, the model profile (ak-provisioning, after
// ak-state so a reinstall that keeps the store finds both where they
// were) and the image cache taking the rest, which must be at least
// min_cache. `guids` gives a fresh GUID per call (the disk's first).
struct CardLayoutSizes {
    std::uint64_t esp{std::uint64_t{512} << 20};
    std::uint64_t root{std::uint64_t{4} << 30};
    std::uint64_t store{std::uint64_t{4} << 30};
    std::uint64_t state{std::uint64_t{64} << 20};
    std::uint64_t provisioning{std::uint64_t{1} << 20};
    std::uint64_t min_cache{std::uint64_t{1} << 30};
};

[[nodiscard]] auto plan_card_layout(std::uint64_t disk_bytes, const CardLayoutSizes& sizes,
                                    const std::function<Guid()>& guids)
    -> std::expected<GptLayout, GptError>;

// A kvm host's helm disk (helm_disk.hpp names; .kiro/specs/
// helm-kvm-guests/ task 10b): the ESP holding both slots' hull UKI and
// helm guest image, the sealed store, helm's files and the cache taking
// the rest. The ESP fits two slots of two images of up to
// proto::max_host_image_size each, plus one more being written beside
// the file it replaces.
struct HelmDiskLayoutSizes {
    std::uint64_t esp{std::uint64_t{3} << 30};
    std::uint64_t store{std::uint64_t{4} << 30};
    std::uint64_t state{std::uint64_t{64} << 20};
    std::uint64_t min_cache{std::uint64_t{1} << 30};
};

[[nodiscard]] auto plan_helm_disk_layout(std::uint64_t disk_bytes, const HelmDiskLayoutSizes& sizes,
                                         const std::function<Guid()>& guids)
    -> std::expected<GptLayout, GptError>;

struct GptImage {
    std::vector<std::byte> primary;  // LBA 0 .. gpt_primary_sectors - 1
    std::vector<std::byte> backup;   // the last gpt_primary_sectors - 1 sectors
    std::uint64_t backup_lba{0};     // where `backup` starts
};

[[nodiscard]] auto encode_gpt(const GptLayout& layout) -> std::expected<GptImage, GptError>;

// The primary table: at least gpt_primary_sectors sectors from LBA 0.
// The disk size comes from the header's backup LBA.
[[nodiscard]] auto decode_gpt(std::span<const std::byte> primary)
    -> std::expected<GptLayout, GptError>;

// CRC-32 (IEEE 802.3, reflected), as GPT uses.
[[nodiscard]] auto crc32(std::span<const std::byte> data) noexcept -> std::uint32_t;

}  // namespace ak::card
