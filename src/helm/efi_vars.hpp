// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// UEFI boot variables as the BlueField card's helm uses them to switch
// eMMC slots (.kiro/specs/bluefield2-control-card/ Requirements 4.6 and
// 4.7, design "Updates"; task 6): BootOrder, BootNext, BootCurrent and
// the Boot#### load options the factory installer (task 7) creates.
//
// The parsers take bytes the firmware wrote, so they are strict and
// return std::expected; fuzz/fuzz_efi_vars.cpp exercises them.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ak::helm {

// EFI_GLOBAL_VARIABLE, as efivarfs spells it in file names.
inline constexpr std::string_view efi_global_guid = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

inline constexpr std::uint32_t efi_variable_non_volatile = 0x1;
inline constexpr std::uint32_t efi_variable_bootservice_access = 0x2;
inline constexpr std::uint32_t efi_variable_runtime_access = 0x4;
inline constexpr std::uint32_t efi_boot_variable_attributes =
    efi_variable_non_volatile | efi_variable_bootservice_access | efi_variable_runtime_access;

inline constexpr std::uint32_t load_option_active = 0x1;
inline constexpr std::size_t max_boot_order = 512;
inline constexpr std::size_t max_load_option_description = 128;

enum class EfiError : std::uint8_t {
    truncated,     // shorter than its fixed part or its own lengths say
    odd_length,    // a UCS-2 or u16 list of an odd byte count
    unterminated,  // a description with no NUL
    bad_text,      // a description outside printable ASCII
    too_long,      // more entries or characters than the limits
    io,            // the variable could not be read or written
};

[[nodiscard]] auto to_string(EfiError e) noexcept -> const char*;

// The fixed part of an EFI_LOAD_OPTION: attributes, the description
// (UCS-2, printed as ASCII: helm names its own entries) and the length
// of the device path list, which helm checks fits but does not parse.
struct LoadOption {
    std::uint32_t attributes{0};
    std::string description;
    std::uint16_t file_path_length{0};
    [[nodiscard]] auto active() const noexcept -> bool {
        return (attributes & load_option_active) != 0;
    }
};

[[nodiscard]] auto parse_load_option(std::span<const std::byte> data)
    -> std::expected<LoadOption, EfiError>;

// An EFI_LOAD_OPTION for a file on a GPT partition (the factory
// installer's slot entries, task 7): HD(partition, GPT, unique GUID,
// start, size)/File(path)/End, description in UCS-2. `path` uses
// backslashes, e.g. \EFI\ak\card-a.efi.
struct HardDriveNode {
    std::uint32_t partition{0};  // 1-based
    std::uint64_t first_lba{0};
    std::uint64_t sectors{0};
    std::array<std::byte, 16> unique{};  // on-disk GUID bytes
};
[[nodiscard]] auto encode_load_option(std::uint32_t attributes, std::string_view description,
                                      const HardDriveNode& disk, std::string_view path)
    -> std::vector<std::byte>;

// BootOrder: little-endian u16 option numbers. Empty is allowed.
[[nodiscard]] auto parse_boot_order(std::span<const std::byte> data)
    -> std::expected<std::vector<std::uint16_t>, EfiError>;
[[nodiscard]] auto encode_boot_order(std::span<const std::uint16_t> order)
    -> std::vector<std::byte>;

// BootNext and BootCurrent: exactly one u16.
[[nodiscard]] auto parse_boot_number(std::span<const std::byte> data)
    -> std::expected<std::uint16_t, EfiError>;

// "Boot" and four upper-case hex digits.
[[nodiscard]] auto boot_option_name(std::uint16_t number) -> std::string;

// The variables of EFI_GLOBAL_VARIABLE, without the attributes word.
class EfiVariables {
public:
    EfiVariables() = default;
    EfiVariables(const EfiVariables&) = delete;
    auto operator=(const EfiVariables&) -> EfiVariables& = delete;
    EfiVariables(EfiVariables&&) = delete;
    auto operator=(EfiVariables&&) -> EfiVariables& = delete;
    virtual ~EfiVariables() = default;

    // nullopt: the variable does not exist.
    [[nodiscard]] virtual auto read(std::string_view name)
        -> std::expected<std::optional<std::vector<std::byte>>, EfiError> = 0;
    // Non-volatile, boot service and runtime access, as the boot manager's
    // own variables are.
    virtual auto write(std::string_view name, std::span<const std::byte> data)
        -> std::expected<void, EfiError> = 0;
};

// efivarfs (/sys/firmware/efi/efivars; ak-card-init mounts it): each file
// is the attributes word followed by the data.
class EfivarfsVariables final : public EfiVariables {
public:
    explicit EfivarfsVariables(std::filesystem::path dir) : _dir{std::move(dir)} {}
    [[nodiscard]] auto read(std::string_view name)
        -> std::expected<std::optional<std::vector<std::byte>>, EfiError> override;
    auto write(std::string_view name, std::span<const std::byte> data)
        -> std::expected<void, EfiError> override;

private:
    [[nodiscard]] auto path(std::string_view name) const -> std::filesystem::path;
    std::filesystem::path _dir;
};

}  // namespace ak::helm
