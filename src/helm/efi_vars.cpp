// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/efi_vars.hpp"

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/statfs.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>

#include "common/wire.hpp"

namespace ak::helm {

auto to_string(EfiError e) noexcept -> const char* {
    switch (e) {
        case EfiError::truncated:
            return "truncated";
        case EfiError::odd_length:
            return "odd length";
        case EfiError::unterminated:
            return "unterminated description";
        case EfiError::bad_text:
            return "description not printable ASCII";
        case EfiError::too_long:
            return "too long";
        case EfiError::io:
            return "I/O error";
    }
    return "unknown";
}

auto parse_load_option(std::span<const std::byte> data) -> std::expected<LoadOption, EfiError> {
    wire::Reader r{data};
    LoadOption o;
    const auto attributes = r.le32();
    const auto path_length = r.le16();
    if (!attributes || !path_length) {
        return std::unexpected(EfiError::truncated);
    }
    o.attributes = *attributes;
    o.file_path_length = *path_length;
    // The description: UCS-2 up to and including a NUL character.
    for (;;) {
        const auto c = r.le16();
        if (!c) {
            return std::unexpected(EfiError::unterminated);
        }
        if (*c == 0) {
            break;
        }
        if (*c < 0x20 || *c > 0x7E) {
            return std::unexpected(EfiError::bad_text);
        }
        if (o.description.size() == max_load_option_description) {
            return std::unexpected(EfiError::too_long);
        }
        o.description.push_back(static_cast<char>(*c));
    }
    // The device path list follows; optional data may follow it.
    if (r.remaining() < o.file_path_length) {
        return std::unexpected(EfiError::truncated);
    }
    return o;
}

auto encode_load_option(std::uint32_t attributes, std::string_view description,
                        const HardDriveNode& disk, std::string_view path)
    -> std::vector<std::byte> {
    std::vector<std::byte> paths;
    wire::Writer p{paths};
    // Media device path, hard drive (UEFI 2.10 section 10.3.5.1).
    p.u8(0x04);
    p.u8(0x01);
    p.le16(42);
    p.le32(disk.partition);
    p.le64(disk.first_lba);
    p.le64(disk.sectors);
    p.bytes(disk.unique);
    p.u8(0x02);  // partition format: GPT
    p.u8(0x02);  // signature type: GUID
    // Media device path, file path: UCS-2 with its NUL.
    p.u8(0x04);
    p.u8(0x04);
    p.le16(static_cast<std::uint16_t>(4 + (2 * (path.size() + 1))));
    for (const char c : path) {
        p.le16(static_cast<std::uint16_t>(static_cast<unsigned char>(c)));
    }
    p.le16(0);
    // End of the whole device path.
    p.u8(0x7F);
    p.u8(0xFF);
    p.le16(4);
    std::vector<std::byte> out;
    wire::Writer w{out};
    w.le32(attributes);
    w.le16(static_cast<std::uint16_t>(paths.size()));
    for (const char c : description) {
        w.le16(static_cast<std::uint16_t>(static_cast<unsigned char>(c)));
    }
    w.le16(0);
    w.bytes(paths);
    return out;
}

auto parse_boot_order(std::span<const std::byte> data)
    -> std::expected<std::vector<std::uint16_t>, EfiError> {
    if (data.size() % 2 != 0) {
        return std::unexpected(EfiError::odd_length);
    }
    if (data.size() / 2 > max_boot_order) {
        return std::unexpected(EfiError::too_long);
    }
    std::vector<std::uint16_t> out;
    out.reserve(data.size() / 2);
    wire::Reader r{data};
    while (r.remaining() > 0) {
        out.push_back(r.le16().value_or(0));
    }
    return out;
}

auto encode_boot_order(std::span<const std::uint16_t> order) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    out.reserve(order.size() * 2);
    wire::Writer w{out};
    for (const auto n : order) {
        w.le16(n);
    }
    return out;
}

auto parse_boot_number(std::span<const std::byte> data) -> std::expected<std::uint16_t, EfiError> {
    if (data.size() < 2) {
        return std::unexpected(EfiError::truncated);
    }
    if (data.size() > 2) {
        return std::unexpected(EfiError::too_long);
    }
    wire::Reader r{data};
    return r.le16().value_or(0);
}

auto boot_option_name(std::uint16_t number) -> std::string {
    std::array<char, 9> buf{};
    std::snprintf(buf.data(), buf.size(), "Boot%04X", static_cast<unsigned>(number));
    return buf.data();
}

namespace {
constexpr unsigned long efivarfs_magic = 0xde5e81e4;  // EFIVARFS_MAGIC, linux/magic.h
}  // namespace

auto EfivarfsVariables::path(std::string_view name) const -> std::filesystem::path {
    // A name that carries its own vendor GUID (NAME-GUID) is used as is.
    if (name.size() > 37 && name[name.size() - 37] == '-') {
        return _dir / std::string{name};
    }
    return _dir / (std::string{name} + "-" + std::string{efi_global_guid});
}

auto EfivarfsVariables::read(std::string_view name)
    -> std::expected<std::optional<std::vector<std::byte>>, EfiError> {
    const int fd = ::open(path(name).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            return std::optional<std::vector<std::byte>>{};
        }
        return std::unexpected(EfiError::io);
    }
    std::vector<std::byte> bytes;
    std::array<std::byte, 4096> buf{};
    for (;;) {
        const auto n = ::read(fd, buf.data(), buf.size());
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            ::close(fd);
            return std::unexpected(EfiError::io);
        }
        if (n == 0) {
            break;
        }
        bytes.insert(bytes.end(), buf.begin(), buf.begin() + n);
        if (bytes.size() > 64 * 1024) {
            ::close(fd);
            return std::unexpected(EfiError::too_long);
        }
    }
    ::close(fd);
    if (bytes.size() < 4) {
        return std::unexpected(EfiError::truncated);
    }
    bytes.erase(bytes.begin(), bytes.begin() + 4);
    return std::optional{std::move(bytes)};
}

auto EfivarfsVariables::write(std::string_view name, std::span<const std::byte> data)
    -> std::expected<void, EfiError> {
    // efivarfs takes one write() holding the attributes and the data.
    std::vector<std::byte> out;
    out.reserve(data.size() + 4);
    wire::Writer w{out};
    w.le32(efi_boot_variable_attributes);
    w.bytes(data);
    // efivarfs replaces a variable whole on each write; anywhere else (a
    // test's directory) the file is truncated first.
    struct statfs fs{};
    const bool efivarfs =
        ::statfs(_dir.c_str(), &fs) == 0 && static_cast<unsigned long>(fs.f_type) == efivarfs_magic;
    // efivarfs marks every variable it does not know as removable (the
    // Boot entries, BootOrder, BootNext) immutable, so a vendor variable
    // such as AkPlacement can be rewritten only once the flag is off, and
    // an immutable file does not even open for writing: the flag comes
    // off through a read-only descriptor first. Not every file system has
    // the flags; that is no error.
    if (const int ro = ::open(path(name).c_str(), O_RDONLY | O_CLOEXEC); ro >= 0) {
        int flags = 0;
        if (::ioctl(ro, FS_IOC_GETFLAGS, &flags) == 0 && (flags & FS_IMMUTABLE_FL) != 0) {
            flags &= ~FS_IMMUTABLE_FL;
            (void)::ioctl(ro, FS_IOC_SETFLAGS, &flags);
        }
        ::close(ro);
    }
    const int fd =
        ::open(path(name).c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | (efivarfs ? 0 : O_TRUNC), 0644);
    if (fd < 0) {
        return std::unexpected(EfiError::io);
    }
    const auto n = ::write(fd, out.data(), out.size());
    const bool ok = n == static_cast<ssize_t>(out.size());
    ::close(fd);
    if (!ok) {
        return std::unexpected(EfiError::io);
    }
    return {};
}

}  // namespace ak::helm
