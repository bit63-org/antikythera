// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/efi_vars.hpp"

#include <fcntl.h>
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

auto EfivarfsVariables::path(std::string_view name) const -> std::filesystem::path {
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
    const int fd = ::open(path(name).c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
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
