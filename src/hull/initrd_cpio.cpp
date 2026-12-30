// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/initrd_cpio.hpp"

#include <array>
#include <cstdio>

namespace ak::hull {

namespace {

constexpr std::uint32_t mode_directory = 0040000;
constexpr std::uint32_t mode_regular = 0100000;

auto put(std::vector<std::byte>& out, std::string_view s) -> void {
    for (const char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
}

auto pad4(std::vector<std::byte>& out) -> void {
    while (out.size() % 4 != 0) {
        out.push_back(std::byte{0});
    }
}

// One header, its name and its data.
auto record(std::vector<std::byte>& out, std::uint32_t ino, std::uint32_t mode, std::uint32_t nlink,
            std::string_view name, std::span<const std::byte> data) -> void {
    const std::array<std::uint32_t, 13> fields{
        ino,
        mode,
        0,  // uid
        0,  // gid
        nlink,
        0,  // mtime
        static_cast<std::uint32_t>(data.size()),
        0,  // devmajor
        0,  // devminor
        0,  // rdevmajor
        0,  // rdevminor
        static_cast<std::uint32_t>(name.size() + 1),
        0,  // check
    };
    put(out, "070701");
    for (const auto f : fields) {
        std::array<char, 9> hex{};
        (void)std::snprintf(hex.data(), hex.size(), "%08X", f);
        put(out, std::string_view{hex.data(), 8});
    }
    put(out, name);
    out.push_back(std::byte{0});
    pad4(out);
    out.insert(out.end(), data.begin(), data.end());
    pad4(out);
}

}  // namespace

auto newc_archive(std::span<const CpioEntry> entries) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    std::uint32_t ino = 1;
    for (const auto& e : entries) {
        const auto mode = (e.directory ? mode_directory : mode_regular) | (e.mode & 07777U);
        record(out, ino++, mode, e.directory ? 2 : 1, e.path,
               e.directory ? std::span<const std::byte>{} : std::span{e.data});
    }
    record(out, 0, 0, 1, "TRAILER!!!", {});
    return out;
}

auto service_vm_initrd(std::span<const std::byte> provisioning_frame) -> std::vector<std::byte> {
    const std::array<CpioEntry, 2> entries{
        CpioEntry{.path = "kythira", .mode = 0755, .directory = true},
        CpioEntry{.path = std::string{service_vm_provisioning_path},
                  .mode = 0444,
                  .directory = false,
                  .data = {provisioning_frame.begin(), provisioning_frame.end()}},
    };
    return newc_archive(entries);
}

auto helm_guest_initrd(std::span<const std::byte> model_section) -> std::vector<std::byte> {
    const std::array<CpioEntry, 4> entries{
        CpioEntry{.path = "etc", .mode = 0755, .directory = true},
        CpioEntry{.path = "etc/ak", .mode = 0755, .directory = true},
        CpioEntry{.path = "etc/ak/helm.conf.d", .mode = 0755, .directory = true},
        CpioEntry{.path = std::string{helm_guest_model_path},
                  .mode = 0444,
                  .directory = false,
                  .data = {model_section.begin(), model_section.end()}},
    };
    return newc_archive(entries);
}

}  // namespace ak::hull
