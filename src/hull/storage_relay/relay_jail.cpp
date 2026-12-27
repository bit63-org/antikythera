// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/relay_jail.hpp"

#include <array>
#include <string_view>
#include <system_error>
#include <utility>

namespace ak::hull::storage_relay {

auto shared_library_paths(const std::filesystem::path& root) -> std::vector<std::filesystem::path> {
    // The ELF interpreter itself (its directory holds other things on
    // arm64) and Debian's multiarch library directories, for the x86_64
    // and the arm64 hull.
    constexpr std::array<std::string_view, 6> candidates{
        "/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu",  "/usr/lib/x86_64-linux-gnu",
        "/lib/ld-linux-aarch64.so.1",  "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu"};
    std::vector<std::filesystem::path> out;
    for (const auto c : candidates) {
        const auto under = root / std::filesystem::path{c}.relative_path();
        std::error_code ec;
        if (std::filesystem::exists(under, ec)) {
            out.emplace_back(c);
        }
    }
    return out;
}

auto relay_jail_spec(const RelayJail& jail) -> JailSpec {
    std::vector<PathRule> paths{
        {.path = jail.executable, .access = PathAccess::read_exec},
        {.path = jail.control_socket.parent_path(), .access = PathAccess::read_only}};
    for (const auto& d : jail.library_paths) {
        paths.push_back({.path = d, .access = PathAccess::read_exec});
    }
    return JailSpec{
        .ids = jail.ids,
        .executable = jail.executable,
        .argv = {"ak-storage-relay", "--control", jail.control_socket.string()},
        .env = {},
        .working_dir = jail.control_socket.parent_path(),
        .paths = std::move(paths),
        .inherit_fds = {},
        .cgroup_fd = jail.cgroup_fd,
        .stderr_fd = jail.stderr_fd,
        // No guest memory: the relay maps nothing of the tenant's.
        .memlock_bytes = 0,
    };
}

}  // namespace ak::hull::storage_relay
