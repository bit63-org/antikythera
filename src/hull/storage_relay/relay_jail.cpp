// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/relay_jail.hpp"

#include <utility>

namespace ak::hull::storage_relay {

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
        // Each tenant's irqfds, one per MSI-X vector it sets, come here.
        .open_files = 65536,
    };
}

}  // namespace ak::hull::storage_relay
