// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_relay/relay_jail.hpp"

namespace ak::hull::storage_relay {

auto relay_jail_spec(const RelayJail& jail) -> JailSpec {
    return JailSpec{
        .ids = jail.ids,
        .executable = jail.executable,
        .argv = {"ak-storage-relay", "--control", jail.control_socket.string()},
        .env = {},
        .working_dir = jail.control_socket.parent_path(),
        .paths = {{.path = jail.executable, .access = PathAccess::read_exec},
                  {.path = jail.control_socket.parent_path(), .access = PathAccess::read_only}},
        .inherit_fds = {},
        .cgroup_fd = jail.cgroup_fd,
        .stderr_fd = jail.stderr_fd,
        // No guest memory: the relay maps nothing of the tenant's.
        .memlock_bytes = 0,
    };
}

}  // namespace ak::hull::storage_relay
