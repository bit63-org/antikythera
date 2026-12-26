// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The relay's jail (.kiro/specs/storage-vm-nvme/ Requirement 3.1: as strict
// as a software board's). hull's per-VMM jail with the relay's own UID and
// GID and a Landlock ruleset that allows only its executable and the
// directory of hull's control socket, which the relay connects to and
// receives everything else through as file descriptors. No network
// namespace interfaces, no TCP, no capabilities.

#include <filesystem>

#include "hull/jail.hpp"

namespace ak::hull::storage_relay {

struct RelayJail {
    JailIds ids;
    std::filesystem::path executable;      // ak-storage-relay, absolute
    std::filesystem::path control_socket;  // hull's SOCK_SEQPACKET listener, absolute
    int cgroup_fd{-1};
    int stderr_fd{-1};
};

[[nodiscard]] auto relay_jail_spec(const RelayJail& jail) -> JailSpec;

}  // namespace ak::hull::storage_relay
