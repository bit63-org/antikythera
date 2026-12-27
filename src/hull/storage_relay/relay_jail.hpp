// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The relay's jail (.kiro/specs/storage-vm-nvme/ Requirement 3.1: as strict
// as a software board's). hull's per-VMM jail with the relay's own UID and
// GID and a Landlock ruleset that allows only its executable and the
// directory of hull's control socket, which the relay connects to and
// receives everything else through as file descriptors, and the
// directories its shared libraries load from. No network
// namespace interfaces, no TCP, no capabilities.

#include <filesystem>
#include <vector>

#include "hull/jail.hpp"

namespace ak::hull::storage_relay {

struct RelayJail {
    JailIds ids;
    std::filesystem::path executable;      // ak-storage-relay, absolute
    std::filesystem::path control_socket;  // hull's SOCK_SEQPACKET listener, absolute
    int cgroup_fd{-1};
    int stderr_fd{-1};
    // Readable and executable: ak-storage-relay is a dynamic build, and
    // execve opens its ELF interpreter with exec permission.
    std::vector<std::filesystem::path> library_paths{};
};

[[nodiscard]] auto relay_jail_spec(const RelayJail& jail) -> JailSpec;

// The ELF interpreter and the library directories under `root` a dynamic
// build loads from (where card/lib.sh's copy_libs installs them), those
// that exist, as absolute paths. Landlock refuses a rule for a missing
// path, so only these.
[[nodiscard]] auto shared_library_paths(const std::filesystem::path& root = "/")
    -> std::vector<std::filesystem::path>;

}  // namespace ak::hull::storage_relay
