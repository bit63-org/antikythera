// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-storage-relay --control PATH
//
// The storage VM relay (.kiro/specs/storage-vm-nvme/ Requirement 3). hull
// starts one per storage VM, jailed (relay_jail.hpp), with the path of its
// SOCK_SEQPACKET control socket; everything else arrives over it
// (control.hpp). Exits when hull closes the channel.

#include <sys/socket.h>
#include <sys/un.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <exception>
#include <string_view>

#include "hull/storage_relay/relay.hpp"

namespace {

auto usage() -> int {
    (void)std::fputs("usage: ak-storage-relay --control PATH\n", stderr);
    return 2;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    if (argc != 3 || std::string_view{argv[1]} != "--control") {
        return usage();
    }
    const std::string_view path{argv[2]};
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof(addr.sun_path)) {
        return usage();
    }
    std::memcpy(addr.sun_path, path.data(), path.size());
    const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0 || ::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        (void)std::fprintf(stderr, "ak-storage-relay: %.*s: %s\n", static_cast<int>(path.size()),
                           path.data(), std::strerror(errno));
        return 1;
    }
    try {
        ak::hull::storage_relay::Relay relay{fd};
        relay.run();
    } catch (const std::exception& e) {
        (void)std::fprintf(stderr, "ak-storage-relay: %s\n", e.what());
        return 1;
    }
    return 0;
}
