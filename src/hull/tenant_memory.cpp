// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/tenant_memory.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bit>
#include <cerrno>

namespace ak::hull {

namespace fs = std::filesystem;

auto power_of_two_zones(std::uint64_t bytes) -> std::vector<std::uint64_t> {
    std::vector<std::uint64_t> out;
    while (bytes != 0) {
        const auto top = std::bit_floor(bytes);
        out.push_back(top);
        bytes -= top;
    }
    return out;
}

auto tenant_memory_plan(const fs::path& mem_dir, VmId vm_id, std::uint64_t bytes)
    -> std::vector<MemoryZone> {
    const auto dir = mem_dir / ("vm-" + std::to_string(vm_id));
    std::vector<MemoryZone> out;
    std::size_t i = 0;
    for (const auto size : power_of_two_zones(bytes)) {
        out.push_back(MemoryZone{.id = "ak-mem" + std::to_string(i),
                                 .file = dir / ("zone-" + std::to_string(i)),
                                 .size = size});
        ++i;
    }
    return out;
}

auto create_tenant_memory(std::span<const MemoryZone> zones, uid_t uid, gid_t gid)
    -> std::expected<void, int> {
    if (zones.empty()) {
        return {};
    }
    const auto dir = zones.front().file.parent_path();
    if (::mkdir(dir.c_str(), 0711) != 0) {
        return std::unexpected(errno);
    }
    // The umask may have taken bits off.
    if (::chmod(dir.c_str(), 0711) != 0) {
        const int err = errno;
        static_cast<void>(::rmdir(dir.c_str()));
        return std::unexpected(err);
    }
    for (const auto& z : zones) {
        const int fd =
            ::open(z.file.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        int err = fd < 0 ? errno : 0;
        if (fd >= 0) {
            // fallocate, not ftruncate: the pages exist before any VMM maps
            // them (see tenant_memory.hpp).
            if (::fallocate(fd, 0, 0, static_cast<off_t>(z.size)) != 0 ||
                ::fchown(fd, uid, gid) != 0 || ::fchmod(fd, 0660) != 0) {
                err = errno;
            }
            ::close(fd);
        }
        if (err != 0) {
            remove_tenant_memory(zones);
            return std::unexpected(err);
        }
    }
    return {};
}

auto share_tenant_memory(std::span<const MemoryZone> zones, gid_t gid) -> std::expected<void, int> {
    for (const auto& z : zones) {
        // -1 keeps the owner; AT_SYMLINK_NOFOLLOW: hull made these files.
        if (::fchownat(AT_FDCWD, z.file.c_str(), static_cast<uid_t>(-1), gid,
                       AT_SYMLINK_NOFOLLOW) != 0) {
            return std::unexpected(errno);
        }
    }
    return {};
}

auto remove_tenant_memory(std::span<const MemoryZone> zones) -> void {
    if (zones.empty()) {
        return;
    }
    for (const auto& z : zones) {
        static_cast<void>(::unlink(z.file.c_str()));
    }
    static_cast<void>(::rmdir(zones.front().file.parent_path().c_str()));
}

auto memory_dir_rule(const fs::path& mem_dir) -> PathRule {
    return PathRule{.path = mem_dir, .access = PathAccess::read_write};
}

}  // namespace ak::hull
