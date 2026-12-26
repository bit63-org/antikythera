// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/install_support.hpp"

#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <random>

namespace ak::card {

namespace {

std::string g_name = "installer";
bool g_poweroff = true;

}  // namespace

auto set_installer(std::string_view name, bool poweroff) -> void {
    g_name = std::string{name};
    g_poweroff = poweroff;
}

auto log(const std::string& what) -> void {
    std::printf("%s: %s\n", g_name.c_str(), what.c_str());
    std::fflush(stdout);
}

auto finish(int status) -> void {
    ::sync();
    std::fflush(stdout);
    std::fflush(stderr);
    if (g_poweroff) {
        ::reboot(RB_POWER_OFF);
    }
    std::_Exit(status);
}

auto die(const std::string& what) -> void {
    std::fprintf(stderr, "%s: FAILED: %s\n", g_name.c_str(), what.c_str());
    finish(1);
}

auto mount_all() -> void {
    const auto m = [](const char* src, const char* dst, const char* type) {
        ::mkdir(dst, 0755);
        if (::mount(src, dst, type, MS_NOSUID | MS_NOEXEC, nullptr) != 0 && errno != EBUSY) {
            die(std::string{"mount "} + dst + ": " + std::strerror(errno));
        }
    };
    m("proc", "/proc", "proc");
    m("sysfs", "/sys", "sysfs");
    m("devtmpfs", "/dev", "devtmpfs");
    m("tmpfs", "/run", "tmpfs");
    if (::access("/sys/firmware/efi", F_OK) == 0) {
        m("efivarfs", "/sys/firmware/efi/efivars", "efivarfs");
    }
}

auto read_all(const std::filesystem::path& p) -> std::vector<std::byte> {
    std::ifstream in{p, std::ios::binary};
    if (!in) {
        die("cannot read " + p.string());
    }
    std::vector<char> raw{std::istreambuf_iterator<char>{in}, {}};
    std::vector<std::byte> out(raw.size());
    std::ranges::transform(raw, out.begin(), [](char c) { return static_cast<std::byte>(c); });
    return out;
}

auto pwrite_all(int fd, std::span<const std::byte> data, std::uint64_t offset) -> bool {
    while (!data.empty()) {
        const auto n = ::pwrite(fd, data.data(), data.size(), static_cast<off_t>(offset));
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        data = data.subspan(static_cast<std::size_t>(n));
        offset += static_cast<std::uint64_t>(n);
    }
    return true;
}

auto random_guid() -> Guid {
    std::random_device rd;
    Guid g{};
    for (auto& b : g) {
        b = static_cast<std::byte>(rd() & 0xFF);
    }
    // RFC 4122 version 4, variant 1, in on-disk order.
    g[7] = static_cast<std::byte>((static_cast<unsigned>(g[7]) & 0x0FU) | 0x40U);
    g[8] = static_cast<std::byte>((static_cast<unsigned>(g[8]) & 0x3FU) | 0x80U);
    return g;
}

auto run(const std::vector<std::string>& argv) -> bool {
    std::vector<char*> args;
    for (const auto& a : argv) {
        args.push_back(const_cast<char*>(a.c_str()));
    }
    args.push_back(nullptr);
    char* const envp[] = {const_cast<char*>("PATH=/usr/sbin:/usr/bin:/sbin:/bin"), nullptr};
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::execve(args[0], args.data(), envp);
        std::fprintf(stderr, "%s: cannot run %s: %s\n", g_name.c_str(), args[0],
                     std::strerror(errno));
        ::_exit(127);
    }
    int status = 0;
    if (pid < 0 || ::waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        log(argv.front() + " failed");
        return false;
    }
    return true;
}

auto disk_bytes(int fd, const std::filesystem::path& name) -> std::uint64_t {
    std::uint64_t bytes = 0;
    if (::ioctl(fd, BLKGETSIZE64, &bytes) != 0) {
        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            die("cannot size " + name.string());
        }
        bytes = static_cast<std::uint64_t>(st.st_size);
    }
    return bytes;
}

}  // namespace ak::card
