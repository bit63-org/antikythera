// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/partitions.hpp"

#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <string_view>
#include <system_error>

#include "helm/card_slots.hpp"
#include "helm/helm_disk.hpp"

namespace ak::card {

namespace {

auto field(std::string_view uevent, std::string_view key) -> std::optional<std::string> {
    while (!uevent.empty()) {
        const auto nl = uevent.find('\n');
        const auto line = uevent.substr(0, nl);
        if (line.size() > key.size() && line.starts_with(key) && line[key.size()] == '=') {
            return std::string{line.substr(key.size() + 1)};
        }
        if (nl == std::string_view::npos) {
            break;
        }
        uevent.remove_prefix(nl + 1);
    }
    return std::nullopt;
}

// A name that is safe as one path component.
auto plain(std::string_view s) -> bool {
    return !s.empty() && s != "." && s != ".." && s.find('/') == std::string_view::npos &&
           s.find('\0') == std::string_view::npos;
}

auto counts(const std::vector<BlockPartition>& parts) -> std::map<std::string, int, std::less<>> {
    std::map<std::string, int, std::less<>> n;
    for (const auto& p : parts) {
        ++n[p.name];
    }
    return n;
}

}  // namespace

auto list_partitions(const std::filesystem::path& sys_class_block) -> std::vector<BlockPartition> {
    std::vector<BlockPartition> out;
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator{sys_class_block, ec}) {
        std::ifstream in{entry.path() / "uevent"};
        const std::string text{std::istreambuf_iterator<char>{in}, {}};
        auto name = field(text, "PARTNAME");
        auto devname = field(text, "DEVNAME");
        if (name && devname && plain(*name) && plain(*devname)) {
            out.push_back({.name = std::move(*name), .devname = std::move(*devname)});
        }
    }
    return out;
}

auto link_partitions(const std::vector<BlockPartition>& parts, const std::filesystem::path& dev)
    -> std::vector<std::string> {
    std::vector<std::string> problems;
    const auto n = counts(parts);
    const auto dir = dev / "disk" / "by-partlabel";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        problems.push_back(dir.string() + ": " + ec.message());
        return problems;
    }
    for (const auto& p : parts) {
        if (n.find(p.name)->second > 1) {
            problems.push_back("partition " + p.name + " is on two devices: not linked");
            continue;
        }
        const auto link = dir / p.name;
        const auto to = std::filesystem::path{"../.."} / p.devname;
        if (std::filesystem::read_symlink(link, ec) == to) {
            continue;
        }
        std::filesystem::remove(link, ec);
        std::filesystem::create_symlink(to, link, ec);
        if (ec) {
            problems.push_back(link.string() + ": " + ec.message());
        }
    }
    return problems;
}

auto find_partition(const std::vector<BlockPartition>& parts, std::string_view name,
                    const std::filesystem::path& dev) -> std::optional<std::filesystem::path> {
    const BlockPartition* found = nullptr;
    for (const auto& p : parts) {
        if (p.name == name) {
            if (found != nullptr) {
                return std::nullopt;
            }
            found = &p;
        }
    }
    if (found == nullptr) {
        return std::nullopt;
    }
    return dev / found->devname;
}

auto mount_state(const std::vector<BlockPartition>& parts, const std::filesystem::path& target,
                 const std::filesystem::path& dev) -> std::optional<std::string> {
    // A card's disk names it ak-state; a kvm host's helm disk, which the
    // helm guest sees, ak-helm-state (helm/helm_disk.hpp).
    auto device = find_partition(parts, helm::card_state_label, dev);
    if (!device) {
        device = find_partition(parts, helm::helm_state_label, dev);
    }
    if (!device) {
        return std::string{helm::card_state_label} + " (or " + std::string{helm::helm_state_label} +
               ") is not on exactly one device";
    }
    std::error_code ec;
    std::filesystem::create_directories(target, ec);
    if (::mount(device->c_str(), target.c_str(), "ext4", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                "errors=remount-ro") != 0) {
        return "mount " + device->string() + " on " + target.string() + ": " + std::strerror(errno);
    }
    if (::chown(target.c_str(), 0, 0) != 0 || ::chmod(target.c_str(), 0700) != 0) {
        return "cannot make " + target.string() + " 0700 root:root: " + std::strerror(errno);
    }
    return std::nullopt;
}

}  // namespace ak::card
