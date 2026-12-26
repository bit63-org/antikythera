// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What both factory installers do as /init (ak-card-install, card task 7;
// ak-host-install, helm-kvm-guests task 10b): report to the console, stop
// on the first failure, mount the kernel's filesystems, write whole
// buffers, run a formatting tool, and power down at the end.

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "card/gpt.hpp"

namespace ak::card {

// The name messages start with, and whether finish() powers down.
auto set_installer(std::string_view name, bool poweroff) -> void;

auto log(const std::string& what) -> void;
// Syncs, then powers down (or, without poweroff, exits with `status`).
[[noreturn]] auto finish(int status) -> void;
// "<name>: FAILED: <what>" on stderr, then finish(1).
[[noreturn]] auto die(const std::string& what) -> void;

// /proc, /sys, /dev, /run and, under UEFI, efivarfs.
auto mount_all() -> void;
// The whole file, or die().
[[nodiscard]] auto read_all(const std::filesystem::path& p) -> std::vector<std::byte>;
[[nodiscard]] auto pwrite_all(int fd, std::span<const std::byte> data, std::uint64_t offset)
    -> bool;
// A random (version 4) GUID in on-disk order.
[[nodiscard]] auto random_guid() -> Guid;
// Runs a tool with the console as its stdout and stderr, so whatever it
// says about a failure reaches the operator; true when it exits 0.
[[nodiscard]] auto run(const std::vector<std::string>& argv) -> bool;
// The size of a block device (or of a file standing in for one), or die().
[[nodiscard]] auto disk_bytes(int fd, const std::filesystem::path& name) -> std::uint64_t;

}  // namespace ak::card
