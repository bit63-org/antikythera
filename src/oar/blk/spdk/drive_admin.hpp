// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Admin commands to one of the storage VM's NVMe drives (.kiro/specs/
// storage-vm-nvme/ task 8, Requirements 5.7 and 6.4): Identify, SMART for
// the capacity report, and Sanitize for decommission. The drive is an
// SPDK NVMe bdev (the userspace driver; the storage VM's kernel has no
// NVMe driver) and the commands go through the bdev layer's admin
// passthrough, so they share the controller's admin queue with SPDK's
// own and need nothing below the bdev. The bytes that come back are
// decoded by oar/blk/drive_health.hpp.
//
// A Sanitize runs in the drive's controller, not in the command: the
// command returns at once and the controller works on, reporting in the
// Sanitize Status log page, and the drive takes only reads of status
// until it is done. sanitize() runs drive_health's plan (crypto erase,
// then block erase) one action at a time, polls the status page, and
// tells the caller how far it got, which helm turns into
// decommission_progress step `media`. A volume store must be unloaded
// before a sanitize: the drive's data goes, and the drive refuses I/O
// while it runs.
//
// Threads. A DriveAdmin and every call on it belong to the SPDK thread
// that opened it, and its callbacks run there. One command or sanitize
// at a time: a call while one is running fails with `busy`. Destroying a
// DriveAdmin while a command is in flight is a bug (it asserts); wait
// for the callback.

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "oar/blk/drive_health.hpp"

struct spdk_bdev_desc;
struct spdk_io_channel;

namespace ak::oar::blk::spdk {

struct DriveAdminFailure {
    enum class Kind : std::uint8_t {
        not_found,        // no bdev of that name
        not_nvme,         // the bdev takes no NVMe admin commands
        open_failed,      // see `rc`
        busy,             // a command or sanitize is already running
        removed,          // the drive went away
        submit_failed,    // the bdev refused the command: see `rc`
        command_failed,   // the drive failed it: see `sct`/`sc`
        bad_data,         // the drive's answer did not decode
        unsupported,      // sanitize(): the drive supports no Sanitize action
        sanitize_failed,  // the drive reported the sanitize failed
    };
    Kind kind{Kind::not_found};
    int rc{0};
    std::uint8_t sct{0};  // NVMe status code type
    std::uint8_t sc{0};   // NVMe status code
};

struct SanitizeProgress {
    SanitizeAction action{SanitizeAction::crypto_erase};
    std::size_t step{0};        // 0-based index into the plan
    std::size_t steps{0};       // the plan's length
    std::uint16_t fraction{0};  // of this step, in 65536ths
};

class DriveAdmin {
public:
    template<typename T> using Result = std::expected<T, DriveAdminFailure>;
    template<typename T> using Callback = std::move_only_function<void(Result<T>)>;

    // How often sanitize() reads the Sanitize Status page by default.
    static constexpr std::chrono::milliseconds default_poll{1000};

    // On an SPDK thread.
    [[nodiscard]] static auto open(std::string_view bdev_name)
        -> Result<std::unique_ptr<DriveAdmin>>;

    DriveAdmin(const DriveAdmin&) = delete;
    auto operator=(const DriveAdmin&) -> DriveAdmin& = delete;
    DriveAdmin(DriveAdmin&&) = delete;
    auto operator=(DriveAdmin&&) -> DriveAdmin& = delete;
    ~DriveAdmin();

    [[nodiscard]] auto bdev_name() const -> const std::string& { return _name; }
    [[nodiscard]] auto size_bytes() const -> std::uint64_t { return _size_bytes; }

    auto identify(Callback<ControllerIdentity> done) -> void;
    auto health(Callback<SmartLog> done) -> void;
    auto sanitize_status(Callback<SanitizeStatus> done) -> void;

    // Runs sanitize_plan(identify().sanitize) to the end. `progress` runs
    // after every status read while an action runs; `done` once, with
    // the first failure or success after the last action.
    auto sanitize(std::move_only_function<void(const SanitizeProgress&)> progress,
                  Callback<void> done, std::chrono::milliseconds poll = default_poll) -> void;

    struct Impl;  // public so the .cpp's SPDK callbacks can reach it

private:
    explicit DriveAdmin(std::unique_ptr<Impl> impl, std::string name, std::uint64_t size_bytes);

    std::unique_ptr<Impl> _impl;
    std::string _name;
    std::uint64_t _size_bytes{0};
};

}  // namespace ak::oar::blk::spdk
