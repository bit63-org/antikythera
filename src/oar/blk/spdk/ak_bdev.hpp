// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The AK bdev (.kiro/specs/storage-vm-nvme/ task 7, design "Storage VM
// back ends"): an SPDK bdev module, "ak", whose every bdev is one oar-blk
// volume. SPDK's NVMe-oF subsystems (vfio-user for tenants, TCP and iSCSI
// for guests' own initiators) put a namespace on it; the volume's
// VolumeEngine does XTS and the backend chain on a BackendWorker, and the
// module completes each request back on the reactor thread that
// submitted it, so no reactor blocks on a backend or spends its time in
// AES. SPDK never sees the key.
//
// Reads, writes and flushes always; unmap and write zeroes when the volume
// has trim. The bdev reports a volatile write cache, so initiators send
// flushes, and splits I/O at the volume's max_transfer_bytes. A request
// without a key fails (NVMe internal error); helm delivers the key over the
// sideband before it enables the controller.
//
// The storage VM runs SPDK with bdev_auto_examine off, so no other module
// (GPT, RAID, lvol) reads a tenant's volume looking for labels; with it on
// they would read ciphertext, or with the key delivered, the tenant's own
// partition table.
//
// Create and destroy on an SPDK thread. The engine (deliver_key,
// drop_key, counters) may be used from any thread but a worker's.

#include <array>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "oar/blk/volume_engine.hpp"

struct spdk_bdev;

namespace ak::oar::blk::spdk {

struct AkBdevParams {
    std::string name;  // the SPDK bdev name: unique, 1 to 255 bytes
    VolumeParams volume{};
    std::array<std::uint8_t, 16> uuid{};  // all zero: SPDK picks one
    // A read-only attachment: the bdev takes no writes, unmaps or write
    // zeroes (io_type_supported says so, and any that arrive fail), so
    // the NVMe-oF target reports the namespace write protected.
    bool read_only{false};
};

struct AkBdevError {
    enum class Kind : std::uint8_t {
        volume,           // VolumeEngine::create refused it: see `volume`
        bad_name,         // empty or too long
        register_failed,  // spdk_bdev_register failed (a taken name, say): see `rc`
    };
    Kind kind{Kind::volume};
    VolumeError volume{};
    int rc{0};
};

[[nodiscard]] auto to_string(AkBdevError::Kind k) noexcept -> const char*;

// The module's name in SPDK, as spdk_bdev_get_module_name() reports it.
inline constexpr std::string_view module_name = "ak";
inline constexpr std::size_t max_name_bytes = 255;

class AkBdev {
public:
    // Registers the bdev; on success SPDK owns it until destroy().
    [[nodiscard]] static auto create(const AkBdevParams& params,
                                     std::unique_ptr<BlockBackend> backend, BackendWorker& worker)
        -> std::expected<AkBdev*, AkBdevError>;

    // Unregisters the AK bdev `name`. Once every descriptor is closed the
    // engine closes (key wiped, backend drained and destroyed) and `done`
    // runs on this thread with 0, or with -ENODEV at once if there is no
    // such AK bdev.
    static auto destroy(std::string_view name, std::move_only_function<void(int)> done) -> void;

    // The AK bdev `name`, or null.
    [[nodiscard]] static auto find(std::string_view name) -> AkBdev*;

    AkBdev(const AkBdev&) = delete;
    auto operator=(const AkBdev&) -> AkBdev& = delete;
    AkBdev(AkBdev&&) = delete;
    auto operator=(AkBdev&&) -> AkBdev& = delete;

    [[nodiscard]] auto engine() noexcept -> VolumeEngine& { return *_engine; }
    [[nodiscard]] auto bdev() noexcept -> spdk_bdev*;
    // A network volume grown by its controller: the engine, then the bdev
    // (SPDK tells the NVMe-oF target, which raises a namespace attribute
    // changed event, so the guest sees the size online). On the bdev's
    // thread; waits for the worker. Never shrinks.
    [[nodiscard]] auto grow(std::uint64_t num_blocks) -> bool;

    // The SPDK side (the bdev struct and its callbacks); ak_bdev.cpp only.
    struct Impl;

private:
    AkBdev();
    ~AkBdev();

    std::unique_ptr<Impl> _impl;
    std::unique_ptr<VolumeEngine> _engine;
};

}  // namespace ak::oar::blk::spdk
