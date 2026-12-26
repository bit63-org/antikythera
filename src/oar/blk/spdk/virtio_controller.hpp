// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A guest-facing virtio-blk function per attached volume, the storage
// VM's other interface (.kiro/specs/storage-vm-nvme/ task 9, Requirement
// 2.6): SPDK's virtio-blk over vfio-user (vfu_tgt and its virtio_blk
// device) on the volume's AK bdev, for images that prefer virtio-blk and
// for parity with hosts that have no storage VM.
//
// It is served like an NVMe controller (volume_controller.hpp) through
// SPDK patch 0008: on vsock port storage_vm_controller_port(f) with the
// function's doorbell page as BAR4's device memory (virtio's
// notification area, at 0x3000, which SPDK maps but never reads: it polls
// the rings), DMA by memory windows and interrupts as notify records. A
// read-only attachment's AK bdev takes no writes, so the device offers
// VIRTIO_BLK_F_RO. One queue size and count for every function: the
// guest's driver picks how many it uses.
//
// The endpoint's name is the function's ("fn-<f>"): StorageVmEndpoints'
// attach callback finds the function by it.
//
// Threads: create() and destroy() on the SPDK app thread, which owns the
// bdev descriptor; destroy's `done` runs there once SPDK's endpoint
// thread has destroyed the vfu context, so no DMA reaches a window after.

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <string>

namespace ak::oar::blk::spdk {

struct VirtioParams {
    std::string name;             // the endpoint, "fn-<f>"
    std::string bdev_name;        // the volume's AK bdev
    std::uint16_t queues{0};      // 0: SPDK's default
    std::uint16_t queue_size{0};  // 0: SPDK's default
    // The relay's endpoint: vsock port (0: a UNIX socket in vfu_tgt's
    // socket directory, for tests), BAR4's file, windows, notify fd.
    std::uint32_t vsock_port{0};
    std::string bar4_file{};
    bool dma_windows{false};
    int notify_fd{-1};
    std::uint32_t notify_controller{0};
};

class VirtioController {
public:
    // The endpoint is up and listening; a negative errno if not.
    [[nodiscard]] static auto create(const VirtioParams& params)
        -> std::expected<std::unique_ptr<VirtioController>, int>;

    // Deletes the endpoint (a connected guest sees the device go), then
    // runs `done`. The AK bdev stays, as for VolumeController::destroy.
    static auto destroy(std::unique_ptr<VirtioController> controller,
                        std::move_only_function<void()> done) -> void;

    VirtioController(const VirtioController&) = delete;
    auto operator=(const VirtioController&) -> VirtioController& = delete;
    VirtioController(VirtioController&&) = delete;
    auto operator=(VirtioController&&) -> VirtioController& = delete;
    // Deletes the endpoint without waiting, if destroy() did not.
    ~VirtioController();

    [[nodiscard]] auto name() const -> const std::string& { return _name; }

private:
    explicit VirtioController(std::string name) : _name{std::move(name)} {}

    std::string _name;
    bool _deleted{false};
};

}  // namespace ak::oar::blk::spdk
