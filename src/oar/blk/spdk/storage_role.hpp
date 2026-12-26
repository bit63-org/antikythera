// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// StorageRole: the storage VM's oar-blk as helm sees it over the sideband
// (.kiro/specs/storage-vm-nvme/ task 9, Requirements 2 and 6). It is one
// more blk role (Requirement 6.2: the requests keep their meaning), with
// volumes on the storage VM's drives instead of in files and an NVMe
// controller per attachment instead of a virtio-blk function:
//
//   create_volume     a thin volume on the drive with the most free space,
//                     its header holding the wrapped key helm sent
//   prepare_function  open the volume for one VM (the header's owner),
//                     register an AK bdev over it and bring up its NVMe
//                     controller on the function's listener; the AK bdev
//                     holds the guest's I/O until the key comes
//   deliver_key       load the volume key into the AK bdev's engine
//   drop_key          wipe it
//   clean_function    wipe the key, stop the controller, drop the AK bdev
//                     and close the volume: the function has no device
//   delete_volume     crypto-erase and release (closing it first if a
//                     function still has it)
//
// Functions. The storage VM's `functions` blk functions are numbered from
// 0; function f's controller listens on its vsock port with its doorbell
// page and windows (StorageVmEndpoints), or, without endpoints, in the
// vfio-user transport's directory for that function. A function has a controller only while it is
// prepared: unlike a virtio-blk board there is no placeholder, because the tenant's VMM only sees
// the function once helm has prepared it (hull attaches the relay socket after prepare: design
// "helm integration").
//
// Interfaces. `nvme` is an NVMe controller (volume_controller.hpp);
// `virtio_blk`, or none named (which means virtio-blk), is SPDK's
// virtio-blk over vfio-user (virtio_controller.hpp), served only with
// endpoints, since its listener is the storage VM's like the controller's.
// Image and network volumes are unsupported: tasks 10 and 11 bring their
// back ends into the storage VM.
//
// Threads. The handler's calls come from the sideband's thread; every
// SPDK step runs on the SPDK app thread through `run`, which blocks the
// caller until the step calls its `done`. The role's state is touched
// only inside those steps, so the app thread serialises it. Key delivery
// and drops go to the AK bdev's engine, which takes them from any thread.

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "helm/oar_link.hpp"
#include "oar/blk/spdk/ak_bdev.hpp"
#include "oar/blk/spdk/lvol_backend.hpp"
#include "oar/blk/spdk/storage_vm_endpoints.hpp"
#include "oar/blk/spdk/virtio_controller.hpp"
#include "oar/blk/spdk/volume_controller.hpp"
#include "oar/blk/volume_engine.hpp"

struct spdk_thread;

namespace ak::oar::blk::spdk {

// Runs `step` on the SPDK app thread and returns once it called `done`.
using SpdkStep = std::move_only_function<void(std::move_only_function<void()> done)>;
using SpdkRun = std::function<void(SpdkStep step)>;

// An SpdkRun that sends each step to `thread` (spdk_thread_send_msg) and
// waits. Never call it from `thread` itself.
[[nodiscard]] auto run_on(spdk_thread* thread) -> SpdkRun;

// "vol-" and the ID as 17 hex digits, as kythira's EC2 API renders it.
[[nodiscard]] auto volume_id_text(std::uint64_t volume_id) -> std::string;

struct StorageRoleConfig {
    std::uint16_t functions{0};  // 1 to max_storage_functions
    // Function f's listener: "trtype:VFIOUSER traddr:<function_dir>/fn-<f>".
    std::filesystem::path function_dir;
    // In the storage VM: listeners on vsock with the doorbell pages and
    // windows (function_dir is then unused). Outlives the role.
    StorageVmEndpoints* endpoints{nullptr};
};

inline constexpr std::uint16_t max_storage_functions = 64;  // hull.conf's storage-vm functions

// The listener of function `fn`: a directory under config.function_dir.
[[nodiscard]] auto function_listener(const StorageRoleConfig& config, std::uint16_t fn)
    -> std::filesystem::path;

class StorageRole final : public helm::OarHandler {
public:
    // Takes the storage VM's loaded volume stores (one per drive) and makes
    // each function's listener directory. Null for a bad config or a
    // directory that cannot be made.
    [[nodiscard]] static auto create(StorageRoleConfig config,
                                     std::vector<std::unique_ptr<VolumeStore>> stores,
                                     BackendWorker& worker, SpdkRun run)
        -> std::unique_ptr<StorageRole>;

    StorageRole(const StorageRole&) = delete;
    auto operator=(const StorageRole&) -> StorageRole& = delete;
    StorageRole(StorageRole&&) = delete;
    auto operator=(StorageRole&&) -> StorageRole& = delete;
    // Cleans every function and unloads the stores.
    ~StorageRole() override;

    auto function_inventory() -> std::expected<helm::oar::Inventory, helm::oar::Status> override;
    auto prepare_function(const helm::oar::PrepareFunction& request) -> helm::oar::Status override;
    auto clean_function(const helm::oar::CleanFunction& request) -> helm::oar::Status override;
    auto deliver_key(const helm::oar::DeliverKey& request) -> helm::oar::Status override;
    auto drop_key(const helm::oar::DropKey& request) -> helm::oar::Status override;
    auto map_update(std::span<const std::byte> frame) -> helm::oar::Status override;
    auto health() -> std::expected<helm::oar::Health, helm::oar::Status> override;
    auto create_volume(const helm::oar::CreateVolume& request) -> helm::oar::Status override;
    auto delete_volume(const helm::oar::DeleteVolume& request) -> helm::oar::Status override;

    // For tests and the capacity report: volumes on each store.
    [[nodiscard]] auto volumes() -> std::vector<std::uint64_t>;

private:
    struct Function {
        helm::VmId vm{0};
        helm::VolumeId volume{0};
        std::string bdev;  // the AK bdev's name
        AkBdev* ak{nullptr};
        std::unique_ptr<VolumeController> controller;  // nvme
        std::unique_ptr<VirtioController> virtio;      // virtio_blk
    };

    StorageRole(StorageRoleConfig config, std::vector<std::unique_ptr<VolumeStore>> stores,
                BackendWorker& worker, SpdkRun run);

    // On the app thread: tear `f` down, then `done`.
    auto close(std::uint16_t fn, std::move_only_function<void()> done) -> void;
    [[nodiscard]] auto store_of(helm::VolumeId volume) -> VolumeStore*;
    [[nodiscard]] auto attached(helm::VolumeId volume) const -> bool;

    StorageRoleConfig _config;
    std::vector<std::unique_ptr<VolumeStore>> _stores;
    BackendWorker& _worker;
    SpdkRun _run;
    std::map<std::uint16_t, Function> _functions;  // prepared ones only
};

}  // namespace ak::oar::blk::spdk
