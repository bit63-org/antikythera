// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Local volumes on the storage VM's NVMe drives (.kiro/specs/storage-vm-
// nvme/ task 8, Requirements 5.2 and 5.5): one VolumeStore per drive, one
// thin-provisioned volume in it per local volume, each laid out as a
// harbor volume file is (oar/blk/file_backend.hpp):
//
//   byte 0     4 KiB oar-blk volume header (VolumeMetadata)
//   byte 4096  capacity_sectors * 512 bytes of ciphertext, unallocated
//              (reads as zeros) until written
//
// so a local volume has one format whether it sits in a file or on a
// drive. An image volume (task 10, Requirement 5.4) is laid out the same:
// its header names the image, and its data area is the overlay of the
// attachment that has it open (backend_overlay_storage over its
// LvolBackend): thin, so it holds only what the guest wrote, discarded
// with the attachment's key and again when the next attachment opens it.
//
// The store is an SPDK blobstore on the drive's bdev, typed "ak-volumes"
// so a store of anything else is never loaded as one; each volume is a
// thin blob named by an "ak.volume_id" xattr. This is what an SPDK
// logical volume is underneath (lvol adds names and a super blob); SPDK
// installs no public API to an lvol's blob or to its bdev module, and
// the AK bdev is the only way a tenant's volume should be reachable, so
// the store uses the blobstore directly. Blobs are deleted with unmap.
// The store takes no bdev claim, because the blobstore's claim would bar
// its own flush descriptor; nothing else in the storage VM opens a drive
// (auto examine is off, and drives reach the VM through VFIO only).
//
// Deleting a volume is crypto-erase plus release (Requirement 5.5): helm
// destroys its copy of the wrapped key, erase() overwrites the header
// (the only copy left on the drive) and flushes, then deletes the blob,
// which unmaps its clusters.
//
// Threads. A VolumeStore and every call on it belong to one SPDK thread,
// the one that created or loaded it; so do its callbacks. An LvolBackend
// is a BlockBackend for a VolumeEngine: its submits come from the
// engine's worker, each request is passed to the store's thread with
// spdk_thread_send_msg, and completions come back through wake_fd() and
// poll() on the worker. Payloads are staged through SPDK DMA memory, since
// the engine's bounce buffers are ordinary heap and a userspace NVMe
// driver needs registered memory; a native path that skips the copy is
// the design's later option. The store must outlive its backends.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "oar/blk/file_backend.hpp"
#include "oar/blk/virtio_blk_function.hpp"

struct spdk_bdev_desc;
struct spdk_blob;
struct spdk_blob_store;
struct spdk_bs_dev;
struct spdk_io_channel;
struct spdk_thread;

namespace ak::oar::blk::spdk {

// The blobstore type stamped on a drive at init and required at load.
inline constexpr std::string_view volume_store_type = "ak-volumes";
inline constexpr std::string_view volume_id_xattr = "ak.volume_id";
// Default allocation unit: thin volumes grow 1 MiB at a time.
inline constexpr std::uint32_t default_cluster_bytes = 1U << 20U;

struct LvolFailure {
    enum class Kind : std::uint8_t {
        bad_metadata,   // see `metadata`
        exists,         // create(): the volume ID is taken
        not_found,      // open()/erase(): no such volume
        busy,           // open()/erase(): the volume is open
        size_mismatch,  // the blob is smaller than header + capacity
        io,             // SPDK failed: see `rc` (negative errno)
    };
    Kind kind{Kind::io};
    MetadataError metadata{MetadataError::wrong_size};
    int rc{0};
};

[[nodiscard]] auto to_string(LvolFailure::Kind k) noexcept -> const char*;

class LvolBackend;

class VolumeStore {
public:
    using StoreDone =
        std::move_only_function<void(std::expected<std::unique_ptr<VolumeStore>, int>)>;
    using BackendDone =
        std::move_only_function<void(std::expected<std::unique_ptr<LvolBackend>, LvolFailure>)>;
    using EraseDone = std::move_only_function<void(std::expected<void, LvolFailure>)>;

    // A new, empty store on `base_bdev`, overwriting what was there (a
    // drive the controller assigned to this storage VM). `cluster_bytes`
    // must be a power of two, 1 MiB by default.
    static auto init(std::string_view base_bdev, std::uint32_t cluster_bytes, StoreDone done)
        -> void;
    // The store on `base_bdev`; fails (-EILSEQ from SPDK) if the drive
    // holds a blobstore of another type, or none.
    static auto load(std::string_view base_bdev, StoreDone done) -> void;
    // Unloads: every backend must be gone. `done(0)` once it is.
    static auto unload(std::unique_ptr<VolumeStore> store, std::move_only_function<void(int)> done)
        -> void;

    VolumeStore(const VolumeStore&) = delete;
    auto operator=(const VolumeStore&) -> VolumeStore& = delete;
    VolumeStore(VolumeStore&&) = delete;
    auto operator=(VolumeStore&&) -> VolumeStore& = delete;
    ~VolumeStore();

    // A new volume with header `m` (a disk volume: version 1), thin.
    auto create(const VolumeMetadata& m, BackendDone done) -> void;
    // The volume `volume_id`, its header read back and checked.
    auto open(std::uint64_t volume_id, BackendDone done) -> void;
    // Crypto-erase and release; the volume must not be open.
    auto erase(std::uint64_t volume_id, EraseDone done) -> void;

    [[nodiscard]] auto volumes() const -> std::vector<std::uint64_t>;
    // An LvolBackend for `volume_id` exists, or its close has not reached
    // the store's thread yet (a backend is destroyed on its engine's worker).
    [[nodiscard]] auto is_open(std::uint64_t volume_id) const -> bool {
        return _open.contains(volume_id);
    }
    [[nodiscard]] auto cluster_bytes() const noexcept -> std::uint64_t;
    // Capacity for the capacity report: data clusters, and those free.
    [[nodiscard]] auto total_bytes() const noexcept -> std::uint64_t;
    [[nodiscard]] auto free_bytes() const noexcept -> std::uint64_t;

private:
    friend class LvolBackend;
    struct Ops;
    VolumeStore(spdk_bdev_desc* flush_desc, spdk_blob_store* bs);

    auto closed(std::uint64_t volume_id) -> void;  // a backend went away

    spdk_blob_store* _bs;
    spdk_io_channel* _channel;  // blob I/O, on _thread
    // The blobstore never flushes (nor do SPDK's lvols): flushes go to the
    // drive through a descriptor of the store's own.
    spdk_bdev_desc* _flush_desc;
    spdk_io_channel* _flush_channel;
    bool _drive_flushes;  // the drive has a volatile cache to flush
    spdk_thread* _thread;
    std::map<std::uint64_t, std::uint64_t> _ids;  // volume ID -> blob ID
    std::set<std::uint64_t> _open;
};

class LvolBackend final : public BlockBackend {
public:
    LvolBackend(const LvolBackend&) = delete;
    auto operator=(const LvolBackend&) -> LvolBackend& = delete;
    LvolBackend(LvolBackend&&) = delete;
    auto operator=(LvolBackend&&) -> LvolBackend& = delete;
    // Waits for any request still on the store's thread, then has the
    // store close the blob. Any thread but the store's.
    ~LvolBackend() override;

    [[nodiscard]] auto metadata() const noexcept -> const VolumeMetadata& { return _metadata; }

    [[nodiscard]] auto size_bytes() const noexcept -> std::uint64_t override;
    auto submit_read(std::uint64_t offset, std::span<std::byte> out, BackendCompletion done)
        -> void override;
    auto submit_write(std::uint64_t offset, std::span<const std::byte> in, BackendCompletion done)
        -> void override;
    auto submit_flush(BackendCompletion done) -> void override;
    // Thin volumes free space: both write zeroes on the blob, which
    // releases whole clusters and zeroes the rest, so the range reads back
    // as zeros as BlockBackend requires.
    [[nodiscard]] auto supports_trim() const noexcept -> bool override { return true; }
    auto submit_discard(std::uint64_t offset, std::uint64_t length, BackendCompletion done)
        -> void override;
    auto submit_write_zeroes(std::uint64_t offset, std::uint64_t length, BackendCompletion done)
        -> void override;
    [[nodiscard]] auto poll() -> bool override;
    [[nodiscard]] auto wake_fd() const noexcept -> int override { return _wake_fd; }

private:
    friend class VolumeStore;
    struct Request;
    struct CloseMessage;
    LvolBackend(VolumeStore& store, spdk_blob* blob, VolumeMetadata m, int wake_fd);

    auto start(std::unique_ptr<Request> r) -> void;     // on the store's thread
    auto finished(std::unique_ptr<Request> r) -> void;  // on the store's thread
    [[nodiscard]] auto in_range(std::uint64_t offset, std::uint64_t len) const noexcept -> bool;

    VolumeStore& _store;
    spdk_blob* _blob;
    VolumeMetadata _metadata;
    std::uint64_t _io_unit;
    int _wake_fd;

    std::mutex _mutex;
    std::vector<std::unique_ptr<Request>> _done;  // guarded by _mutex
    std::size_t _outstanding{0};                  // guarded by _mutex: sent, not yet back
    // Made up front: the destructor sends it, and may not allocate.
    std::unique_ptr<CloseMessage> _close;
};

}  // namespace ak::oar::blk::spdk
