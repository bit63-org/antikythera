// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Opening image volumes (.kiro/specs/oar-blk-data-plane/ Requirement 8),
// shared by harbor's BlkRole and the storage VM's StorageRole
// (.kiro/specs/storage-vm-nvme/ task 10, Requirement 5.4), so an image
// volume is checked and served the same way behind either:
//
//   open_image         an image (never a snapshot) from one of the
//                      configured stores: its manifest fetched, checked
//                      against the name, and opened in the chunk cache
//   open_image_volume  the LazyImageBackend for a volume whose header
//                      names an image, ready for the attachment's keys;
//                      an encrypted image needs a wrapped K_img in the
//                      header and a plain one must have none
//
// The overlay goes in a directory (harbor) or into storage the caller
// gives (the storage VM: the volume's own logical volume).
//
//   load_image_store   one image store's configuration file (image_store_
//                      config.hpp), as ak-oar-blk's and ak-storage-vm's
//                      --image-store name it, with its fetcher; a file
//                      holding a secret key must not be readable by group
//                      or others
//   load_image_store_text  the same from the file's text and its CA's
//                      certificates, as helm's image_stores carries them

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <string_view>

#include "objstore/chunk_cache.hpp"
#include "objstore/fetcher.hpp"
#include "objstore/object_store.hpp"
#include "oar/blk/file_backend.hpp"
#include "oar/blk/lazy_image_backend.hpp"
#include "oar/blk/overlay.hpp"

namespace ak::oar::blk {

// An object store image volumes can name, as the role is configured with
// it. Both pointers must outlive the role.
struct ImageStore {
    objstore::ObjectStore* store{nullptr};
    objstore::Fetcher* fetcher{nullptr};  // fetches from `store`
    std::string prefix;                   // object keys are <prefix>/<image name>/...
};

// What image volumes need: the stores by ID and the chunk cache they
// share (null: no image volumes). Everything must outlive the role.
struct ImageSources {
    std::map<std::uint16_t, ImageStore> stores;
    objstore::ChunkCache* cache{nullptr};
    std::chrono::milliseconds manifest_deadline{10000};
    std::uint32_t max_readahead_chunks{8};
    std::uint64_t overlay_limit_bytes{0};  // per volume; 0: up to its capacity
};

// One configured image store and the fetcher in front of it.
struct LoadedImageStore {
    std::unique_ptr<objstore::ObjectStore> store;
    std::unique_ptr<objstore::Fetcher> fetcher;
    std::string prefix;
};

// What failed, for the log.
[[nodiscard]] auto load_image_store(const std::filesystem::path& path)
    -> std::expected<LoadedImageStore, std::string>;

// The same from the file's text, as helm sends it (image_stores,
// storage-vm-nvme task 6d): `ca_pem`, when not empty, is the certificates
// of the CA file the text names, trusted in its place, since that file
// is helm's. What failed, for the log; it never quotes the text.
[[nodiscard]] auto load_image_store_text(std::string_view text, std::string_view ca_pem)
    -> std::expected<LoadedImageStore, std::string>;

struct OpenedImage {
    std::shared_ptr<objstore::CachedImage> image;
    objstore::Fetcher* fetcher{nullptr};
};

// What failed, for the log.
[[nodiscard]] auto open_image(const ImageSources& sources, std::uint32_t store_id,
                              const objstore::ImageDigest& name)
    -> std::expected<OpenedImage, std::string>;

// `m` must name an image. The overlay is a file in `overlay_dir` unless
// `overlay_storage` is given.
[[nodiscard]] auto open_image_volume(const ImageSources& sources, const VolumeMetadata& m,
                                     const std::filesystem::path& overlay_dir,
                                     std::shared_ptr<OverlayStorage> overlay_storage = nullptr)
    -> std::expected<std::unique_ptr<LazyImageBackend>, std::string>;

}  // namespace ak::oar::blk
