// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "oar/blk/image_volumes.hpp"

#include <format>
#include <fstream>
#include <iterator>
#include <limits>
#include <utility>

#include <sys/stat.h>

#include <cerrno>
#include <cstring>

#include "objstore/image_manifest.hpp"
#include "objstore/image_store_config.hpp"
#include "objstore/s3_object_store.hpp"

namespace ak::oar::blk {

namespace {

// Largest manifest read here: the header and 2^20 chunk digests (32 MiB),
// version 1's limit. oar-blk holds the whole manifest, so a version 2
// snapshot above 2^20 chunks (max_snapshot_chunks allows 2^24, for khold's
// volumes above 1 TiB) is refused as too_large rather than held; a reader
// that must take one streams it (objstore/manifest_stream.hpp).
constexpr std::size_t max_manifest_bytes =
    objstore::manifest_header_size_chunked +
    (std::size_t{objstore::max_image_chunks} * objstore::image_digest_size);

constexpr mode_t group_other_bits = 077;

}  // namespace

namespace {

auto make_store(objstore::ImageStoreConfig cfg) -> std::expected<LoadedImageStore, std::string> {
    auto store = objstore::S3ObjectStore::create(std::move(cfg.s3));
    if (!store) {
        return std::unexpected(std::string{objstore::to_string(store.error())});
    }
    LoadedImageStore out{.store = std::move(*store), .fetcher = nullptr, .prefix = cfg.prefix};
    out.fetcher = objstore::Fetcher::create(*out.store, objstore::FetcherConfig{});
    return out;
}

}  // namespace

auto load_image_store(const std::filesystem::path& path)
    -> std::expected<LoadedImageStore, std::string> {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return std::unexpected(std::format("{}: {}", path.native(), std::strerror(errno)));
    }
    std::ifstream in{path};
    if (!in) {
        return std::unexpected(std::format("{}: cannot read", path.native()));
    }
    const std::string text{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    auto cfg = objstore::parse_image_store_config(text);
    if (!cfg) {
        return std::unexpected(std::format("{}: {}", path.native(), cfg.error()));
    }
    if (cfg->s3.credentials && (st.st_mode & group_other_bits) != 0) {
        return std::unexpected(std::format(
            "{}: holds a secret key but is readable by group or others", path.native()));
    }
    auto out = make_store(std::move(*cfg));
    if (!out) {
        return std::unexpected(std::format("{}: {}", path.native(), out.error()));
    }
    return out;
}

auto load_image_store_text(std::string_view text, std::string_view ca_pem)
    -> std::expected<LoadedImageStore, std::string> {
    auto cfg = objstore::parse_image_store_config(text);
    if (!cfg) {
        return std::unexpected(cfg.error());
    }
    if (!ca_pem.empty()) {
        cfg->s3.ca_file.clear();  // helm's file: its certificates came with the text
        cfg->s3.ca_pem = std::string{ca_pem};
    }
    return make_store(std::move(*cfg));
}

auto open_image(const ImageSources& sources, std::uint32_t store_id,
                const objstore::ImageDigest& name) -> std::expected<OpenedImage, std::string> {
    const auto store = store_id > std::numeric_limits<std::uint16_t>::max()
                           ? sources.stores.end()
                           : sources.stores.find(static_cast<std::uint16_t>(store_id));
    if (sources.cache == nullptr || store == sources.stores.end() ||
        store->second.store == nullptr || store->second.fetcher == nullptr) {
        return std::unexpected(std::format("no image store {}", store_id));
    }
    const ImageStore& is = store->second;
    const std::string hex = objstore::image_name_hex(name);
    const auto deadline = objstore::ObjectStore::Clock::now() + sources.manifest_deadline;
    const auto bytes =
        is.store->get(objstore::image_manifest_key(is.prefix, hex), max_manifest_bytes, deadline);
    if (!bytes) {
        return std::unexpected(std::format("manifest {}: {}", hex, to_string(bytes.error())));
    }
    // The name pins the manifest: a store that returns another one is caught here.
    const auto manifest = objstore::decode_named_manifest(*bytes, name);
    if (!manifest) {
        return std::unexpected(std::format("manifest {}: {}", hex, to_string(manifest.error())));
    }
    if (manifest->chunked) {
        // A snapshot, not an image: restores hydrate through hold
        // (block-volume-service task 22), never from oar-blk.
        return std::unexpected(std::format("image {} is a snapshot", hex));
    }
    auto image =
        sources.cache->open_image(name, *manifest, objstore::image_data_key(is.prefix, hex));
    if (!image) {
        return std::unexpected(std::format("image {}: cache errno {}", hex, image.error()));
    }
    return OpenedImage{.image = std::move(*image), .fetcher = is.fetcher};
}

auto open_image_volume(const ImageSources& sources, const VolumeMetadata& m,
                       const std::filesystem::path& overlay_dir,
                       std::shared_ptr<OverlayStorage> overlay_storage)
    -> std::expected<std::unique_ptr<LazyImageBackend>, std::string> {
    if (!m.image) {
        return std::unexpected(std::string{"not an image volume"});
    }
    auto opened = open_image(sources, m.image->store_id, m.image->name);
    if (!opened) {
        return std::unexpected(opened.error());
    }
    const std::string hex = objstore::image_name_hex(m.image->name);
    const objstore::ImageManifest& mf = opened->image->manifest();
    // An encrypted image's volume holds K_img wrapped by helm (task 15),
    // and a plain image's holds no key: one without the other would only
    // fail at delivery, after the VMM has the function.
    if (mf.encrypted && m.wrapped_key.empty()) {
        return std::unexpected(std::format("image {} is encrypted and the volume has no key", hex));
    }
    if (!mf.encrypted && !m.wrapped_key.empty()) {
        return std::unexpected(std::format("image {} is plain and the volume has a key", hex));
    }
    auto backend = LazyImageBackend::create({.image = std::move(opened->image),
                                             .fetcher = opened->fetcher,
                                             .overlay_dir = overlay_dir,
                                             .capacity_bytes = m.capacity_sectors * sector_size,
                                             .logical_block_size = m.logical_block_size,
                                             .overlay_limit_bytes = sources.overlay_limit_bytes,
                                             .max_readahead_chunks = sources.max_readahead_chunks,
                                             .overlay_storage = std::move(overlay_storage)});
    if (!backend) {
        return std::unexpected(std::format("image {}: {}", hex, to_string(backend.error())));
    }
    return std::move(*backend);
}

}  // namespace ak::oar::blk
