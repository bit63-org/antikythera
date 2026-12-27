// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Image volumes in tests: an object store in memory and a helper that
// packs and publishes an image to it, shared by blk_role_test (harbor's
// role) and storage_role_test (the storage VM's).

#include <algorithm>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <sys/mman.h>
#include <unistd.h>

#include <boost/test/unit_test.hpp>

#include "objstore/image_manifest.hpp"
#include "objstore/object_store.hpp"
#include "oar/blk/image_pack.hpp"

namespace ak::test {

// While held, range reads (chunk fetches) wait for release(); whole-object
// reads (manifests) don't.
class MemoryStore final : public objstore::ObjectStore {
public:
    using ObjectStore::put;  // the store's own put() stays visible
    auto put(const std::string& key, std::vector<std::byte> bytes) -> void {
        const std::scoped_lock lock{_mutex};
        _objects[key] = std::move(bytes);
    }
    auto hold() -> void {
        const std::scoped_lock lock{_mutex};
        _held = true;
    }
    auto release() -> void {
        {
            const std::scoped_lock lock{_mutex};
            _held = false;
        }
        _released.notify_all();
    }
    auto get_range(std::string_view key, std::uint64_t offset, std::span<std::byte> out,
                   Clock::time_point /*deadline*/)
        -> std::expected<void, objstore::FetchError> override {
        std::unique_lock lock{_mutex};
        _released.wait(lock, [this] { return !_held; });
        const auto it = _objects.find(std::string{key});
        if (it == _objects.end() || offset > it->second.size() ||
            out.size() > it->second.size() - offset) {
            return std::unexpected(objstore::FetchError::not_found);
        }
        std::copy_n(it->second.begin() + static_cast<std::ptrdiff_t>(offset), out.size(),
                    out.begin());
        return {};
    }
    auto get(std::string_view key, std::size_t max_bytes, Clock::time_point /*deadline*/)
        -> std::expected<std::vector<std::byte>, objstore::FetchError> override {
        const std::scoped_lock lock{_mutex};
        const auto it = _objects.find(std::string{key});
        if (it == _objects.end()) {
            return std::unexpected(objstore::FetchError::not_found);
        }
        if (it->second.size() > max_bytes) {
            return std::unexpected(objstore::FetchError::too_large);
        }
        return it->second;
    }

private:
    std::mutex _mutex;
    std::condition_variable _released;
    bool _held{false};
    std::map<std::string, std::vector<std::byte>> _objects;
};

// Packs `raw` in blocks of `block_size` and publishes it under `prefix`
// (encrypted under `image_key` if given); the image name.
inline auto publish_image(MemoryStore& store, std::string_view prefix,
                          const std::vector<std::byte>& raw, std::uint32_t block_size,
                          std::optional<oar::blk::XtsKey> image_key = std::nullopt)
    -> objstore::ImageDigest {
    const int in = ::memfd_create("image", MFD_CLOEXEC);
    const int data = ::memfd_create("data", MFD_CLOEXEC);
    BOOST_REQUIRE(in >= 0 && data >= 0);
    BOOST_REQUIRE(::write(in, raw.data(), raw.size()) == static_cast<ssize_t>(raw.size()));
    oar::blk::PackOptions o{.logical_block_size = block_size,
                            .chunk_shift = objstore::min_chunk_shift,
                            .image_key = image_key,
                            .key_id = {}};
    if (image_key) {
        o.key_id[0] = std::byte{1};
    }
    const auto packed = oar::blk::pack_image(in, raw.size(), data, o);
    BOOST_REQUIRE(packed.has_value());
    std::vector<std::byte> stored(raw.size());
    BOOST_REQUIRE(::pread(data, stored.data(), stored.size(), 0) ==
                  static_cast<ssize_t>(stored.size()));
    ::close(in);
    ::close(data);
    const auto hex = objstore::image_name_hex(packed->name);
    store.put(objstore::image_manifest_key(prefix, hex), packed->manifest_bytes);
    store.put(objstore::image_data_key(prefix, hex), std::move(stored));
    return packed->name;
}

}  // namespace ak::test
