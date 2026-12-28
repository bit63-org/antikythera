// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the ListObjectsV2 answer parser (kythira khold-block-service
// task 27a): a listing comes from the object store, so it is untrusted.
// The first input byte picks a prefix and a start key, so the request
// checks are fuzzed too. An accepted page must hold what it promised:
// strictly increasing keys under the prefix, past the start key, at most
// max_list_keys of them, and at least one when truncated.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

#include "objstore/list_objects.hpp"

namespace objstore = ak::objstore;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    static constexpr std::array<std::string_view, 4> prefixes{"", "a/", "lineage-", "\x7f"};
    static constexpr std::array<std::string_view, 4> starts{"", "a/b", "lineage-0", "z"};
    const std::string_view prefix = prefixes[data[0] & 3U];
    const std::string_view start = starts[(data[0] >> 2U) & 3U];
    const auto body = std::as_bytes(std::span{data + 1, size - 1});
    const auto page = objstore::parse_list_objects(body, prefix, start);
    if (!page) {
        return 0;
    }
    if (page->objects.size() > objstore::max_list_keys ||
        (page->truncated && page->objects.empty())) {
        std::abort();
    }
    std::string_view last = start;
    for (const auto& o : page->objects) {
        if (!o.key.starts_with(prefix) || std::string_view{o.key} <= last ||
            o.key.size() > objstore::max_key_bytes) {
            std::abort();
        }
        last = o.key;
    }
    return 0;
}
