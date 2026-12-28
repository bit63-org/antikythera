// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The S3 ListObjectsV2 answer (.kiro/specs/block-volume-service/ design
// "Deletion and GC", kythira khold-block-service task 27a): the keys and
// sizes of one page of a listing, parsed strictly. The body comes from the
// object store, so it is untrusted input (fuzz/fuzz_list_objects.cpp).
//
// Only what a lineage sweep needs is read:
//
//   <ListBucketResult ...>
//     <IsTruncated>true|false</IsTruncated>       exactly once
//     <Contents><Key>..</Key><Size>..</Size>...</Contents>   0..1000 times
//     anything else (Name, Prefix, KeyCount, StartAfter, ETag, ...) skipped
//   </ListBucketResult>
//
// An optional XML declaration may come first. Text in Key and Size may use
// the five predefined entities and decimal or hex character references
// below 0x80; anything else that needs decoding (CDATA, comments,
// processing instructions after the start, other references, non-ASCII
// references) is refused rather than guessed at. Elements nest at most 8
// deep and the body is at most max_list_body bytes.
//
// The page is checked against the request: every key starts with
// `prefix`, keys are strictly increasing and all past `start_after`, and a
// truncated page has at least one key (so a caller that continues after
// the last key always makes progress).

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ak::objstore {

inline constexpr std::size_t max_list_body = std::size_t{8} * 1024 * 1024;
inline constexpr std::size_t max_list_keys = 1000;
inline constexpr std::size_t max_key_bytes = 1024;

struct ListedObject {
    std::string key;
    std::uint64_t size{0};
    friend auto operator==(const ListedObject&, const ListedObject&) -> bool = default;
};

struct ListPage {
    std::vector<ListedObject> objects;  // strictly increasing keys
    bool truncated{false};              // more after the last key
    friend auto operator==(const ListPage&, const ListPage&) -> bool = default;
};

enum class ListError : std::uint8_t {
    too_large,     // the body is longer than max_list_body
    malformed,     // not well-formed in the subset this parser takes
    unsupported,   // a construct the parser refuses (CDATA, comments, ...)
    missing,       // no IsTruncated, or a Contents without Key or Size
    bad_value,     // a Size that is not a decimal u64, IsTruncated not true|false
    out_of_order,  // keys not strictly increasing, or not past start_after
    off_prefix,    // a key that does not start with the prefix
    too_many,      // more than max_list_keys keys, or a key over max_key_bytes
    empty_truncated,
};

[[nodiscard]] auto to_string(ListError e) noexcept -> const char*;

[[nodiscard]] auto parse_list_objects(std::span<const std::byte> body, std::string_view prefix,
                                      std::string_view start_after)
    -> std::expected<ListPage, ListError>;

}  // namespace ak::objstore
