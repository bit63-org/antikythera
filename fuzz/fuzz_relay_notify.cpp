// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the storage VM relay's notify stream (.kiro/specs/storage-vm-nvme/
// Requirement 12.1): an accepted frame re-encodes to the same bytes, and
// the stream reader gives the same records whether the input arrives whole
// or split at an arbitrary point.

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <cstdlib>
#include <expected>
#include <span>
#include <vector>

#include "hull/storage_relay/notify.hpp"

namespace sr = ak::hull::storage_relay;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const std::span all{reinterpret_cast<const std::byte*>(data), size};
    const auto split = std::to_integer<std::size_t>(all[0]) % size;
    const auto bytes = all.subspan(1);

    if (auto frame = sr::decode_notify_frame(bytes)) {
        if (frame->empty() || frame->size() > sr::max_notify_records ||
            !std::ranges::equal(sr::encode_notify_frame(*frame), bytes)) {
            std::abort();
        }
    }

    sr::NotifyReader whole;
    auto one = whole.feed(bytes);
    sr::NotifyReader parts;
    const auto cut = std::min(split, bytes.size());
    auto first = parts.feed(bytes.first(cut));
    auto second = first ? parts.feed(bytes.subspan(cut))
                        : std::expected<std::vector<sr::NotifyRecord>, sr::NotifyError>{
                              std::unexpected(first.error())};
    if (one.has_value() != second.has_value()) {
        std::abort();
    }
    if (one) {
        auto joined = *first;
        joined.insert(joined.end(), second->begin(), second->end());
        if (joined != *one || whole.buffered() != parts.buffered()) {
            std::abort();
        }
    }
    return 0;
}
