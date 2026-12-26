// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the storage VM relay's window table (.kiro/specs/storage-vm-nvme/
// Requirement 12.1): an accepted table re-encodes to the same bytes, and
// every range it resolves lies inside the window it names.

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <cstdlib>
#include <span>

#include "hull/storage_relay/window_table.hpp"

namespace sr = ak::hull::storage_relay;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto table = sr::decode_window_table(bytes);
    if (!table) {
        return 0;
    }
    const auto again = sr::encode_window_table(*table);
    if (!std::ranges::equal(again, bytes)) {
        std::abort();
    }
    for (const auto& w : table->windows()) {
        for (const std::uint64_t offset : {std::uint64_t{0}, w.size / 2, w.size, w.size + 1}) {
            for (const std::uint64_t len :
                 {std::uint64_t{1}, w.size / 2, w.size, ~std::uint64_t{0}}) {
                const auto hit = table->resolve(w.file, offset, len);
                if (hit && (hit->window != w.window || hit->offset != offset || len > w.size ||
                            offset > w.size - len)) {
                    std::abort();
                }
            }
        }
    }
    return 0;
}
