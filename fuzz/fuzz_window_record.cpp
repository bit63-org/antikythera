// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the storage VM's window record decoder (.kiro/specs/
// storage-vm-nvme/ task 9): an accepted record must re-encode to the same
// window_record_size bytes, and every window it names must be one a
// storage VM has.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "proto/storage_vm_layout.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto r = ak::proto::decode_window_record(bytes);
    if (!r) {
        return 0;
    }
    const auto again = ak::proto::encode_window_record(*r);
    if (!std::ranges::equal(again, bytes.first(ak::proto::window_record_size)) ||
        !std::ranges::all_of(
            *r, [](std::uint32_t w) { return w >= 1 && w <= ak::proto::max_storage_vm_windows; })) {
        std::abort();
    }
    return 0;
}
