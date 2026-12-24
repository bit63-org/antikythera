// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the GPT decoder the factory installer uses to read the old table
// on a --keep-store reinstall (.kiro/specs/bluefield2-control-card/
// task 7). A table that decodes has ordered, non-overlapping partitions
// inside the disk, and re-encodes to a table that decodes the same.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "card/gpt.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    const auto layout = ak::card::decode_gpt(bytes);
    if (!layout) {
        return 0;
    }
    std::uint64_t end = 0;
    for (const auto& p : layout->partitions) {
        if (p.first_lba <= end && end != 0) {
            std::abort();
        }
        if (p.last_lba < p.first_lba || p.last_lba >= layout->disk_sectors) {
            std::abort();
        }
        end = p.last_lba;
    }
    const auto again = ak::card::encode_gpt(*layout);
    if (!again) {
        std::abort();
    }
    const auto back = ak::card::decode_gpt(again->primary);
    if (!back || back->partitions != layout->partitions || back->disk != layout->disk) {
        std::abort();
    }
    return 0;
}
