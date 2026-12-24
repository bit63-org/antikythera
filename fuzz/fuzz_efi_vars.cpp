// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the UEFI boot variable parsers helm uses to switch the card's
// eMMC slots (.kiro/specs/bluefield2-control-card/ task 6). The first
// byte picks the parser. A BootOrder that parses must re-encode to the
// same bytes; a load option's description stays within its limit and
// printable.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "helm/efi_vars.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const std::span bytes{reinterpret_cast<const std::byte*>(data + 1), size - 1};
    switch (data[0] % 3) {
        case 0: {
            const auto o = ak::helm::parse_load_option(bytes);
            if (o && (o->description.size() > ak::helm::max_load_option_description ||
                      !std::ranges::all_of(o->description,
                                           [](char c) { return c >= 0x20 && c <= 0x7E; }))) {
                std::abort();
            }
            break;
        }
        case 1: {
            const auto order = ak::helm::parse_boot_order(bytes);
            if (order && !std::ranges::equal(ak::helm::encode_boot_order(*order), bytes)) {
                std::abort();
            }
            break;
        }
        default:
            (void)ak::helm::parse_boot_number(bytes);
            break;
    }
    return 0;
}
