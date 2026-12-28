// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the host boot record a restarted helm reads back
// (helm/host_boot.hpp, bluefield2-control-card task 12): an accepted
// record must re-encode to identical bytes.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "helm/host_boot.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto boot = ak::helm::decode_host_boot_record(bytes);
    if (!boot) {
        return 0;
    }
    auto again = ak::helm::encode_host_boot_record(*boot);
    if (!again || !std::ranges::equal(*again, bytes)) {
        std::abort();
    }
    return 0;
}
