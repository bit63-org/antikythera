// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the image_stores frame decoder (.kiro/specs/storage-vm-nvme/
// task 6d), which the storage VM's blk role runs on what arrives over the
// sideband: an accepted frame must re-encode to identical bytes.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "helm/oar_protocol.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto s = ak::helm::oar::decode_image_stores(bytes);
    if (!s) {
        return 0;
    }
    auto again = ak::helm::oar::encode_image_stores(*s);
    if (!again || !std::ranges::equal(*again, bytes)) {
        std::abort();
    }
    ak::helm::oar::wipe(*s);
    return 0;
}
