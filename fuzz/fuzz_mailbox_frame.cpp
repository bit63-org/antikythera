// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the Ethernet mailbox frame decoder (.kiro/specs/dpu-profiles/
// task 3): whatever arrives on the host port, a frame that decodes
// re-encodes to the same bytes, apart from Ethernet's zero padding on a
// short frame, and never to more than the input.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "helm/mailbox_frame.hpp"

namespace mf = ak::helm::mailbox_frame;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    const auto frame = mf::decode(bytes);
    if (!frame) {
        return 0;
    }
    const auto again = mf::encode(*frame);
    if (again.size() > bytes.size() || !std::ranges::equal(again, bytes.first(again.size()))) {
        std::abort();
    }
    const auto padding = bytes.subspan(again.size());
    if (!padding.empty() &&
        (bytes.size() > mf::min_payload ||
         std::ranges::any_of(padding, [](std::byte b) { return b != std::byte{0}; }))) {
        std::abort();
    }
    if (mf::decode(again) != frame) {
        std::abort();
    }
    return 0;
}
