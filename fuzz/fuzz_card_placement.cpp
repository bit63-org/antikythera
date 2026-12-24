// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the card placement decoder (.kiro/specs/bluefield2-control-card/
// task 1): an accepted frame must re-encode to identical bytes, and its
// signed bytes must be the frame less its trailing signature. The
// card_status report and the hardware_identity card entries go through
// fuzz_report's decode_report.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "proto/card_placement.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto f = ak::proto::decode_card_placement(bytes);
    if (!f) {
        return 0;
    }
    auto again = ak::proto::encode_card_placement(*f);
    if (!again || !std::ranges::equal(*again, bytes) ||
        ak::proto::card_placement_signed_bytes(*again).size() !=
            bytes.size() - ak::proto::ed25519_signature_size) {
        std::abort();
    }
    return 0;
}
