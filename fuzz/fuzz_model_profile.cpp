// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the model profile decoder and the partition splitter
// (.kiro/specs/host-model-profiles/ Requirement 2.4): an accepted record
// must re-encode to identical bytes, its signed bytes must be its first
// 0xA0, and its size must be the one model_profile_size() reads from its
// head. Whatever the splitter returns must lie inside its input.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "hull/model_profile.hpp"
#include "proto/model_profile.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    if (const auto split = ak::hull::split_provisioning_content(bytes)) {
        if (split->frame.data() != bytes.data() ||
            split->frame.size() + split->profile.size() > bytes.size() ||
            (!split->profile.empty() &&
             split->profile.data() != bytes.data() + split->frame.size())) {
            std::abort();
        }
    }
    auto p = ak::proto::decode_model_profile(bytes);
    if (!p) {
        return 0;
    }
    auto again = ak::proto::encode_model_profile(*p);
    if (!again || !std::ranges::equal(*again, bytes) ||
        ak::proto::model_profile_signed_bytes(*again).size() !=
            ak::proto::model_profile_signed_size ||
        ak::proto::model_profile_size(bytes) != bytes.size()) {
        std::abort();
    }
    return 0;
}
