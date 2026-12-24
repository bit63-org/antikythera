// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the card image splitter (.kiro/specs/bluefield2-control-card/
// task 5): an accepted image's header must re-encode to its first bytes,
// and its three parts must tile the rest exactly.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "proto/card_image.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto img = ak::proto::decode_card_image(bytes);
    if (!img) {
        return 0;
    }
    auto head = ak::proto::encode_card_image_header(img->header);
    const auto body = bytes.data() + ak::proto::card_image_header_size;
    if (!head || !std::ranges::equal(*head, bytes.first(ak::proto::card_image_header_size)) ||
        img->uki_a.data() != body || img->uki_b.data() != body + img->uki_a.size() ||
        img->root.data() != img->uki_b.data() + img->uki_b.size() ||
        img->root.data() + img->root.size() != bytes.data() + bytes.size()) {
        std::abort();
    }
    return 0;
}
