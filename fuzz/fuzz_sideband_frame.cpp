// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the card sideband frame decoder (.kiro/specs/bluefield2-control-
// card/ task 9), which reads whatever the cable between two cards
// carries. A frame that decodes re-encodes to bytes that decode the same,
// and its packet's length is the one its byte count gives.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <variant>

#include "helm/sideband_frame.hpp"

namespace sf = ak::helm::sideband_frame;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    const auto f = sf::decode(bytes);
    if (!f) {
        return 0;
    }
    if (const auto* d = std::get_if<sf::Data>(&f->body);
        d != nullptr && (d->seq == 0 || sf::packet_length(d->packet) != d->packet.size())) {
        std::abort();
    }
    const auto again = sf::encode(*f);
    if (!again || again->size() > sf::max_frame_size) {
        std::abort();
    }
    const auto back = sf::decode(*again);
    if (!back || !(*back == *f)) {
        std::abort();
    }
    return 0;
}
