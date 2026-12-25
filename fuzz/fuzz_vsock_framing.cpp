// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the VsockLink length framing (.kiro/specs/helm-kvm-guests/ task
// 2), as hull's end of the mailbox reads it from a helm guest. The input's
// first byte picks how the stream is cut into reads. Every payload taken
// out must be 1..max_payload bytes and re-frame to exactly the bytes it
// came from, nothing is taken once a bad length broke the stream, and the
// deframer never holds more than one payload and a length beyond what it
// was fed.

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <cstdlib>
#include <span>

#include "helm/vsock_link.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const std::size_t step = (static_cast<std::size_t>(data[0]) % 64) + 1;
    const std::span bytes{reinterpret_cast<const std::byte*>(data) + 1, size - 1};
    ak::helm::StreamDeframer d{274};
    std::size_t consumed = 0;
    for (std::size_t at = 0; at < bytes.size(); at += step) {
        d.feed(bytes.subspan(at, std::min(step, bytes.size() - at)));
        while (auto p = d.next()) {
            if (d.broken() || p->empty() || p->size() > d.max_payload()) {
                std::abort();
            }
            const auto again = ak::helm::vsock_frame(*p, d.max_payload());
            const auto original = bytes.subspan(consumed, again.size());
            if (!std::ranges::equal(again, original)) {
                std::abort();
            }
            consumed += again.size();
        }
        if (d.broken() && (d.buffered() != 0 || d.next())) {
            std::abort();
        }
    }
    return 0;
}
