// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the enrollment endpoint's replies (.kiro/specs/server-provisioning/
// task 2b): the challenge, certificate and refusal decoders and base64.
// Nothing may read out of bounds; a decoded challenge selects only PCRs
// 0-23; base64 that decodes re-encodes to the same text.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

#include "helm/enrollment_wire.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    namespace enroll = ak::helm::enroll;
    const std::string_view text{reinterpret_cast<const char*>(data), size};
    if (const auto c = enroll::decode_challenge(text);
        c && (c->selection == 0 || (c->selection >> 24U) != 0)) {
        std::abort();
    }
    (void)enroll::decode_issued(text);
    (void)enroll::decode_refusal(text);
    if (const auto b = enroll::base64_decode(text); b && enroll::base64_encode(*b) != text) {
        std::abort();
    }
    return 0;
}
