// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the enrollment endpoint's replies (.kiro/specs/server-provisioning/
// task 2b): the challenge, certificate and refusal decoders and base64.
// Nothing may read out of bounds; a decoded challenge selects only PCRs
// 0-23; base64 that decodes re-encodes to the same text. Also helm's
// requests as harbor's stand-in endpoint reads them (hull-host-agent task
// 13e): what decodes re-encodes and decodes to the same thing.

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
    if (const auto c = enroll::decode_challenge(text); c) {
        const auto again = enroll::decode_challenge(enroll::encode_challenge(*c));
        if (!again || again->selection != c->selection || again->nonce != c->nonce) {
            std::abort();
        }
    }
    if (const auto b = enroll::decode_begin(text); b) {
        const auto again =
            enroll::decode_begin(enroll::encode_begin(b->host_id, b->ek_public, b->ak_public));
        if (!again || again->ek_public != b->ek_public || again->ak_public != b->ak_public) {
            std::abort();
        }
    }
    (void)enroll::decode_renew_begin(text);
    if (const auto f = enroll::decode_finish(text); f) {
        const auto again = enroll::decode_finish(enroll::encode_finish(f->host_id, f->evidence));
        if (!again || again->evidence.pcrs != f->evidence.pcrs ||
            again->evidence.csr_pem != f->evidence.csr_pem ||
            again->evidence.credential != f->evidence.credential) {
            std::abort();
        }
    }
    return 0;
}
