// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the helm group decoder (.kiro/specs/helm-kvm-guests/ task 1): an
// accepted frame must re-encode to identical bytes, and its signed bytes
// must be the frame less its trailing signature. The helm_group_status
// report and hardware_identity's trust facts go through fuzz_report's
// decode_report, and the HELM_GROUP and HOST_POWER relays through the
// mailbox fuzzer's decode_body.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "proto/helm_group.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    auto g = ak::proto::decode_helm_group(bytes);
    if (!g) {
        return 0;
    }
    auto again = ak::proto::encode_helm_group(*g);
    if (!again || !std::ranges::equal(*again, bytes) ||
        ak::proto::helm_group_signed_bytes(*again).size() !=
            bytes.size() - ak::proto::ed25519_signature_size) {
        std::abort();
    }
    return 0;
}
