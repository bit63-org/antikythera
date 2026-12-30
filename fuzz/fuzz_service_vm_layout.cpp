// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the service_vm_layout record decoder (.kiro/specs/hull-host-agent/
// task 13a) and the PROVISIONED event body: an accepted record must
// re-encode to identical bytes, with its signature over all but its last
// 64 bytes, and carry text a provisioning frame accepts as its layout.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "helm/mailbox.hpp"
#include "proto/provisioning.hpp"
#include "proto/service_vm_layout.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    namespace mb = ak::helm::mailbox;
    if (bytes.size() == mb::provisioned_body_len) {
        const std::array<std::byte, mb::signature_size> sig{};
        if (const auto slot = mb::encode({.type = mb::Type::provisioned,
                                          .seq = 1,
                                          .body_len = static_cast<std::uint16_t>(bytes.size()),
                                          .key_id = mb::no_key_id},
                                         bytes, sig)) {
            if (const auto msg = mb::decode(*slot)) {
                if (const auto body = mb::decode_body(*msg);
                    body && !std::ranges::equal(mb::encode_body(*body), bytes)) {
                    std::abort();
                }
            }
        }
    }
    auto l = ak::proto::decode_service_vm_layout(bytes);
    if (!l) {
        return 0;
    }
    auto again = ak::proto::encode_service_vm_layout(*l);
    if (!again || !std::ranges::equal(*again, bytes) ||
        ak::proto::service_vm_layout_signed_bytes(*again).size() !=
            bytes.size() - ak::proto::ed25519_signature_size ||
        !ak::proto::detail::check_layout_text(l->layout)) {
        std::abort();
    }
    return 0;
}
