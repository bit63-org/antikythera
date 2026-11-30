// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the CellKeyCertificate and CellKeyRevocations decoders (kythira
// fleet-cells task 3). Whatever decodes must re-encode to identical bytes
// and satisfy the rules a receiver relies on: a certified key ID that is
// neither zero nor the root's, a known purpose, no cell on the regional
// network key, a non-empty validity window, and revoked serials strictly
// ascending.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "proto/cell_key.hpp"

namespace proto = ak::proto;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): libFuzzer's byte API
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};

    if (auto c = proto::decode_cell_key_certificate(bytes); c) {
        auto again = proto::encode_cell_key_certificate(*c);
        const bool known = c->purpose == proto::CellKeyPurpose::cell ||
                           c->purpose == proto::CellKeyPurpose::regional_network;
        if (!again || !std::ranges::equal(*again, bytes) || !known ||
            c->cell_key_id == proto::no_key_id || c->cell_key_id == c->key_id ||
            (c->purpose == proto::CellKeyPurpose::regional_network && c->cell_id != 0) ||
            c->not_before >= c->not_after || c->serial == 0) {
            std::abort();
        }
    }

    if (auto l = proto::decode_cell_key_revocations(bytes); l) {
        auto again = proto::encode_cell_key_revocations(*l);
        if (!again || !std::ranges::equal(*again, bytes) || l->list_version == 0 ||
            l->entries.size() > proto::max_cell_key_revocations) {
            std::abort();
        }
        for (std::size_t i = 1; i < l->entries.size(); ++i) {
            if (l->entries[i - 1].serial >= l->entries[i].serial) {
                std::abort();
            }
        }
    }
    return 0;
}
