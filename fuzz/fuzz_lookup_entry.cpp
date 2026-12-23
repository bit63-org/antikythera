// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the LookupEntry decoder (.kiro/specs/fleet-scale-networking/
// task 13): looked-up mappings come from the frame store, which the
// network role does not trust until the signature checks. Anything
// accepted must re-encode to exactly the input and answer its query.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "proto/lookup_entry.hpp"

namespace proto = ak::proto;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto raw = std::as_bytes(std::span{data, size});
    const auto e = proto::decode_lookup_entry(raw);
    if (!e) {
        return 0;
    }
    const auto again = proto::encode_lookup_entry(*e);
    if (!again || again->size() != size || !std::equal(again->begin(), again->end(), raw.begin())) {
        std::abort();
    }
    if (!e->negative() && e->records.front().type != proto::StreamRecordType::nic_binding) {
        std::abort();
    }
    for (const auto& r : e->records) {
        if (r.op != proto::StreamOp::put || !proto::detail::check_stream_put(r.type, r.body)) {
            std::abort();
        }
    }
    return 0;
}
