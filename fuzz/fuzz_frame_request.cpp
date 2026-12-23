// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes harbor's frame store request parser (.kiro/specs/
// fleet-scale-networking/ task 12): any client that holds a role
// certificate can send it bytes. An accepted request names exactly 64
// lowercase hex digits that appear in the input after "GET /v1/frames/".
// A lookup request (task 13) names a path that spells itself back.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <variant>

#include "harbor/frame_store.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto raw = std::as_bytes(std::span{data, size});
    const auto digest = ak::harbor::parse_frame_request(raw);
    if (digest) {
        const std::string_view text{reinterpret_cast<const char*>(data), size};
        if (digest->size() != ak::harbor::frame_digest_hex_size ||
            !text.starts_with("GET /v1/frames/" + *digest + " HTTP/1.1\r\n")) {
            std::abort();
        }
        for (const char c : *digest) {
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
                std::abort();
            }
        }
    }
    const auto any = ak::harbor::parse_store_request(raw);
    if (any) {
        const std::string_view text{reinterpret_cast<const char*>(data), size};
        const std::string path =
            std::holds_alternative<std::string>(*any)
                ? "/v1/frames/" + std::get<std::string>(*any)
                : ak::proto::lookup_path(std::get<ak::proto::LookupPath>(*any));
        if (!text.starts_with("GET " + path + " HTTP/1.1\r\n")) {
            std::abort();
        }
    }
    return 0;
}
