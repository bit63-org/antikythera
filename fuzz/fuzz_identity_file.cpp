// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes parse_identity_file(): it must never crash, and every file it
// accepts must have a server ID and survive a round trip through
// format_identity_file().

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

#include "common/identity_file.hpp"

extern "C" auto LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) -> int {
    const std::string_view text{reinterpret_cast<const char*>(data), size};
    const auto id = ak::parse_identity_file(text);
    if (!id) {
        return 0;
    }
    if (id->server_id == 0 || ak::parse_identity_file(ak::format_identity_file(*id)) != id) {
        std::abort();
    }
    return 0;
}
