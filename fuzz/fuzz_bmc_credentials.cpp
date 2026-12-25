// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the sealed BMC credentials record, the operator's credentials
// file and ipmitool's power status line (.kiro/specs/dpu-profiles/
// Requirement 3.3). A record that decodes must encode back to the same
// bytes; credentials the file gives must encode.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

#include "helm/host_power.hpp"

namespace helm = ak::helm;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const auto raw = std::as_bytes(std::span{data, size});
    if (const auto c = helm::decode_bmc_credentials(raw); c) {
        const auto again = helm::encode_bmc_credentials(*c);
        if (!again || !std::ranges::equal(*again, raw)) {
            std::abort();
        }
    }
    const std::string_view text{reinterpret_cast<const char*>(data), size};
    if (const auto f = helm::parse_bmc_credentials_file(text); f) {
        if (!helm::encode_bmc_credentials(*f)) {
            std::abort();
        }
    }
    static_cast<void>(helm::parse_ipmi_power_status(text));
    return 0;
}
