// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the parsers helm's card_status reads the card's files with
// (.kiro/specs/bluefield2-control-card/ task 8). The first byte picks
// the parser. A role status that parses re-encodes to the same text;
// loads stay within per mille.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

#include "helm/card_status.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const std::string_view text{reinterpret_cast<const char*>(data + 1), size - 1};
    switch (data[0] % 5) {
        case 0: {
            const auto roles = ak::helm::parse_init_status(text);
            if (roles && ak::helm::encode_init_status(*roles) != text) {
                std::abort();
            }
            break;
        }
        case 1: {
            const auto half = text.size() / 2;
            const auto a = ak::helm::parse_proc_stat(text.substr(0, half));
            const auto b = ak::helm::parse_proc_stat(text.substr(half));
            if (a && b) {
                for (const auto l : ak::helm::core_loads(*a, *b)) {
                    if (l > ak::proto::max_core_load) {
                        std::abort();
                    }
                }
            }
            break;
        }
        case 2:
            (void)ak::helm::parse_emmc_life(text);
            (void)ak::helm::parse_emmc_pre_eol(text);
            break;
        case 3:
            (void)ak::helm::parse_millidegrees(text);
            break;
        default:
            (void)ak::helm::parse_uptime(text);
            break;
    }
    return 0;
}
