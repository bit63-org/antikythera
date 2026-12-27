// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes harbor's card agent command line (harbor/card_agent.hpp), which
// anyone who reaches the agent's port writes. None may crash, and an
// accepted command names a valid service and a signal it knows.

#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>
#include <variant>

#include "harbor/card_agent.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view line{reinterpret_cast<const char*>(data), size};
    const auto command = ak::harbor::parse_agent_command(line);
    if (!command) {
        return 0;
    }
    if (const auto* k = std::get_if<ak::harbor::AgentKill>(&*command)) {
        if (k->service.empty() || k->service.size() > 32 ||
            (k->signal != SIGTERM && k->signal != SIGKILL && k->signal != SIGSEGV &&
             k->signal != SIGABRT)) {
            std::abort();
        }
    } else if (const auto* h = std::get_if<ak::harbor::AgentHog>(&*command)) {
        if (h->service.empty() || h->service.size() > 32) {
            std::abort();
        }
    }
    return 0;
}
