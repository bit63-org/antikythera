// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes ak-card-init's configuration parser (.kiro/specs/bluefield2-
// control-card/ task 5): it must never crash, every accepted program must
// name a declared cgroup and an absolute path, and the limits it accepts
// must hold. The same text as a model profile's card section
// (host-model-profiles task 8): accepted, it applies to an image's text,
// and the result has exactly the image's cgroups and programs.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

#include "card/init_config.hpp"

namespace {

constexpr std::string_view image_text =
    "cgroup system cpus=0\nservice helm system /usr/bin/ak-helm\nroles data helm\n";

auto check_section(std::string_view text) -> void {
    if (!ak::card::check_card_section(text)) {
        return;
    }
    const auto merged = ak::card::with_card_section(image_text, text);
    if (!merged || !merged->ends_with(text)) {
        std::abort();
    }
    if (const auto c = ak::card::parse_init_config(*merged);
        c && (c->cgroups.size() != 1 || c->programs.size() != 1)) {
        std::abort();
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view text{reinterpret_cast<const char*>(data), size};
    check_section(text);
    const auto config = ak::card::parse_init_config(text);
    if (!config) {
        return 0;
    }
    if (config->cgroups.size() > ak::card::max_init_cgroups ||
        config->programs.size() > ak::card::max_init_programs) {
        std::abort();
    }
    std::size_t consoles = 0;
    for (const auto& p : config->programs) {
        const bool known = std::ranges::any_of(
            config->cgroups, [&](const ak::card::CgroupBudget& c) { return c.name == p.cgroup; });
        if (!known || p.argv.empty() || p.argv.front().empty() || p.argv.front().front() != '/') {
            std::abort();
        }
        consoles += p.kind == ak::card::RunKind::console ? 1U : 0U;
    }
    if (consoles > 1) {
        std::abort();
    }
    return 0;
}
