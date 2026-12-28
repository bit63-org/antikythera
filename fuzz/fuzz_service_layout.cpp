// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the service VM layout of a provisioning frame
// (hull/service_vm_config.hpp, hull-host-agent task 12): no input crashes,
// an accepted layout keeps the rules parse_service_layout() promises, and
// formatting it gives text that parses back to the same layout.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <set>
#include <string>
#include <string_view>

#include "hull/service_vm_config.hpp"

extern "C" auto LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) -> int {
    const std::string_view text{reinterpret_cast<const char*>(data), size};
    const auto layout = ak::hull::parse_service_layout(text);
    if (!layout) {
        return 0;
    }
    if (layout->vms.size() > ak::proto::max_service_vms || (layout->mixed && layout->empty())) {
        std::abort();
    }
    std::set<std::string> drives;
    std::set<ak::hull::CpuId> cpus;
    for (const auto& vm : layout->vms) {
        if (vm.drives.empty() || vm.cpus.empty() ||
            vm.memory_mib < ak::hull::service_layout_limits::min_memory_mib) {
            std::abort();
        }
        for (const auto& d : vm.drives) {
            if (!drives.insert(d).second) {
                std::abort();
            }
        }
        for (const auto c : vm.cpus) {
            if (!cpus.insert(c).second) {
                std::abort();
            }
        }
    }
    const auto again = ak::hull::parse_service_layout(ak::hull::format_service_layout(*layout));
    if (!again || *again != *layout) {
        std::abort();
    }
    return 0;
}
