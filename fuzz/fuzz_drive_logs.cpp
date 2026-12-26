// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the decoders of NVMe drive admin data (oar/blk/drive_health.hpp)
// with whatever a drive's firmware could return: no input crashes or
// reads out of bounds, identity strings hold only printable ASCII with
// no trailing space, and a decoded sanitize state is one the spec names.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>

#include "oar/blk/drive_health.hpp"

namespace {

namespace blk = ak::oar::blk;

auto check_ascii(const std::string& s) -> void {
    for (const char c : s) {
        if (c < ' ' || c > '~') {
            std::abort();
        }
    }
    if (!s.empty() && s.back() == ' ') {
        std::abort();
    }
}

}  // namespace

extern "C" auto LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) -> int {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};

    if (auto log = blk::decode_smart_log(bytes); log && size < blk::nvme_log_page_bytes) {
        std::abort();
    }
    if (auto s = blk::decode_sanitize_status(bytes); s) {
        if (size < blk::nvme_log_page_bytes ||
            static_cast<unsigned>(s->state) >
                static_cast<unsigned>(blk::SanitizeState::succeeded_no_deallocate)) {
            std::abort();
        }
    }
    if (auto id = blk::decode_controller_identity(bytes); id) {
        if (size < blk::nvme_identify_bytes) {
            std::abort();
        }
        check_ascii(id->serial);
        check_ascii(id->model);
        check_ascii(id->firmware);
        static_cast<void>(blk::sanitize_plan(id->sanitize));
    }
    return 0;
}
