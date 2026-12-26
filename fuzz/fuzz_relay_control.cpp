// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the storage VM relay's control frames (.kiro/specs/storage-vm-nvme/
// Requirement 12.1): the first byte is the number of fds that came with
// the packet, the rest the packet. An accepted frame re-encodes to the
// same bytes and carries exactly the fds its type takes.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "hull/storage_relay/control.hpp"

namespace sr = ak::hull::storage_relay;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }
    const std::span all{reinterpret_cast<const std::byte*>(data), size};
    const auto fds = std::to_integer<std::size_t>(all[0]) % (sr::max_control_fds + 2);
    const auto packet = all.subspan(1);
    auto frame = sr::decode_control(packet, fds);
    if (!frame) {
        return 0;
    }
    if (fds != sr::control_fd_count(frame->type) ||
        !std::ranges::equal(sr::encode_control(*frame), packet)) {
        std::abort();
    }
    return 0;
}
