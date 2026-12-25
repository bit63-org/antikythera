// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes the host TPM proxy's parsers (.kiro/specs/helm-kvm-guests/ task
// 6): the TPM command filter, which reads what a guest sends, and the
// swtpm control-channel parser, which reads what a VMM sends. Neither may
// read past its input; a command the filter passes must parse, and a
// command it never knows the handles of must not pass.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "hull/tpm_filter.hpp"
#include "hull/tpm_proxy.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    constexpr ak::hull::TpmPolicy policy{.nv_first = 0x01C1'0000, .nv_last = 0x01C1'00FF};

    const auto checked = ak::hull::check_tpm_command(bytes, policy);
    if (checked) {
        const auto parsed = ak::hull::parse_tpm_command(bytes);
        if (!parsed || parsed->code != checked->code || bytes.size() < ak::hull::tpm_header_bytes ||
            !ak::hull::tpm_command_allowed(checked->code)) {
            std::abort();
        }
    } else {
        const auto r = ak::hull::tpm_refusal_response(checked.error());
        if (r.size() != ak::hull::tpm_header_bytes) {
            std::abort();
        }
    }

    const auto ctrl = ak::hull::parse_tpm_ctrl(bytes);
    if (ctrl && (ctrl->size > bytes.size() || ctrl->size < 4U)) {
        std::abort();
    }
    return 0;
}
