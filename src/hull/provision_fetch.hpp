// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// hull-init asking helm for the provisioning frame over the mailbox link
// (.kiro/specs/dpu-profiles/ Requirement 4; Clark's choice 2026-12-25 of
// the carriers in the #217 note). An HTTP-booted host has no boot
// function to read the frame from, since UEFI HTTP Boot fetches only the
// UKI, so before it knows the boot epoch hull-init sends provision_request
// frames (helm/mailbox_frame.hpp) on the link the agent will use, and
// takes the first non-empty provision answer to any of them. The caller
// measures it into PCR 15 before decoding (measured_boot.hpp).
//
// Each request carries its own number from 1, resent every `resend` until
// `timeout`. An empty answer (helm has not chosen this boot's image yet)
// is waited out like no answer.
//
// What comes back is the content of a boot function's ak-provisioning
// partition: the frame and, after a version 4 frame, the model profile
// it names (.kiro/specs/host-model-profiles/ task 7), in chunks when it
// is longer than one answer (mailbox_frame.hpp ProvisionAssembly). hull
// asks for each chunk in turn, the next as soon as one arrives, so a
// transfer costs one round trip per 64 bytes; `timeout` covers all of
// it. The caller splits it (helm/model_profile.hpp
// split_provisioning_content) and measures only the frame.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#include "helm/frame_link.hpp"

namespace ak::hull {

struct ProvisionFetchStats {
    std::uint32_t requests{0};
    std::uint32_t empty_answers{0};
    std::uint32_t ignored{0};   // frames of other kinds, that do not decode, or not the chunk asked
    std::uint32_t chunks{0};    // chunks taken
    std::uint32_t restarts{0};  // transfers begun again (helm's content changed)
    std::uint32_t unprovisioned{0};  // answers saying helm has no server ID yet
};

[[nodiscard]] auto fetch_provisioning(
    helm::FrameLink& link, std::chrono::milliseconds timeout,
    std::chrono::milliseconds resend = std::chrono::milliseconds{200},
    ProvisionFetchStats* stats = nullptr) -> std::expected<std::vector<std::byte>, std::string>;

}  // namespace ak::hull
