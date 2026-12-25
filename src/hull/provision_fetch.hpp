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
    std::uint32_t ignored{0};  // frames of other kinds, or that do not decode
};

[[nodiscard]] auto fetch_provisioning(
    helm::FrameLink& link, std::chrono::milliseconds timeout,
    std::chrono::milliseconds resend = std::chrono::milliseconds{200},
    ProvisionFetchStats* stats = nullptr) -> std::expected<std::vector<std::byte>, std::string>;

}  // namespace ak::hull
