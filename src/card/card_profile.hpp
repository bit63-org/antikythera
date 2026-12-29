// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The card's own model profile (.kiro/specs/host-model-profiles/
// Requirement 6.1, design "Card"; task 8). One card image runs on every
// card model; what differs between them (which MAC gets which interface
// name, the out-of-band address, which roles a part runs) is the card
// section of a model profile, which the factory installer writes into the
// card's `ak-provisioning` partition and ak-card-init reads before
// anything starts.
//
// The partition holds the profile alone (the card has no Provisioning
// frame: its helm is what renders frames), from byte 0, then zeros. A
// partition of only zeros, or none at all, is a card without a profile:
// init runs the image's init.conf as it is, as a card installed before
// profiles did.
//
// A profile is checked with the image keys compiled into the image
// (AK_HELM_IMAGE_KEYS) before a line of it is read: its signature and
// each section's digest. Nothing names which profile to expect, so a
// card can be given any profile the image key signed; the digest init
// keeps in /run/ak-card/model-profile is what tells the controller which
// one it runs.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "hull/model_profile.hpp"
#include "hull/signature_verifier.hpp"

namespace ak::card {

// What ak-card-init reads of the partition, at most.
inline constexpr std::size_t card_profile_read_size = proto::max_model_profile_size;

// nullopt when `content` (the partition's first bytes) holds no profile;
// the checked profile, or why it is refused. `image_keys` null means the
// image has none compiled in, which refuses any profile.
[[nodiscard]] auto read_card_profile(std::span<const std::byte> content,
                                     const hull::SignatureVerifier* image_keys)
    -> std::expected<std::optional<hull::CheckedProfile>, std::string>;

// The image's init.conf text with a checked profile's card section
// applied (card/init_config.hpp with_card_section), or why not.
[[nodiscard]] auto apply_card_profile(std::string_view image_text,
                                      const hull::CheckedProfile& profile)
    -> std::expected<std::string, std::string>;

// The installer's check of the profile it is given to write: one whole
// record that decodes, at most `partition_bytes`, whose card section
// ak-card-init will take. The signature is ak-card-init's to check, with
// the keys the image it boots was built with.
[[nodiscard]] auto check_profile_to_install(std::span<const std::byte> record,
                                            std::uint64_t partition_bytes)
    -> std::expected<void, std::string>;

}  // namespace ak::card
