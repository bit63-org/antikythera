// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Model profiles on hull's side (.kiro/specs/host-model-profiles/
// Requirements 2 and 3, task 2): hull-init checks the profile the
// measured Provisioning frame names with the image keys compiled into
// the image (helm/image_keys.hpp, AK_HELM_IMAGE_KEYS) before it parses a
// line of it. The check itself is helm/model_profile.hpp's, shared with
// helm.
//
// Images built with AK_BAKED_HOST_CONFIG may still carry
// /etc/hull/hull.conf (harbor and development, Requirement 1.3); hull
// uses it only when the build allows it, and then refuses a frame that
// names a profile, so a host never has two allow-lists to choose from.

#include <cstddef>
#include <expected>
#include <optional>
#include <span>

#include "helm/model_profile.hpp"
#include "hull/signature_verifier.hpp"
#include "proto/standing_set.hpp"

namespace ak::hull {

// Whether this build may read a hull.conf baked into its image
// (CMake option AK_BAKED_HOST_CONFIG).
[[nodiscard]] constexpr auto baked_host_config_allowed() noexcept -> bool {
#if defined(AK_BAKED_HOST_CONFIG) && AK_BAKED_HOST_CONFIG
    return true;
#else
    return false;
#endif
}

using helm::build_model_profile;
using helm::CheckedProfile;
using helm::model_profile_digest;
using helm::ProfileError;
using helm::ProfileSections;
using helm::ProvisioningContent;
using helm::split_provisioning_content;
using helm::to_string;

// helm::verify_model_profile with `image_keys`.
[[nodiscard]] auto verify_model_profile(std::span<const std::byte> record,
                                        const SignatureVerifier& image_keys,
                                        const std::optional<proto::ImageDigest>& expected)
    -> std::expected<CheckedProfile, ProfileError>;

}  // namespace ak::hull
