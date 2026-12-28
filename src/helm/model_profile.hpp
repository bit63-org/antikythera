// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Building and checking model profiles (.kiro/specs/host-model-profiles/
// Requirements 2, 3 and 5; tasks 2 and 5), shared by helm, which checks a
// profile before it writes it beside the frame, and hull-init, which
// checks it again before it reads a line of it (hull/model_profile.hpp).
//
// proto/model_profile.hpp is the record's codec; this is the part that
// needs hashing and signatures. A check runs in the order that lets each
// step trust its input:
//
//   1. the whole record's SHA-256 is the one expected (hull: the one the
//      measured Provisioning frame names; helm: the one the controller's
//      boot_image assignment names);
//   2. it decodes strictly (proto::decode_model_profile);
//   3. its header verifies under one of the image keys;
//   4. each section's SHA-256 and length are the header's.
//
// The signature check is passed in, so helm checks with its
// RecordVerifier and hull with its compiled SignatureVerifier.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "proto/model_profile.hpp"
#include "proto/standing_set.hpp"

namespace ak::helm {

class RecordVerifier;

enum class ProfileError : std::uint8_t {
    wrong_profile,   // the record's SHA-256 is not the one expected
    bad_record,      // the record does not decode
    unknown_key,     // no image key has the record's key ID
    bad_signature,   // the header's signature does not verify
    section_digest,  // a section's SHA-256 is not the header's
    crypto_failure,  // OpenSSL failed
};

[[nodiscard]] auto to_string(ProfileError e) noexcept -> const char*;

struct ProfileSections {
    std::string model;
    std::uint64_t release{0};
    proto::KeyId key_id{proto::no_key_id};
    std::string hull;
    std::string helm;  // empty = none
    std::string card;  // empty = none
};

// An unsigned record (zero signature) with every digest filled in, or the
// rule the sections break.
[[nodiscard]] auto build_model_profile(const ProfileSections& s)
    -> std::expected<std::vector<std::byte>, proto::DecodeError>;

// SHA-256 of a whole record, as the frame and the boot store name it.
[[nodiscard]] auto model_profile_digest(std::span<const std::byte> record)
    -> std::optional<proto::ImageDigest>;

struct CheckedProfile {
    proto::ModelProfile profile;
    proto::ImageDigest digest{};  // of the whole record
};

// Step 3's check: success, or unknown_key, bad_signature or crypto_failure.
using ProfileSignatureCheck = std::function<std::expected<void, ProfileError>(
    std::span<const std::byte> message,
    std::span<const std::byte, proto::ed25519_signature_size> signature, proto::KeyId key_id)>;

// Steps 1-4 above. With `expected` unset step 1 is skipped (a tool that
// checks a profile before anything names it).
[[nodiscard]] auto verify_model_profile(std::span<const std::byte> record,
                                        const ProfileSignatureCheck& check_signature,
                                        const std::optional<proto::ImageDigest>& expected)
    -> std::expected<CheckedProfile, ProfileError>;
// As above with helm's image keys (a refusal is bad_signature: a
// RecordVerifier does not say why).
[[nodiscard]] auto verify_model_profile(std::span<const std::byte> record,
                                        const RecordVerifier& image_keys,
                                        const std::optional<proto::ImageDigest>& expected)
    -> std::expected<CheckedProfile, ProfileError>;

// Splits the content of the ak-provisioning partition (or of the chunked
// answer that carries it on an HTTP Boot) into its frame and, for a
// version 4 frame, the profile that follows it (design "Partition
// layout"). `content` may run on past both (a partition is larger than
// what it holds); nullopt when it ends before them, or a version 4
// frame's profile has no valid header. The frame is not decoded here.
struct ProvisioningContent {
    std::span<const std::byte> frame;
    std::span<const std::byte> profile;  // empty unless the frame is version 4
};
[[nodiscard]] auto split_provisioning_content(std::span<const std::byte> content)
    -> std::optional<ProvisioningContent>;

}  // namespace ak::helm
