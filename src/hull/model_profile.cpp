// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/model_profile.hpp"

namespace ak::hull {

auto verify_model_profile(std::span<const std::byte> record, const SignatureVerifier& image_keys,
                          const std::optional<proto::ImageDigest>& expected)
    -> std::expected<CheckedProfile, ProfileError> {
    return helm::verify_model_profile(
        record,
        [&image_keys](std::span<const std::byte> message,
                      std::span<const std::byte, proto::ed25519_signature_size> signature,
                      proto::KeyId key_id) -> std::expected<void, ProfileError> {
            auto ok = image_keys.verify(message, signature, key_id);
            if (ok) {
                return {};
            }
            switch (ok.error()) {
                case VerifyError::unknown_key:
                    return std::unexpected(ProfileError::unknown_key);
                case VerifyError::crypto_failure:
                    return std::unexpected(ProfileError::crypto_failure);
                default:
                    return std::unexpected(ProfileError::bad_signature);
            }
        },
        expected);
}

}  // namespace ak::hull
