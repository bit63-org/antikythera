// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/model_profile.hpp"

#include <algorithm>
#include <memory>
#include <span>
#include <utility>

#include <openssl/evp.h>

#include "common/wire.hpp"
#include "helm/power_on.hpp"
#include "proto/provisioning.hpp"

namespace ak::helm {

auto to_string(ProfileError e) noexcept -> const char* {
    switch (e) {
        case ProfileError::wrong_profile:
            return "the model profile is not the one the provisioning frame names";
        case ProfileError::bad_record:
            return "the model profile does not decode";
        case ProfileError::unknown_key:
            return "the model profile is signed by a key this image does not know";
        case ProfileError::bad_signature:
            return "the model profile's signature does not verify";
        case ProfileError::section_digest:
            return "a model profile section does not match its digest";
        case ProfileError::crypto_failure:
            return "SHA-256 or Ed25519 failed";
    }
    return "unknown";
}

namespace {

auto sha256(std::span<const std::byte> data) -> std::optional<proto::ImageDigest> {
    proto::ImageDigest out{};
    unsigned len = 0;
    if (EVP_Digest(data.data(), data.size(), reinterpret_cast<unsigned char*>(out.data()), &len,
                   EVP_sha256(), nullptr) != 1 ||
        len != out.size()) {
        return std::nullopt;
    }
    return out;
}

auto text_digest(const std::string& text) -> std::optional<proto::ImageDigest> {
    if (text.empty()) {
        return proto::ImageDigest{};
    }
    return sha256(std::as_bytes(std::span{text}));
}

}  // namespace

auto build_model_profile(const ProfileSections& s)
    -> std::expected<std::vector<std::byte>, proto::DecodeError> {
    proto::ModelProfile p{.key_id = s.key_id,
                          .release = s.release,
                          .model = s.model,
                          .hull = s.hull,
                          .helm = s.helm,
                          .card = s.card};
    const auto hull = text_digest(s.hull);
    const auto helm = text_digest(s.helm);
    const auto card = text_digest(s.card);
    if (!hull || !helm || !card) {
        // Only OpenSSL failing gets here; the codec's own check then
        // refuses the all-zero hull digest.
        return std::unexpected(proto::DecodeError::bad_model_profile);
    }
    p.hull_sha256 = *hull;
    p.helm_sha256 = *helm;
    p.card_sha256 = *card;
    return proto::encode_model_profile(p);
}

auto model_profile_digest(std::span<const std::byte> record) -> std::optional<proto::ImageDigest> {
    return sha256(record);
}

auto verify_model_profile(std::span<const std::byte> record,
                          const ProfileSignatureCheck& check_signature,
                          const std::optional<proto::ImageDigest>& expected)
    -> std::expected<CheckedProfile, ProfileError> {
    const auto digest = model_profile_digest(record);
    if (!digest) {
        return std::unexpected(ProfileError::crypto_failure);
    }
    if (expected && *expected != *digest) {
        return std::unexpected(ProfileError::wrong_profile);
    }
    auto p = proto::decode_model_profile(record);
    if (!p) {
        return std::unexpected(ProfileError::bad_record);
    }
    if (auto ok = check_signature(
            proto::model_profile_signed_bytes(record),
            std::span<const std::byte, proto::ed25519_signature_size>{p->signature}, p->key_id);
        !ok) {
        return std::unexpected(ok.error());
    }
    const auto hull = text_digest(p->hull);
    const auto helm = text_digest(p->helm);
    const auto card = text_digest(p->card);
    if (!hull || !helm || !card) {
        return std::unexpected(ProfileError::crypto_failure);
    }
    if (*hull != p->hull_sha256 || *helm != p->helm_sha256 || *card != p->card_sha256) {
        return std::unexpected(ProfileError::section_digest);
    }
    return CheckedProfile{.profile = std::move(*p), .digest = *digest};
}

auto verify_model_profile(std::span<const std::byte> record, const RecordVerifier& image_keys,
                          const std::optional<proto::ImageDigest>& expected)
    -> std::expected<CheckedProfile, ProfileError> {
    return verify_model_profile(
        record,
        [&image_keys](std::span<const std::byte> message,
                      std::span<const std::byte, proto::ed25519_signature_size> signature,
                      proto::KeyId key_id) -> std::expected<void, ProfileError> {
            if (!image_keys.verify(message, signature, key_id)) {
                return std::unexpected(ProfileError::bad_signature);
            }
            return {};
        },
        expected);
}

auto split_provisioning_content(std::span<const std::byte> content)
    -> std::optional<ProvisioningContent> {
    if (content.size() < proto::provisioning_size) {
        return std::nullopt;
    }
    // provisioning_frame_size() needs the longest fixed head to read a
    // layout's length; give it as much as there is.
    const auto frame_size = proto::provisioning_frame_size(
        content.first(std::min(content.size(), proto::provisioning_profile_size)));
    if (content.size() < frame_size) {
        return std::nullopt;
    }
    ProvisioningContent out{.frame = content.first(frame_size), .profile = {}};
    wire::Reader r{content.subspan(proto::provisioning_version_offset)};
    if (r.le16().value_or(0) != proto::provisioning_profile_version) {
        return out;
    }
    const auto rest = content.subspan(frame_size);
    const auto size = proto::model_profile_size(rest);
    if (size == 0 || rest.size() < size) {
        return std::nullopt;
    }
    out.profile = rest.first(size);
    return out;
}

}  // namespace ak::helm
