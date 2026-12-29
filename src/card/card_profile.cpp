// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "card/card_profile.hpp"

#include <algorithm>
#include <string_view>

#include "card/init_config.hpp"
#include "proto/model_profile.hpp"

namespace ak::card {

auto read_card_profile(std::span<const std::byte> content,
                       const hull::SignatureVerifier* image_keys)
    -> std::expected<std::optional<hull::CheckedProfile>, std::string> {
    if (std::ranges::all_of(content, [](std::byte b) { return b == std::byte{0}; })) {
        return std::nullopt;
    }
    const auto size = proto::model_profile_size(content);
    if (size == 0 || size > content.size()) {
        return std::unexpected(std::string{"ak-provisioning does not start with a model profile"});
    }
    if (image_keys == nullptr) {
        return std::unexpected(
            std::string{"ak-provisioning holds a model profile, but no image keys are compiled in "
                        "(AK_HELM_IMAGE_KEYS) to check it with"});
    }
    auto checked = hull::verify_model_profile(content.first(size), *image_keys, std::nullopt);
    if (!checked) {
        return std::unexpected(std::string{"model profile: "} + hull::to_string(checked.error()));
    }
    return std::optional{std::move(*checked)};
}

auto apply_card_profile(std::string_view image_text, const hull::CheckedProfile& profile)
    -> std::expected<std::string, std::string> {
    const auto& section = profile.profile.card;
    auto merged = with_card_section(image_text, section);
    if (!merged) {
        return std::unexpected("model profile " + profile.profile.model + ": card section line " +
                               std::to_string(merged.error().line) + ": " +
                               std::string{to_string(merged.error().error)});
    }
    return std::move(*merged);
}

auto check_profile_to_install(std::span<const std::byte> record, std::uint64_t partition_bytes)
    -> std::expected<void, std::string> {
    const auto size = proto::model_profile_size(record);
    if (size == 0 || size != record.size()) {
        return std::unexpected(std::string{"not one whole model profile"});
    }
    if (record.size() > partition_bytes) {
        return std::unexpected(std::string{"larger than ak-provisioning"});
    }
    const auto p = proto::decode_model_profile(record);
    if (!p) {
        return std::unexpected(std::string{"model profile: "} + proto::to_string(p.error()));
    }
    if (auto ok = check_card_section(p->card); !ok) {
        return std::unexpected("card section line " + std::to_string(ok.error().line) + ": " +
                               std::string{to_string(ok.error().error)});
    }
    return {};
}

}  // namespace ak::card
