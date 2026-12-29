// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/host_image.hpp"

#include <array>
#include <fstream>
#include <optional>
#include <vector>

#include "hull/kvm_config.hpp"     // helm_guest_descriptor_suffix
#include "hull/measured_boot.hpp"  // sha256

namespace ak::hull {

namespace {

namespace fs = std::filesystem;

// Reads at most `limit` bytes; nullopt if the file is unreadable or longer.
auto read_bounded(const fs::path& p, std::uint64_t limit) -> std::optional<std::vector<std::byte>> {
    std::ifstream in{p, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    std::vector<std::byte> out;
    std::array<char, 64 * 1024> buf{};
    while (in) {
        in.read(buf.data(), buf.size());
        const auto n = static_cast<std::size_t>(in.gcount());
        if (out.size() + n > limit) {
            return std::nullopt;
        }
        const auto* first = reinterpret_cast<const std::byte*>(buf.data());
        out.insert(out.end(), first, first + n);
    }
    if (in.bad()) {
        return std::nullopt;
    }
    return out;
}

}  // namespace

auto to_string(HelmImageError e) noexcept -> const char* {
    switch (e) {
        case HelmImageError::unreadable:
            return "unreadable";
        case HelmImageError::undecodable:
            return "undecodable";
        case HelmImageError::wrong_kind:
            return "wrong_kind";
        case HelmImageError::unknown_key:
            return "unknown_key";
        case HelmImageError::bad_signature:
            return "bad_signature";
        case HelmImageError::wrong_size:
            return "wrong_size";
        case HelmImageError::wrong_digest:
            return "wrong_digest";
        case HelmImageError::wrong_service:
            return "wrong_service";
    }
    return "unknown";
}

auto match_host_image(proto::HostImageKind kind, std::span<const std::byte> descriptor,
                      std::span<const std::byte> image)
    -> std::expected<proto::HostImage, HelmImageError> {
    const auto d = proto::decode_host_image(descriptor);
    if (!d) {
        return std::unexpected(HelmImageError::undecodable);
    }
    if (d->kind != kind) {
        return std::unexpected(HelmImageError::wrong_kind);
    }
    if (image.size() != d->size) {
        return std::unexpected(HelmImageError::wrong_size);
    }
    const auto digest = sha256(image);
    if (!digest || !std::ranges::equal(*digest, d->digest)) {
        return std::unexpected(HelmImageError::wrong_digest);
    }
    return *d;
}

auto match_helm_guest_image(std::span<const std::byte> descriptor, std::span<const std::byte> image)
    -> std::expected<proto::HostImage, HelmImageError> {
    return match_host_image(proto::HostImageKind::helm_guest, descriptor, image);
}

auto inspect_host_image(proto::HostImageKind kind, const fs::path& image)
    -> std::expected<proto::HostImage, HelmImageError> {
    auto descriptor_path = image;
    descriptor_path += helm_guest_descriptor_suffix;
    const auto descriptor = read_bounded(descriptor_path, proto::host_image_size);
    const auto bytes = read_bounded(image, proto::max_host_image_size);
    if (!descriptor || !bytes) {
        return std::unexpected(HelmImageError::unreadable);
    }
    return match_host_image(kind, *descriptor, *bytes);
}

auto inspect_helm_guest_image(const fs::path& image)
    -> std::expected<proto::HostImage, HelmImageError> {
    return inspect_host_image(proto::HostImageKind::helm_guest, image);
}

auto verify_host_image(proto::HostImageKind kind, std::span<const std::byte> descriptor,
                       std::span<const std::byte> image, const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError> {
    const auto d = proto::decode_host_image(descriptor);
    if (!d) {
        return std::unexpected(HelmImageError::undecodable);
    }
    if (d->kind != kind) {
        return std::unexpected(HelmImageError::wrong_kind);
    }
    if (auto ok = image_keys.verify(proto::host_image_signed_bytes(descriptor),
                                    Signature{d->signature}, d->key_id);
        !ok) {
        return std::unexpected(ok.error() == VerifyError::unknown_key
                                   ? HelmImageError::unknown_key
                                   : HelmImageError::bad_signature);
    }
    return match_host_image(kind, descriptor, image);
}

auto verify_helm_guest_image(std::span<const std::byte> descriptor,
                             std::span<const std::byte> image, const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError> {
    return verify_host_image(proto::HostImageKind::helm_guest, descriptor, image, image_keys);
}

auto load_host_image(proto::HostImageKind kind, const fs::path& image,
                     const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError> {
    auto descriptor_path = image;
    descriptor_path += helm_guest_descriptor_suffix;
    const auto descriptor = read_bounded(descriptor_path, proto::host_image_size);
    const auto bytes = read_bounded(image, proto::max_host_image_size);
    if (!descriptor || !bytes) {
        return std::unexpected(HelmImageError::unreadable);
    }
    return verify_host_image(kind, *descriptor, *bytes, image_keys);
}

auto load_helm_guest_image(const fs::path& image, const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError> {
    return load_host_image(proto::HostImageKind::helm_guest, image, image_keys);
}

}  // namespace ak::hull
