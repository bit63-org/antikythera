// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/image_sign.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "card/init_config.hpp"
#include "helm/helm_config.hpp"
#include "common/wire.hpp"
#include "hull/host_image.hpp"
#include "hull/host_setup.hpp"
#include "hull/model_profile.hpp"
#include "objstore/host_image_pack.hpp"
#include "objstore/image_manifest.hpp"

#if AK_HAS_ZSTD
#include <zstd.h>
#endif

namespace ak::hull::image_sign {

namespace {

// newc header: "070701" and thirteen 8-digit hex fields.
constexpr std::string_view newc_magic = "070701";
constexpr std::size_t newc_field_digits = 8;
constexpr std::size_t newc_fields = 13;
constexpr std::size_t newc_header_size = newc_magic.size() + (newc_field_digits * newc_fields);
constexpr std::size_t field_mode = 1;
constexpr std::size_t field_filesize = 6;
constexpr std::size_t field_namesize = 11;
constexpr std::uint32_t mode_type_mask = 0170000;
constexpr std::uint32_t mode_regular = 0100000;
constexpr std::size_t newc_align = 4;
constexpr unsigned hex_letter_offset = 10;
constexpr unsigned hex_digit_bits = 4;

auto as_bytes(std::string_view s) -> std::span<const std::byte> {
    return std::as_bytes(std::span{s.data(), s.size()});
}

auto hex_digit(std::byte b) -> std::optional<std::uint32_t> {
    const auto c = std::to_integer<char>(b);
    if (c >= '0' && c <= '9') {
        return static_cast<std::uint32_t>(c - '0');
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<std::uint32_t>(c - 'A') + hex_letter_offset;
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<std::uint32_t>(c - 'a') + hex_letter_offset;
    }
    return std::nullopt;
}

auto newc_field(std::span<const std::byte> digits) -> std::optional<std::uint32_t> {
    std::uint32_t v = 0;
    for (const auto b : digits) {
        const auto d = hex_digit(b);
        if (!d) {
            return std::nullopt;
        }
        v = (v << hex_digit_bits) | *d;
    }
    return v;
}

constexpr auto align_up(std::size_t n) noexcept -> std::size_t {
    return (n + newc_align - 1) & ~(newc_align - 1);
}

// The marker's entry whose name starts at `name_at` in `image`: its
// header is the newc_header_size bytes before. The entry must be a
// regular file named exactly service_marker_name, and its text one known
// service name, with or without one trailing newline.
auto read_marker(std::span<const std::byte> image, std::size_t name_at)
    -> std::expected<proto::ServiceKind, SignError> {
    const auto bad = std::unexpected(SignError::bad_service_marker);
    if (name_at < newc_header_size) {
        return bad;
    }
    const auto entry_at = name_at - newc_header_size;
    wire::Reader r{image.subspan(entry_at)};
    const auto magic = r.bytes(newc_magic.size());
    if (!magic || !std::ranges::equal(*magic, as_bytes(newc_magic))) {
        return bad;
    }
    std::array<std::uint32_t, newc_fields> fields{};
    for (auto& f : fields) {
        const auto digits = r.bytes(newc_field_digits);
        if (!digits) {
            return bad;
        }
        const auto v = newc_field(*digits);
        if (!v) {
            return bad;
        }
        f = *v;
    }
    // The name and its NUL; the data starts 4-aligned within the archive,
    // which begins 4-aligned within the image only by accident, so align
    // relative to the entry.
    if (fields[field_namesize] != service_marker_name.size() + 1 ||
        (fields[field_mode] & mode_type_mask) != mode_regular || fields[field_filesize] == 0 ||
        fields[field_filesize] > max_service_marker_size) {
        return bad;
    }
    const auto name = r.bytes(service_marker_name.size() + 1);
    if (!name ||
        !std::ranges::equal(name->first(service_marker_name.size()),
                            as_bytes(service_marker_name)) ||
        name->back() != std::byte{0}) {
        return bad;
    }
    const auto data_at = align_up(newc_header_size + service_marker_name.size() + 1);
    if (!r.skip(data_at - r.position())) {
        return bad;
    }
    const auto data = r.bytes(fields[field_filesize]);
    if (!data) {
        return bad;
    }
    std::string_view text{reinterpret_cast<const char*>(data->data()), data->size()};
    if (text.ends_with('\n')) {
        text.remove_suffix(1);
    }
    const auto service = proto::parse_service_kind(text);
    if (!service) {
        return bad;
    }
    return *service;
}

// Every marker entry in `bytes`, merged into `found`. The name and its
// NUL is how a newc archive stores it; the same bytes not preceded by a
// newc header (a string in a program) are not an entry, and are skipped.
auto scan_entries(std::span<const std::byte> bytes, std::optional<proto::ServiceKind>& found)
    -> std::expected<void, SignError> {
    std::array<std::byte, service_marker_name.size() + 1> needle{};
    std::ranges::copy(as_bytes(service_marker_name), needle.begin());
    auto rest = bytes;
    while (true) {
        const auto hit = std::ranges::search(rest, needle);
        if (hit.empty()) {
            return {};
        }
        const auto at = static_cast<std::size_t>(&*hit.begin() - bytes.data());
        if (at >= newc_header_size &&
            std::ranges::equal(bytes.subspan(at - newc_header_size, newc_magic.size()),
                               as_bytes(newc_magic))) {
            const auto service = read_marker(bytes, at);
            if (!service) {
                return std::unexpected(service.error());
            }
            if (found && *found != *service) {
                return std::unexpected(SignError::conflicting_markers);
            }
            found = *service;
        }
        rest = bytes.subspan(at + 1);
    }
}

// A zstd frame's magic number, 0xFD2FB528 little-endian (RFC 8878 3.1.1).
constexpr std::array<std::byte, 4> zstd_magic{std::byte{0x28}, std::byte{0xB5}, std::byte{0x2F},
                                              std::byte{0xFD}};

#if AK_HAS_ZSTD
struct DctxFree {
    void operator()(ZSTD_DCtx* d) const noexcept { ZSTD_freeDCtx(d); }
};

// The zstd frame at the start of `from`, inflated, when it is a newc
// archive; nullopt when it is not a frame (a stray magic number), is cut
// short, or does not start with a newc header, which the first block
// shows. A newc frame that inflates past `max_out` is refused.
auto inflate_newc(std::span<const std::byte> from, std::size_t max_out)
    -> std::expected<std::optional<std::vector<std::byte>>, SignError> {
    const std::unique_ptr<ZSTD_DCtx, DctxFree> dctx{ZSTD_createDCtx()};
    if (!dctx) {
        return std::unexpected(SignError::root_too_large);
    }
    const auto step = ZSTD_DStreamOutSize();
    std::vector<std::byte> out;
    ZSTD_inBuffer in{.src = from.data(), .size = from.size(), .pos = 0};
    while (true) {
        const auto have = out.size();
        const auto room = std::min(step, max_out - std::min(max_out, have));
        if (room == 0) {
            return std::unexpected(SignError::root_too_large);
        }
        out.resize(have + room);
        ZSTD_outBuffer o{.dst = out.data() + have, .size = room, .pos = 0};
        const auto consumed_before = in.pos;
        const auto left = ZSTD_decompressStream(dctx.get(), &o, &in);
        if (ZSTD_isError(left) != 0U) {
            return std::nullopt;
        }
        out.resize(have + o.pos);
        if (out.size() >= newc_magic.size() &&
            !std::ranges::equal(std::span{out}.first(newc_magic.size()), as_bytes(newc_magic))) {
            return std::nullopt;
        }
        if (left == 0) {
            break;
        }
        // No progress with room to write: the frame ends past the image.
        if (o.pos == 0 && in.pos == consumed_before) {
            return std::nullopt;
        }
    }
    if (out.size() < newc_magic.size()) {
        return std::nullopt;
    }
    return out;
}
#endif

auto from_image_error(HelmImageError e) noexcept -> SignError {
    switch (e) {
        case HelmImageError::unknown_key:
            return SignError::unknown_key;
        case HelmImageError::bad_signature:
            return SignError::bad_signature;
        case HelmImageError::wrong_size:
            return SignError::wrong_size;
        case HelmImageError::wrong_digest:
            return SignError::wrong_digest;
        case HelmImageError::wrong_service:
            return SignError::wrong_service;
        case HelmImageError::unreadable:
        case HelmImageError::undecodable:
        case HelmImageError::wrong_kind:
            break;
    }
    return SignError::bad_descriptor;
}

// Step 3: the manifest, as helm's chunked fetch checks it.
auto check_manifest(const proto::HostRelease& release, std::span<const std::byte> manifest,
                    std::span<const std::byte> data) -> std::expected<void, SignError> {
    const auto m = objstore::decode_named_manifest(manifest, release.manifest);
    if (!m || !objstore::fits_host_image(*m, data.size())) {
        return std::unexpected(SignError::bad_manifest);
    }
    for (std::uint32_t i = 0; i < m->chunk_count(); ++i) {
        const auto stored = objstore::host_chunk_stored(*m, data.size(), i);
        if (stored == 0) {
            continue;
        }
        const auto part = data.subspan(static_cast<std::size_t>(m->chunk_offset(i)),
                                       static_cast<std::size_t>(stored));
        if (!objstore::host_chunk_matches(*m, data.size(), i, part)) {
            return std::unexpected(SignError::chunk_mismatch);
        }
    }
    return {};
}

}  // namespace

auto to_string(SignError e) noexcept -> const char* {
    switch (e) {
        case SignError::bad_descriptor:
            return "the descriptor does not decode";
        case SignError::bad_release:
            return "the release does not decode";
        case SignError::already_signed:
            return "an unsigned record already carries a signature";
        case SignError::unknown_key:
            return "no image key has the record's key ID";
        case SignError::bad_signature:
            return "a signature does not verify under the image key";
        case SignError::wrong_size:
            return "the data is not the descriptor's size";
        case SignError::wrong_digest:
            return "the data is not the descriptor's SHA-256";
        case SignError::release_mismatch:
            return "the release names another image than the descriptor";
        case SignError::bad_manifest:
            return "the manifest is not the release's or does not fit the image";
        case SignError::chunk_mismatch:
            return "a chunk of the data does not match the manifest";
        case SignError::no_service_marker:
            return "a service VM image without /etc/kythira/service-vm";
        case SignError::bad_service_marker:
            return "a malformed /etc/kythira/service-vm entry";
        case SignError::conflicting_markers:
            return "two /etc/kythira/service-vm entries naming different services";
        case SignError::wrong_service:
            return "the image runs another service than its descriptor names";
        case SignError::root_too_large:
            return "the image's compressed root inflates past the limit";
        case SignError::no_zstd:
            return "the image's root is zstd-compressed and this build has no libzstd";
        case SignError::bad_profile:
            return "the model profile does not decode";
        case SignError::profile_digest:
            return "a model profile section does not match its digest";
        case SignError::bad_profile_section:
            return "a model profile section does not parse";
    }
    return "unknown error";
}

auto find_service_marker(std::span<const std::byte> image, std::size_t max_inflated)
    -> std::expected<std::optional<proto::ServiceKind>, SignError> {
    std::optional<proto::ServiceKind> found;
    if (auto plain = scan_entries(image, found); !plain) {
        return std::unexpected(plain.error());
    }
#if AK_HAS_ZSTD
    // Each zstd frame that inflates to a newc archive is a compressed
    // root (or part of one: the kernel accepts concatenated archives).
    auto rest = image;
    while (true) {
        const auto hit = std::ranges::search(rest, zstd_magic);
        if (hit.empty()) {
            break;
        }
        const auto at = static_cast<std::size_t>(&*hit.begin() - image.data());
        const auto root = inflate_newc(image.subspan(at), max_inflated);
        if (!root) {
            return std::unexpected(root.error());
        }
        if (*root) {
            if (auto inner = scan_entries(**root, found); !inner) {
                return std::unexpected(inner.error());
            }
        }
        rest = image.subspan(at + 1);
    }
#else
    // A zstd frame could be the root; without a decoder, refuse rather
    // than report no marker.
    (void)max_inflated;
    if (!found && !std::ranges::search(image, zstd_magic).empty()) {
        return std::unexpected(SignError::no_zstd);
    }
#endif
    return found;
}

auto place_signatures(
    std::span<const std::byte> descriptor_unsigned, std::span<const std::byte> release_unsigned,
    std::span<const std::byte, proto::ed25519_signature_size> descriptor_signature,
    std::span<const std::byte, proto::ed25519_signature_size> release_signature)
    -> std::expected<SignedRecords, SignError> {
    const auto d = proto::decode_host_image(descriptor_unsigned);
    if (!d) {
        return std::unexpected(SignError::bad_descriptor);
    }
    const auto r = proto::decode_host_release(release_unsigned);
    if (!r) {
        return std::unexpected(SignError::bad_release);
    }
    // Signing over a signed record would mean an earlier stage signed
    // something this one did not check.
    if (!std::ranges::all_of(d->signature, [](std::byte b) { return b == std::byte{0}; }) ||
        !std::ranges::all_of(r->signature, [](std::byte b) { return b == std::byte{0}; })) {
        return std::unexpected(SignError::already_signed);
    }
    SignedRecords out{.descriptor = {descriptor_unsigned.begin(), descriptor_unsigned.end()},
                      .release = {release_unsigned.begin(), release_unsigned.end()}};
    proto::set_host_image_signature(out.descriptor, descriptor_signature);
    proto::set_host_release_signature(out.release, release_signature);
    return out;
}

auto check_signed_image(std::span<const std::byte> descriptor, std::span<const std::byte> release,
                        std::span<const std::byte> manifest, std::span<const std::byte> data,
                        const SignatureVerifier& image_keys)
    -> std::expected<CheckedImage, SignError> {
    // 1. The descriptor, through hull's own check (kind from the record
    //    itself: this tool signs every kind).
    const auto d = proto::decode_host_image(descriptor);
    if (!d) {
        return std::unexpected(SignError::bad_descriptor);
    }
    const auto verified = verify_host_image(d->kind, descriptor, data, image_keys);
    if (!verified) {
        return std::unexpected(from_image_error(verified.error()));
    }
    // 2. The release, as helm's release fetch checks it.
    const auto r = proto::decode_host_release(release);
    if (!r) {
        return std::unexpected(SignError::bad_release);
    }
    if (auto ok = image_keys.verify(proto::host_release_signed_bytes(release),
                                    Signature{r->signature}, r->key_id);
        !ok) {
        return std::unexpected(ok.error() == VerifyError::unknown_key ? SignError::unknown_key
                                                                      : SignError::bad_signature);
    }
    if (!proto::release_matches(*r, *verified)) {
        return std::unexpected(SignError::release_mismatch);
    }
    // 3. The manifest and every chunk.
    if (auto ok = check_manifest(*r, manifest, data); !ok) {
        return std::unexpected(ok.error());
    }
    // 4. The service a service VM image runs.
    if (verified->kind == proto::HostImageKind::service_vm) {
        const auto marker = find_service_marker(data);
        if (!marker) {
            return std::unexpected(marker.error());
        }
        if (!*marker) {
            return std::unexpected(SignError::no_service_marker);
        }
        if (**marker != verified->service) {
            return std::unexpected(SignError::wrong_service);
        }
    }
    return CheckedImage{.descriptor = *verified, .release = *r};
}

auto check_profile_sections(const proto::ModelProfile& profile)
    -> std::expected<void, std::string> {
    auto h = parse_host_config(profile.hull);
    if (!h) {
        return std::unexpected("hull section line " + std::to_string(h.error().line) + ": " +
                               h.error().reason);
    }
    // hull-init refuses these, so a profile carrying one is refused
    // before it is signed: the mailbox comes from the compiled table
    // (host-model-profiles task 3) and the frame from the partition.
    if (h->mailbox) {
        return std::unexpected("hull section: a model profile has no mailbox line");
    }
    // The helm guests' model lines (host-model-profiles task 6): only a
    // kvm host runs helm guests, and only slot lines are the model's.
    if (!profile.helm.empty()) {
        if (!h->kvm) {
            return std::unexpected(
                "helm section: only a profile kvm model has helm guests to give it to");
        }
        if (auto m = helm::check_helm_model_section(profile.helm); !m) {
            return std::unexpected("helm section " + m.error());
        }
    }
    // Only the per-machine lines (link, address, roles), as ak-card-init
    // takes them (host-model-profiles task 8).
    if (!profile.card.empty()) {
        if (auto c = card::check_card_section(profile.card); !c) {
            return std::unexpected("card section line " + std::to_string(c.error().line) + ": " +
                                   std::string{card::to_string(c.error().error)});
        }
    }
    return {};
}

auto place_profile_signature(std::span<const std::byte> profile_unsigned,
                             std::span<const std::byte, proto::ed25519_signature_size> signature)
    -> std::expected<std::vector<std::byte>, SignError> {
    const auto p = proto::decode_model_profile(profile_unsigned);
    if (!p) {
        return std::unexpected(SignError::bad_profile);
    }
    if (!std::ranges::all_of(p->signature, [](std::byte b) { return b == std::byte{0}; })) {
        return std::unexpected(SignError::already_signed);
    }
    std::vector<std::byte> out{profile_unsigned.begin(), profile_unsigned.end()};
    proto::set_model_profile_signature(out, signature);
    return out;
}

auto check_signed_profile(std::span<const std::byte> profile, const SignatureVerifier& image_keys)
    -> std::expected<proto::ModelProfile, SignError> {
    auto checked = verify_model_profile(profile, image_keys, std::nullopt);
    if (!checked) {
        switch (checked.error()) {
            case ProfileError::unknown_key:
                return std::unexpected(SignError::unknown_key);
            case ProfileError::bad_signature:
            case ProfileError::crypto_failure:
                return std::unexpected(SignError::bad_signature);
            case ProfileError::section_digest:
                return std::unexpected(SignError::profile_digest);
            case ProfileError::wrong_profile:
            case ProfileError::bad_record:
                return std::unexpected(SignError::bad_profile);
        }
        return std::unexpected(SignError::bad_profile);
    }
    if (!check_profile_sections(checked->profile)) {
        return std::unexpected(SignError::bad_profile_section);
    }
    return std::move(checked->profile);
}

}  // namespace ak::hull::image_sign
