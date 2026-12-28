// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Signing a packed host image's records with detached signatures, and
// checking a signed image the way helm and hull will (kythira
// .kiro/specs/image-release-pipeline/ Requirements 4.2-4.3 and 4.5,
// task 5; tool ak-image-sign).
//
// ak-image-pack --host writes an image's four objects with zero
// signatures. The release pipeline signs bytes [0, 0x40) of the
// descriptor and [0, 0x60) of the release with an image key that never
// leaves AWS KMS, so the signatures arrive here as 64 detached bytes
// each. place_signatures() writes them in; check_signed_image() then
// verifies the result end to end, with the same decoders and key check
// helm and hull use, before anything is published:
//
//   1. the descriptor decodes and verifies under the image keys, and the
//      data is exactly the image it describes (verify_host_image);
//   2. the release decodes, verifies, and names the descriptor's image
//      (proto::release_matches);
//   3. the manifest is the one the release names, fits the image, and
//      every chunk of the data matches it, as helm checks a chunked fetch;
//   4. for a service VM image, the service the descriptor names is the
//      one the image's root says it runs (/etc/kythira/service-vm).
//
// Step 4 reads the marker from the image itself. A service VM image is a
// vmlinux with its root built in as a newc cpio, and kythira's service VM
// kernel compresses that cpio with zstd (CONFIG_INITRAMFS_COMPRESSION_ZSTD),
// so find_service_marker() looks in two places: the image bytes as they
// are (an uncompressed root), and every zstd frame in the image that
// inflates to a newc archive. Inflation is bounded by `max_inflated`, and
// a frame that does not start with a newc header is dropped after its
// first block, so a stray magic number costs one block of work. In each
// place it looks for the entry by name and checks its header. It is a
// parser of a built image, so it returns std::expected and is fuzzed
// (fuzz/fuzz_image_sign.cpp).
//
// The zstd decoder is libzstd (AK_HAS_ZSTD, a QUIET optional dependency
// of this library only). Built without it, a compressed root cannot be
// read, and an image whose marker is not in its plain bytes but which
// holds a zstd frame is refused with no_zstd rather than reported as
// having no marker.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "hull/signature_verifier.hpp"
#include "proto/host_image.hpp"
#include "proto/model_profile.hpp"
#include "proto/host_release.hpp"
#include "proto/service_vm.hpp"

namespace ak::hull::image_sign {

enum class SignError : std::uint8_t {
    bad_descriptor,       // the descriptor does not decode
    bad_release,          // the release does not decode
    already_signed,       // an .unsigned record already carries a signature
    unknown_key,          // no image key has the record's key ID
    bad_signature,        // a signature does not verify
    wrong_size,           // the data's length is not the descriptor's
    wrong_digest,         // the data's SHA-256 is not the descriptor's
    release_mismatch,     // the release names another image than the descriptor
    bad_manifest,         // the manifest is not the release's, or does not fit the image
    chunk_mismatch,       // a chunk of the data does not match the manifest
    no_service_marker,    // a service VM image without /etc/kythira/service-vm
    bad_service_marker,   // the marker's cpio entry or its text is malformed
    conflicting_markers,  // two markers naming different services
    wrong_service,        // the marker names another service than the descriptor
    root_too_large,       // a compressed root inflates past the limit
    no_zstd,              // a compressed root, and built without libzstd
    bad_profile,          // a model profile does not decode
    profile_digest,       // a model profile section does not match its digest
    bad_profile_section,  // a model profile section its reader would refuse
};

[[nodiscard]] auto to_string(SignError e) noexcept -> const char*;

// The marker's path inside the image's root, as a newc cpio names it.
inline constexpr std::string_view service_marker_name = "etc/kythira/service-vm";
// The marker holds one service name and a newline; anything longer is
// not a marker kythira's build wrote.
inline constexpr std::size_t max_service_marker_size = 32;
// The most a compressed root may inflate to. kythira's khold service VM
// root is about 37 MB; a frame past this is refused (root_too_large),
// never cut short, since the marker could be past the cut.
inline constexpr std::size_t max_inflated_root = std::size_t{512} << 20U;

// The service the image's built-in root names, or nullopt when no cpio
// entry of that name is in `image` or in a zstd-compressed newc archive
// within it. Every entry found must be well-formed and all of them must
// agree.
[[nodiscard]] auto find_service_marker(std::span<const std::byte> image,
                                       std::size_t max_inflated = max_inflated_root)
    -> std::expected<std::optional<proto::ServiceKind>, SignError>;

struct SignedRecords {
    std::vector<std::byte> descriptor;  // HostImage, signed
    std::vector<std::byte> release;     // HostRelease, signed
};

// Writes `descriptor_signature` and `release_signature` into copies of the
// unsigned records. Both records must decode and carry zero signatures.
// Does not verify: check_signed_image() does.
[[nodiscard]] auto place_signatures(
    std::span<const std::byte> descriptor_unsigned, std::span<const std::byte> release_unsigned,
    std::span<const std::byte, proto::ed25519_signature_size> descriptor_signature,
    std::span<const std::byte, proto::ed25519_signature_size> release_signature)
    -> std::expected<SignedRecords, SignError>;

struct CheckedImage {
    proto::HostImage descriptor;
    proto::HostRelease release;
};

// Steps 1-4 above, over the four objects of one image.
[[nodiscard]] auto check_signed_image(std::span<const std::byte> descriptor,
                                      std::span<const std::byte> release,
                                      std::span<const std::byte> manifest,
                                      std::span<const std::byte> data,
                                      const SignatureVerifier& image_keys)
    -> std::expected<CheckedImage, SignError>;

// --- Model profiles (.kiro/specs/host-model-profiles/ Requirement 2.5,
// task 4) ---------------------------------------------------------------
//
// A profile is one record (proto/model_profile.hpp) whose first 0xA0
// bytes the image key signs, so the pipeline signs it like a descriptor:
// --signed-bytes profile hands the signer those bytes, and the 64 it
// returns go in with place_profile_signature(). check_signed_profile()
// then checks it as hull-init will (hull::verify_model_profile: the
// header under the image keys, every section against its digest), and
// also that every section parses with the parser that will read it, so
// a release never signs a profile hull would refuse at boot.

// Each section through its reader: the hull section as hull.conf
// (hull::parse_host_config), the card section as ak-card-init's lines
// (card::parse_init_config). The helm section is checked as text only
// until the helm guest reads it (task 6). The error names the section
// and line.
[[nodiscard]] auto check_profile_sections(const proto::ModelProfile& profile)
    -> std::expected<void, std::string>;

// Writes `signature` into a copy of the unsigned record, which must
// decode and carry a zero signature. Does not verify.
[[nodiscard]] auto place_profile_signature(
    std::span<const std::byte> profile_unsigned,
    std::span<const std::byte, proto::ed25519_signature_size> signature)
    -> std::expected<std::vector<std::byte>, SignError>;

// The record verifies, its sections match their digests, and each parses.
[[nodiscard]] auto check_signed_profile(std::span<const std::byte> profile,
                                        const SignatureVerifier& image_keys)
    -> std::expected<proto::ModelProfile, SignError>;

}  // namespace ak::hull::image_sign
