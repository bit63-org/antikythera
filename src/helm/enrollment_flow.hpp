// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// helm's path through enrollment (.kiro/specs/server-provisioning/
// Requirements 2.1-2.4, task 2b-3): the steps ak-helm takes around
// EnrollmentClient, apart so they can be tested without a daemon.
//
//   measure_image()     extends PCR 11 with helm's own image before anything
//                       is quoted: the metal module requires PCR 11 to match
//                       the image it expects exactly
//   ensure_enrolled()   unenrolled: begin, enroll, keep the certificate,
//                       complete. An enrollment a power loss interrupted
//                       (enrolling at boot) is aborted and begun again,
//                       with a fresh attestation and TLS key. A failure
//                       aborts back to unenrolled, so the caller retries
//                       from the start. Enrolled or decommissioning: left
//                       as it is (the daemon holds a server ID mismatch and
//                       resumes a decommission).
//   renew_certificate() a renewal, kept the same way
//   renewal_due()       a third of the certificate's lifetime before it
//                       ends: 7-day certificates renew with about 2.3
//                       days left, so a renewal that fails has days of
//                       retries before the link has to close
//
// helm's certificate file holds the certificate then its chain, as its
// TLS configuration loads it, written through a temporary name and synced.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>

#include "helm/attestation.hpp"
#include "helm/enrollment.hpp"
#include "helm/enrollment_client.hpp"
#include "helm/enrollment_wire.hpp"

namespace ak::helm {

// The PCR helm's image is measured into.
inline constexpr unsigned image_pcr = 11;

// Unix seconds.
struct CertificateLifetime {
    std::int64_t not_before{0};
    std::int64_t not_after{0};
    friend auto operator==(const CertificateLifetime&, const CertificateLifetime&)
        -> bool = default;
};

// The first certificate in `pem`'s validity; why not otherwise.
[[nodiscard]] auto certificate_lifetime(std::string_view pem)
    -> std::expected<CertificateLifetime, std::string>;

// When to renew: not_after less a third of the lifetime.
[[nodiscard]] auto renewal_due(const CertificateLifetime& lifetime) noexcept -> std::int64_t;

// Writes the issued certificate and chain to `path` (0644).
[[nodiscard]] auto write_certificate(const std::filesystem::path& path,
                                     const enroll::Issued& issued)
    -> std::expected<void, std::string>;

// Extends PCR 11 with the contents of `image` (ak-helm: /proc/self/exe).
[[nodiscard]] auto measure_image(AttestationElement& element, const std::filesystem::path& image)
    -> std::expected<void, std::string>;

// See above. On success the certificate is at `certificate` and, if helm
// was not enrolled, it now is, under `server_id`, or with `server_id` 0
// under the ID kythira metal found it to be (server-provisioning
// Requirement 2.5): enrollment.server_id() says which.
[[nodiscard]] auto ensure_enrolled(Enrollment& enrollment, EnrollmentClient& client,
                                   std::uint64_t server_id,
                                   const std::filesystem::path& certificate)
    -> std::expected<void, EnrollError>;

// Renews and keeps the certificate; its lifetime.
[[nodiscard]] auto renew_certificate(EnrollmentClient& client, std::uint64_t server_id,
                                     const std::filesystem::path& certificate)
    -> std::expected<CertificateLifetime, EnrollError>;

}  // namespace ak::helm
