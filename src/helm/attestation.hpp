// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The TPM half of helm's secure element (.kiro/specs/server-provisioning/
// Requirements 1.4 and 2.1, task 2b): the endorsement key the operator
// registers, the attestation key created for each enrollment, the TLS key
// helm's certificate names, and the SHA-256 PCRs of helm's measured boot.
// It answers the metal module's enrollment in TPM 2.0 formats (tpm2.hpp):
// ActivateCredential for the AK's name, a quote with the controller's
// nonce, the AK's certify of the TLS key and a CSR the TLS key signs.
// None of the three private keys ever leaves it.
//
// The endorsement key outlives every enrollment and decommission: its hash
// is the server's hardware identity. forget_keys() drops the attestation
// and TLS keys (decommission's identity step).
//
// SoftwareAttestation is the harbor stand-in, as SoftwareSecureElement is
// for the master key:
//
//   <dir>/endorsement-seed  32 random bytes, 0600; the EK is derived from
//                           it as a TPM derives its EK from the
//                           endorsement primary seed (scalar =
//                           KDFa(seed, "antikythera endorsement key",
//                           attempt), retried until it is a valid P-256
//                           scalar), so it is stable across restarts
//   <dir>/attestation-key   the AK's 32-byte scalar, 0600
//   <tls key path>          the TLS key as PKCS#8 PEM, 0600, where helm's
//                           TLS configuration already loads it
//
// Every file is written to a temporary name, synced and renamed; a file
// readable or writable by group or others, or a symlink, is refused.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "helm/tpm2.hpp"

namespace ak::helm {

enum class AttestError : std::uint8_t {
    no_key,               // the key has not been created
    bad_request,          // a nonce, PCR selection or name out of range
    credential_rejected,  // the credential is malformed or not for this EK and AK
    store_failed,         // a key file could not be read or written safely
    crypto,               // OpenSSL failed
};

[[nodiscard]] auto to_string(AttestError e) noexcept -> const char*;

// A TPMS_ATTEST and the AK's TPMT_SIGNATURE over it.
struct Attestation {
    tpm2::Bytes attest;
    tpm2::Bytes signature;
};

// The largest qualifying data a quote takes (TPM2B_DATA).
inline constexpr std::size_t max_nonce = 64;

// The EK hash the operator registers: SHA-256 of the EK's TPMT_PUBLIC.
[[nodiscard]] auto endorsement_key_hash(const tpm2::EccPublic& ek) -> tpm2::Digest;

// `CN=kythira-metal-host-<server_id>`, the subject the metal module's CA
// requires.
[[nodiscard]] auto host_common_name(std::uint64_t server_id) -> std::string;

class AttestationElement {
public:
    AttestationElement() = default;
    AttestationElement(const AttestationElement&) = delete;
    auto operator=(const AttestationElement&) -> AttestationElement& = delete;
    AttestationElement(AttestationElement&&) = delete;
    auto operator=(AttestationElement&&) -> AttestationElement& = delete;
    virtual ~AttestationElement() = default;

    [[nodiscard]] virtual auto endorsement_key() const
        -> std::expected<tpm2::EccPublic, AttestError> = 0;
    // A fresh attestation key, replacing any earlier one.
    virtual auto create_attestation_key() -> std::expected<tpm2::EccPublic, AttestError> = 0;
    [[nodiscard]] virtual auto attestation_key() const
        -> std::expected<tpm2::EccPublic, AttestError> = 0;
    // A fresh TLS key, replacing any earlier one.
    virtual auto create_tls_key() -> std::expected<tpm2::EccPublic, AttestError> = 0;
    [[nodiscard]] virtual auto tls_key() const -> std::expected<tpm2::EccPublic, AttestError> = 0;

    // TPM2_ActivateCredential for the attestation key's name.
    [[nodiscard]] virtual auto activate_credential(
        std::span<const std::byte> id_object, std::span<const std::byte> encrypted_secret) const
        -> std::expected<tpm2::Bytes, AttestError> = 0;

    // The SHA-256 bank: PCR `index` (below tpm2::pcr_count), and an extend
    // of it with the SHA-256 of `measurement`.
    [[nodiscard]] virtual auto pcr(unsigned index) const
        -> std::expected<tpm2::Digest, AttestError> = 0;
    virtual auto extend(unsigned index, std::span<const std::byte> measurement)
        -> std::expected<void, AttestError> = 0;

    // TPM2_Quote by the AK over the PCRs in `selection` (bit N is PCR N)
    // with `nonce` as the qualifying data.
    [[nodiscard]] virtual auto quote(std::span<const std::byte> nonce,
                                     std::uint32_t selection) const
        -> std::expected<Attestation, AttestError> = 0;
    // TPM2_Certify of the TLS key by the AK.
    [[nodiscard]] virtual auto certify_tls_key() const
        -> std::expected<Attestation, AttestError> = 0;
    // A PEM PKCS#10 request for `common_name`, signed by the TLS key.
    [[nodiscard]] virtual auto tls_csr(std::string_view common_name) const
        -> std::expected<std::string, AttestError> = 0;

    // Drops the attestation and TLS keys; the endorsement key stays.
    virtual auto forget_keys() -> std::expected<void, AttestError> = 0;
};

class SoftwareAttestation final : public AttestationElement {
public:
    // Keys under `dir` (created 0700 if missing) and the TLS key at
    // `tls_key`; the endorsement seed is created on first use.
    [[nodiscard]] static auto open(const std::filesystem::path& dir,
                                   const std::filesystem::path& tls_key)
        -> std::expected<std::unique_ptr<SoftwareAttestation>, AttestError>;
    // Everything in memory (tests, throwaway harbor runs).
    [[nodiscard]] static auto ephemeral()
        -> std::expected<std::unique_ptr<SoftwareAttestation>, AttestError>;

    SoftwareAttestation(const SoftwareAttestation&) = delete;
    auto operator=(const SoftwareAttestation&) -> SoftwareAttestation& = delete;
    SoftwareAttestation(SoftwareAttestation&&) = delete;
    auto operator=(SoftwareAttestation&&) -> SoftwareAttestation& = delete;
    ~SoftwareAttestation() override;

    [[nodiscard]] auto endorsement_key() const
        -> std::expected<tpm2::EccPublic, AttestError> override;
    auto create_attestation_key() -> std::expected<tpm2::EccPublic, AttestError> override;
    [[nodiscard]] auto attestation_key() const
        -> std::expected<tpm2::EccPublic, AttestError> override;
    auto create_tls_key() -> std::expected<tpm2::EccPublic, AttestError> override;
    [[nodiscard]] auto tls_key() const -> std::expected<tpm2::EccPublic, AttestError> override;
    [[nodiscard]] auto activate_credential(std::span<const std::byte> id_object,
                                           std::span<const std::byte> encrypted_secret) const
        -> std::expected<tpm2::Bytes, AttestError> override;
    [[nodiscard]] auto pcr(unsigned index) const
        -> std::expected<tpm2::Digest, AttestError> override;
    auto extend(unsigned index, std::span<const std::byte> measurement)
        -> std::expected<void, AttestError> override;
    [[nodiscard]] auto quote(std::span<const std::byte> nonce, std::uint32_t selection) const
        -> std::expected<Attestation, AttestError> override;
    [[nodiscard]] auto certify_tls_key() const -> std::expected<Attestation, AttestError> override;
    [[nodiscard]] auto tls_csr(std::string_view common_name) const
        -> std::expected<std::string, AttestError> override;
    auto forget_keys() -> std::expected<void, AttestError> override;

private:
    struct Keys;
    SoftwareAttestation(std::unique_ptr<Keys> keys, std::optional<std::filesystem::path> dir,
                        std::optional<std::filesystem::path> tls_path) noexcept;

    std::unique_ptr<Keys> _keys;
    std::optional<std::filesystem::path> _dir;  // empty: in memory only
    std::optional<std::filesystem::path> _tls_path;
};

}  // namespace ak::helm
