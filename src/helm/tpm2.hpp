// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The TPM 2.0 structures helm's enrollment speaks
// (.kiro/specs/server-provisioning/ task 2b), as kythira's metal module
// expects them (kythira .kiro/specs/metal-host-lifecycle/ design
// "Enrollment wire format", services/metal/include/kythira/metal/
// tpm2_crypto.hpp and simulated_tpm.hpp).
//
// helm's secure element answers enrollment as a TPM would, with ECC
// P-256 keys and SHA-256 throughout, so the metal module cannot tell it
// from one by format:
//
//   TPMT_PUBLIC     type | nameAlg | objectAttributes | authPolicy (TPM2B)
//                   | symmetric (alg, bits, mode or TPM_ALG_NULL)
//                   | scheme (alg, hash or TPM_ALG_NULL) | curveID | kdf
//                   | x (TPM2B) | y (TPM2B)
//   name            nameAlg u16 | SHA-256(TPMT_PUBLIC)
//   TPMS_ATTEST     magic | type | qualifiedSigner (TPM2B name)
//                   | extraData (TPM2B) | clockInfo | firmwareVersion
//                   | quote: TPML_PCR_SELECTION, TPM2B pcrDigest
//                   | certify: TPM2B name, TPM2B qualifiedName
//   TPMT_SIGNATURE  TPM_ALG_ECDSA | TPM_ALG_SHA256 | r (TPM2B) | s (TPM2B)
//
// Credential activation (Part 1, 24): the metal module protects a
// secret to the endorsement key for the attestation key's name. With an
// ECC EK the encrypted secret is an ephemeral point; the seed is
// KDFe(SHA-256, ECDH x, "IDENTITY", ephemeral x, EK x), and the ID object
// is HMAC(KDFa(seed, "INTEGRITY")) over the AES-128-CFB encryption (key
// KDFa(seed, "STORAGE", name)) of the TPM2B secret, plus the name.
//
// Everything the controller sends (the ID object and the encrypted
// secret) is untrusted and parsed through ak::wire.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>
#include <vector>

using EVP_PKEY = struct evp_pkey_st;

namespace ak::helm::tpm2 {

using Bytes = std::vector<std::byte>;

namespace alg {
inline constexpr std::uint16_t aes = 0x0006;
inline constexpr std::uint16_t sha256 = 0x000B;
inline constexpr std::uint16_t null = 0x0010;
inline constexpr std::uint16_t ecdsa = 0x0018;
inline constexpr std::uint16_t ecc = 0x0023;
inline constexpr std::uint16_t cfb = 0x0043;
}  // namespace alg

inline constexpr std::uint16_t curve_nist_p256 = 0x0003;
inline constexpr std::uint32_t generated_value = 0xFF544347;  // "\xFFTCG"
inline constexpr std::uint16_t st_attest_certify = 0x8017;
inline constexpr std::uint16_t st_attest_quote = 0x8018;

// TPMA_OBJECT bits.
namespace attr {
inline constexpr std::uint32_t fixed_tpm = 1U << 1;
inline constexpr std::uint32_t fixed_parent = 1U << 4;
inline constexpr std::uint32_t sensitive_data_origin = 1U << 5;
inline constexpr std::uint32_t user_with_auth = 1U << 6;
inline constexpr std::uint32_t admin_with_policy = 1U << 7;
inline constexpr std::uint32_t restricted = 1U << 16;
inline constexpr std::uint32_t decrypt = 1U << 17;
inline constexpr std::uint32_t sign = 1U << 18;
}  // namespace attr

// The TCG default EK template (EK Credential Profile L-2), the key
// `tpm2_createak` makes, and a TLS key that never leaves the TPM.
inline constexpr std::uint32_t ek_attributes =
    attr::fixed_tpm | attr::fixed_parent | attr::sensitive_data_origin | attr::admin_with_policy |
    attr::restricted | attr::decrypt;
inline constexpr std::uint32_t ak_attributes = attr::fixed_tpm | attr::fixed_parent |
                                               attr::sensitive_data_origin | attr::user_with_auth |
                                               attr::restricted | attr::sign;
inline constexpr std::uint32_t tls_key_attributes = attr::fixed_tpm | attr::fixed_parent |
                                                    attr::sensitive_data_origin |
                                                    attr::user_with_auth | attr::sign;

inline constexpr std::size_t coordinate_size = 32;  // P-256
inline constexpr std::size_t digest_size = 32;      // SHA-256
inline constexpr std::size_t name_size = 2 + digest_size;
inline constexpr std::size_t pcr_count = 24;
// The largest credential an EK with a SHA-256 name protects.
inline constexpr std::size_t max_credential = digest_size;

using Coordinate = std::array<std::byte, coordinate_size>;
using Digest = std::array<std::byte, digest_size>;

enum class Tpm2Error : std::uint8_t {
    malformed,    // a structure does not parse, or has bytes left over
    unsupported,  // a valid structure helm does not use (not P-256, SHA-256)
    integrity,    // the credential's HMAC does not match: not for this EK and AK
    crypto,       // OpenSSL failed
};

[[nodiscard]] auto to_string(Tpm2Error e) noexcept -> const char*;

// The public area of a P-256 key. Decrypting keys (the EK) get AES-128-CFB
// and no scheme; signing keys ECDSA-SHA256 and no symmetric algorithm.
// Keys with admin_with_policy get the EK template's policy,
// PolicySecret(TPM_RH_ENDORSEMENT).
struct EccPublic {
    std::uint32_t attributes{0};
    Coordinate x{};
    Coordinate y{};
};

// TPMT_PUBLIC, TPM2B_PUBLIC and the object's name.
[[nodiscard]] auto marshal_public(const EccPublic& key) -> Bytes;
[[nodiscard]] auto tpm2b_public(const EccPublic& key) -> Bytes;
[[nodiscard]] auto name_of(const EccPublic& key) -> std::array<std::byte, name_size>;
// The inverse of tpm2b_public(), for the endpoint's side (harbor's stand-in
// for kythira metal, task 13e): strict, so only what tpm2b_public() would
// write for some key parses; anything else is malformed, or unsupported
// when it is a valid area of a kind helm does not use.
[[nodiscard]] auto parse_tpm2b_public(std::span<const std::byte> bytes)
    -> std::expected<EccPublic, Tpm2Error>;

// The public point of a P-256 key.
[[nodiscard]] auto public_point(EVP_PKEY* key) -> std::expected<EccPublic, Tpm2Error>;

// KDFa (Part 1, 11.4.10.2) and KDFe (11.4.10.3) with SHA-256.
[[nodiscard]] auto kdfa(std::span<const std::byte> key, std::string_view label,
                        std::span<const std::byte> context_u, std::span<const std::byte> context_v,
                        std::uint32_t bits) -> Bytes;
[[nodiscard]] auto kdfe(std::span<const std::byte> z, std::string_view label,
                        std::span<const std::byte> party_u, std::span<const std::byte> party_v,
                        std::uint32_t bits) -> Bytes;

// A protected credential: TPM2B_ID_OBJECT and TPM2B_ENCRYPTED_SECRET.
struct Credential {
    Bytes id_object;
    Bytes encrypted_secret;
};

// TPM2_ActivateCredential with `ek` (its private key) for the object named
// `object_name`: the secret, or why not.
[[nodiscard]] auto activate_credential(EVP_PKEY* ek, std::span<const std::byte> object_name,
                                       std::span<const std::byte> id_object,
                                       std::span<const std::byte> encrypted_secret)
    -> std::expected<Bytes, Tpm2Error>;

// TPM2_MakeCredential, the controller's half: what the metal module
// sends. Here for tests and harbor stand-ins.
[[nodiscard]] auto make_credential(const EccPublic& ek, std::span<const std::byte> object_name,
                                   std::span<const std::byte> secret)
    -> std::expected<Credential, Tpm2Error>;

// TPM2_PCR_Extend on the SHA-256 bank.
[[nodiscard]] auto extend(const Digest& pcr, std::span<const std::byte> measurement) -> Digest;

// The TPMS_ATTEST a quote or a certify signs (`signer` is the signing
// key's name, `nonce` the qualifying data).
[[nodiscard]] auto quote_attest(std::span<const std::byte> signer, std::span<const std::byte> nonce,
                                std::uint32_t selection, const Digest& pcr_digest) -> Bytes;
[[nodiscard]] auto certify_attest(std::span<const std::byte> signer,
                                  std::span<const std::byte> object_name) -> Bytes;

// Signs `message` with `key` (ECDSA P-256, SHA-256) as a TPMT_SIGNATURE.
[[nodiscard]] auto sign(EVP_PKEY* key, std::span<const std::byte> message)
    -> std::expected<Bytes, Tpm2Error>;

}  // namespace ak::helm::tpm2
