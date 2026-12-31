// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The JSON messages of kythira metal's enrollment endpoint
// (.kiro/specs/server-provisioning/ task 2b; kythira
// .kiro/specs/metal-host-lifecycle/ design "Enrollment wire format",
// services/metal/include/kythira/metal/enrollment_json.hpp):
//
//   POST /v1/enroll/begin         {host_id, ek_public, ak_public}
//   POST /v1/enroll/renew/begin   {host_id}
//     -> {id_object?, encrypted_secret?, nonce, pcrs: [N...], expires_in}
//   POST /v1/enroll/finish        {host_id, credential?, quote: {attest,
//   POST /v1/enroll/renew/finish   signature}, pcrs: {"N": value}, key:
//                                  {public, certify_attest,
//                                  certify_signature}, csr}
//     -> {certificate, chain, not_after}
//   any refusal                   {error, message}
//
// Binary fields are TPM structures (tpm2.hpp) in canonical base64.
//
// helm encodes the requests and decodes the replies. A reply is untrusted:
// the decoder takes at most max_body bytes of strict RFC 8259 JSON (one
// object at the top, nesting at most max_depth deep, no duplicate keys,
// strings valid UTF-8 with escapes decoded), requires every field it reads
// with the right type, and skips fields it does not know so a newer
// endpoint can add some.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <span>
#include <string>
#include <string_view>

#include "helm/tpm2.hpp"

namespace ak::helm::enroll {

inline constexpr std::size_t max_body = 64U * 1024U;
inline constexpr std::size_t max_depth = 8;

inline constexpr std::string_view begin_path = "/v1/enroll/begin";
inline constexpr std::string_view finish_path = "/v1/enroll/finish";
inline constexpr std::string_view renew_begin_path = "/v1/enroll/renew/begin";
inline constexpr std::string_view renew_finish_path = "/v1/enroll/renew/finish";

enum class WireError : std::uint8_t {
    too_large,      // over max_body
    not_json,       // not well-formed JSON, or nested too deep
    not_object,     // the top level is not an object
    missing_field,  // a required field is absent
    wrong_type,     // a field has the wrong JSON type or range
    bad_base64,     // not canonical base64
};

[[nodiscard]] auto to_string(WireError e) noexcept -> const char*;

[[nodiscard]] auto base64_encode(std::span<const std::byte> in) -> std::string;
// Canonical base64 only (padding as required, no whitespace, no bits set
// past the end).
[[nodiscard]] auto base64_decode(std::string_view in) -> std::expected<tpm2::Bytes, WireError>;

// begin's answer. A renewal's carries no credential.
struct Challenge {
    tpm2::Bytes id_object;
    tpm2::Bytes encrypted_secret;
    tpm2::Bytes nonce;
    std::uint32_t selection{0};   // bit N: quote PCR N
    std::uint64_t expires_in{0};  // seconds
    // The server a begin that named none was found to be (kythira metal
    // finds it by the EK it is registered with; server-provisioning
    // Requirement 2.5). 0: the reply named none. A reply that names 0 is
    // refused.
    std::uint64_t host_id{0};
};

// What helm sends to finish.
struct Evidence {
    tpm2::Bytes credential;  // empty for a renewal
    tpm2::Bytes quote_attest;
    tpm2::Bytes quote_signature;
    std::map<unsigned, tpm2::Digest> pcrs;
    tpm2::Bytes key_public;
    tpm2::Bytes certify_attest;
    tpm2::Bytes certify_signature;
    std::string csr_pem;
};

// finish's answer.
struct Issued {
    std::string certificate;  // PEM
    std::string chain;        // PEM, issuer first
    std::string not_after;    // RFC 3339
    // The server ID the certificate names, checked by EnrollmentClient:
    // the one helm asked for, or the one metal found it to be.
    std::uint64_t server_id{0};
};

// A refusal.
struct Refusal {
    std::string error;
    std::string message;
};

[[nodiscard]] auto encode_begin(std::uint64_t host_id, std::span<const std::byte> ek_public,
                                std::span<const std::byte> ak_public) -> std::string;
[[nodiscard]] auto encode_renew_begin(std::uint64_t host_id) -> std::string;
[[nodiscard]] auto encode_finish(std::uint64_t host_id, const Evidence& e) -> std::string;

[[nodiscard]] auto decode_challenge(std::string_view body) -> std::expected<Challenge, WireError>;
[[nodiscard]] auto decode_issued(std::string_view body) -> std::expected<Issued, WireError>;
[[nodiscard]] auto decode_refusal(std::string_view body) -> std::expected<Refusal, WireError>;

// The endpoint's side, for harbor's stand-in for kythira metal
// (ak-harbor-enroll, hull-host-agent task 13e): the requests helm sends,
// decoded as strictly as the replies, and the replies encoded as kythira
// writes them, so each decoder above reads back what its encoder wrote.
struct BeginRequest {
    std::uint64_t host_id{0};
    tpm2::Bytes ek_public;  // TPM2B_PUBLIC
    tpm2::Bytes ak_public;
};
struct FinishRequest {
    std::uint64_t host_id{0};
    Evidence evidence;
};

[[nodiscard]] auto decode_begin(std::string_view body) -> std::expected<BeginRequest, WireError>;
[[nodiscard]] auto decode_renew_begin(std::string_view body)
    -> std::expected<std::uint64_t, WireError>;
[[nodiscard]] auto decode_finish(std::string_view body) -> std::expected<FinishRequest, WireError>;
[[nodiscard]] auto encode_challenge(const Challenge& c) -> std::string;
[[nodiscard]] auto encode_issued(const Issued& i) -> std::string;
[[nodiscard]] auto encode_refusal(const Refusal& r) -> std::string;

}  // namespace ak::helm::enroll
