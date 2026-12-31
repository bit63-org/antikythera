// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// helm's side of kythira metal's enrollment (.kiro/specs/server-provisioning/
// Requirement 2.1 and 2.3, task 2b): the secure element (attestation.hpp)
// answers, enrollment_wire.hpp carries it, and this sequences it.
//
// enroll():  a fresh AK and TLS key; begin with the EK and AK; activate the
//            credential for the AK; quote the selected PCRs with the nonce;
//            certify the TLS key; a CSR for CN=kythira-metal-host-<id>;
//            finish. The certificate must name the server
//            (urn:antikythera:server:<id>) and carry the TLS key, or it is
//            refused: a CA answering for another host, or with another key,
//            does not become helm's identity.
// renew():   the same without the credential, signed by the AK recorded at
//            enrollment, over mTLS with the current certificate; the TLS key
//            stays.
//
// The transport is a function so the tests can stand in for the endpoint;
// https_post() is the real one, over ak::tls (TLS 1.3, the endpoint's
// certificate verified against the configured CA and name, helm's own
// certificate presented when it has one).

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <string>
#include <string_view>

#include "helm/attestation.hpp"
#include "helm/enrollment_wire.hpp"
#include "tls/tls.hpp"

namespace ak::helm {

struct EnrollReply {
    unsigned status{0};
    std::string body;
};

// POSTs a JSON body to a path: the reply, or why there was none.
using EnrollPost = std::function<std::expected<EnrollReply, std::string>(std::string_view path,
                                                                         std::string_view body)>;

enum class EnrollFailure : std::uint8_t {
    transport,       // no reply
    refused,         // the endpoint answered with an error
    bad_reply,       // a reply that does not decode
    element,         // the secure element failed
    wrong_identity,  // the certificate does not name this server or its TLS key
    store_failed,    // the certificate or the enrollment state could not be kept
};

[[nodiscard]] auto to_string(EnrollFailure f) noexcept -> const char*;

struct EnrollError {
    EnrollFailure failure{EnrollFailure::transport};
    std::string detail;
};

// The URI SAN an antikythera server's certificate carries.
[[nodiscard]] auto server_uri(std::uint64_t server_id) -> std::string;

// Whether `certificate_pem` names `server_id` and carries `key`'s public
// point; why not otherwise.
[[nodiscard]] auto check_issued(std::string_view certificate_pem, std::uint64_t server_id,
                                const tpm2::EccPublic& key) -> std::expected<void, std::string>;

class EnrollmentClient {
public:
    EnrollmentClient(AttestationElement& element, EnrollPost post) noexcept
        : _element{&element}, _post{std::move(post)} {}

    // Enrolls as `server_id`, or with 0 asks kythira metal which server
    // this is (server-provisioning Requirement 2.5): metal finds the server
    // its EK is registered to and names it in the challenge. Either way
    // the certificate must name the ID, which Issued::server_id carries.
    [[nodiscard]] auto enroll(std::uint64_t server_id)
        -> std::expected<enroll::Issued, EnrollError>;
    [[nodiscard]] auto renew(std::uint64_t server_id) -> std::expected<enroll::Issued, EnrollError>;

private:
    [[nodiscard]] auto call(std::string_view path, std::string_view body)
        -> std::expected<std::string, EnrollError>;
    [[nodiscard]] auto finish(std::uint64_t server_id, std::string_view path,
                              const enroll::Challenge& challenge, bool renewal)
        -> std::expected<enroll::Issued, EnrollError>;

    AttestationElement* _element;
    EnrollPost _post;
};

// One HTTPS POST to host:port over `ctx`, by `timeout`: the status and
// body. The response head is parsed strictly (objstore::parse_response_head)
// and the body must be length-delimited and at most enroll::max_body.
[[nodiscard]] auto https_post(const tls::Context& ctx, const std::string& host, std::uint16_t port,
                              std::string_view path, std::string_view body,
                              std::chrono::milliseconds timeout)
    -> std::expected<EnrollReply, std::string>;

}  // namespace ak::helm
