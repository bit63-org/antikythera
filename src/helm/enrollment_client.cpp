// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/enrollment_client.hpp"

#include <poll.h>

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <format>
#include <memory>
#include <vector>

#include "objstore/http_response.hpp"

namespace ak::helm {

namespace {

struct BioFree {
    void operator()(BIO* p) const noexcept { BIO_free(p); }
};
struct X509Free {
    void operator()(X509* p) const noexcept { X509_free(p); }
};
struct NamesFree {
    void operator()(GENERAL_NAMES* p) const noexcept { GENERAL_NAMES_free(p); }
};

auto as_text(std::span<const std::byte> b) -> std::string_view {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

auto as_bytes(std::string_view s) -> std::span<const std::byte> {
    return std::as_bytes(std::span{s.data(), s.size()});
}

}  // namespace

auto to_string(EnrollFailure f) noexcept -> const char* {
    switch (f) {
        case EnrollFailure::transport:
            return "transport";
        case EnrollFailure::refused:
            return "refused";
        case EnrollFailure::bad_reply:
            return "bad reply";
        case EnrollFailure::element:
            return "secure element";
        case EnrollFailure::wrong_identity:
            return "wrong identity";
        case EnrollFailure::store_failed:
            return "store failed";
    }
    return "unknown";
}

auto server_uri(std::uint64_t server_id) -> std::string {
    return std::format("urn:antikythera:server:{}", server_id);
}

auto check_issued(std::string_view certificate_pem, std::uint64_t server_id,
                  const tpm2::EccPublic& key) -> std::expected<void, std::string> {
    const std::unique_ptr<BIO, BioFree> bio(
        BIO_new_mem_buf(certificate_pem.data(), static_cast<int>(certificate_pem.size())));
    const std::unique_ptr<X509, X509Free> cert(
        bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
    if (!cert) {
        return std::unexpected("certificate does not parse");
    }
    const auto point = tpm2::public_point(X509_get0_pubkey(cert.get()));
    if (!point || point->x != key.x || point->y != key.y) {
        return std::unexpected("certificate is not for helm's TLS key");
    }
    const std::unique_ptr<GENERAL_NAMES, NamesFree> names(static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(cert.get(), NID_subject_alt_name, nullptr, nullptr)));
    const auto want = server_uri(server_id);
    for (int i = 0; names && i < sk_GENERAL_NAME_num(names.get()); ++i) {
        const GENERAL_NAME* n = sk_GENERAL_NAME_value(names.get(), i);
        if (n->type != GEN_URI) {
            continue;
        }
        const auto* uri = n->d.uniformResourceIdentifier;
        const std::string_view got{reinterpret_cast<const char*>(ASN1_STRING_get0_data(uri)),
                                   static_cast<std::size_t>(ASN1_STRING_length(uri))};
        if (got == want) {
            return {};
        }
    }
    return std::unexpected("certificate does not name " + want);
}

auto EnrollmentClient::call(std::string_view path, std::string_view body)
    -> std::expected<std::string, EnrollError> {
    auto reply = _post(path, body);
    if (!reply) {
        return std::unexpected(
            EnrollError{.failure = EnrollFailure::transport, .detail = std::move(reply.error())});
    }
    if (reply->status != 200) {
        const auto refusal = enroll::decode_refusal(reply->body);
        return std::unexpected(EnrollError{.failure = EnrollFailure::refused,
                                           .detail = refusal
                                                         ? refusal->error + ": " + refusal->message
                                                         : std::format("HTTP {}", reply->status)});
    }
    return std::move(reply->body);
}

auto EnrollmentClient::enroll(std::uint64_t server_id)
    -> std::expected<enroll::Issued, EnrollError> {
    const auto element_error = [](AttestError e) {
        return std::unexpected(
            EnrollError{.failure = EnrollFailure::element, .detail = to_string(e)});
    };
    const auto ek = _element->endorsement_key();
    if (!ek) {
        return element_error(ek.error());
    }
    const auto ak = _element->create_attestation_key();
    if (!ak) {
        return element_error(ak.error());
    }
    if (auto tls = _element->create_tls_key(); !tls) {
        return element_error(tls.error());
    }
    auto body = call(enroll::begin_path, enroll::encode_begin(server_id, tpm2::tpm2b_public(*ek),
                                                              tpm2::tpm2b_public(*ak)));
    if (!body) {
        return std::unexpected(body.error());
    }
    const auto challenge = enroll::decode_challenge(*body);
    if (!challenge || challenge->id_object.empty()) {
        return std::unexpected(EnrollError{
            .failure = EnrollFailure::bad_reply,
            .detail = challenge ? "begin answered without a credential"
                                : std::string{"begin: "} + enroll::to_string(challenge.error())});
    }
    // Server ID 0: helm asked metal who it is (server-provisioning
    // Requirement 2.5), and the challenge must say. A begin that named its
    // server may hear only that same ID back.
    if (server_id == 0 && challenge->host_id == 0) {
        return std::unexpected(EnrollError{.failure = EnrollFailure::bad_reply,
                                           .detail = "begin named no server for helm"});
    }
    if (server_id != 0 && challenge->host_id != 0 && challenge->host_id != server_id) {
        return std::unexpected(EnrollError{
            .failure = EnrollFailure::wrong_identity,
            .detail = std::format("begin named server {}, not {}", challenge->host_id, server_id)});
    }
    return finish(server_id != 0 ? server_id : challenge->host_id, enroll::finish_path, *challenge,
                  false);
}

auto EnrollmentClient::renew(std::uint64_t server_id)
    -> std::expected<enroll::Issued, EnrollError> {
    auto body = call(enroll::renew_begin_path, enroll::encode_renew_begin(server_id));
    if (!body) {
        return std::unexpected(body.error());
    }
    const auto challenge = enroll::decode_challenge(*body);
    if (!challenge || !challenge->id_object.empty()) {
        return std::unexpected(EnrollError{
            .failure = EnrollFailure::bad_reply,
            .detail = challenge
                          ? "a renewal carries no credential"
                          : std::string{"renew begin: "} + enroll::to_string(challenge.error())});
    }
    return finish(server_id, enroll::renew_finish_path, *challenge, true);
}

auto EnrollmentClient::finish(std::uint64_t server_id, std::string_view path,
                              const enroll::Challenge& challenge, bool renewal)
    -> std::expected<enroll::Issued, EnrollError> {
    const auto element_error = [](AttestError e) {
        return std::unexpected(
            EnrollError{.failure = EnrollFailure::element, .detail = to_string(e)});
    };
    enroll::Evidence e;
    if (!renewal) {
        auto credential =
            _element->activate_credential(challenge.id_object, challenge.encrypted_secret);
        if (!credential) {
            return element_error(credential.error());
        }
        e.credential = std::move(*credential);
    }
    auto quote = _element->quote(challenge.nonce, challenge.selection);
    if (!quote) {
        return element_error(quote.error());
    }
    e.quote_attest = std::move(quote->attest);
    e.quote_signature = std::move(quote->signature);
    for (unsigned p = 0; p < tpm2::pcr_count; ++p) {
        if ((challenge.selection & (1U << p)) != 0) {
            auto value = _element->pcr(p);
            if (!value) {
                return element_error(value.error());
            }
            e.pcrs.emplace(p, *value);
        }
    }
    const auto tls = _element->tls_key();
    if (!tls) {
        return element_error(tls.error());
    }
    e.key_public = tpm2::tpm2b_public(*tls);
    auto certify = _element->certify_tls_key();
    if (!certify) {
        return element_error(certify.error());
    }
    e.certify_attest = std::move(certify->attest);
    e.certify_signature = std::move(certify->signature);
    auto csr = _element->tls_csr(host_common_name(server_id));
    if (!csr) {
        return element_error(csr.error());
    }
    e.csr_pem = std::move(*csr);

    auto body = call(path, enroll::encode_finish(server_id, e));
    if (!body) {
        return std::unexpected(body.error());
    }
    auto issued = enroll::decode_issued(*body);
    if (!issued) {
        return std::unexpected(
            EnrollError{.failure = EnrollFailure::bad_reply,
                        .detail = std::string{"finish: "} + enroll::to_string(issued.error())});
    }
    if (auto ok = check_issued(issued->certificate, server_id, *tls); !ok) {
        return std::unexpected(
            EnrollError{.failure = EnrollFailure::wrong_identity, .detail = ok.error()});
    }
    issued->server_id = server_id;
    return std::move(*issued);
}

auto https_post(const tls::Context& ctx, const std::string& host, std::uint16_t port,
                std::string_view path, std::string_view body, std::chrono::milliseconds timeout)
    -> std::expected<EnrollReply, std::string> {
    const auto deadline = tls::Clock::now() + timeout;
    auto stream = tls::Stream::connect(ctx, host, port, deadline);
    if (!stream) {
        return std::unexpected(std::string{"connect: "} + tls::to_string(stream.error()));
    }
    const auto request = std::format(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n"
        "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        path, host, body.size(), body);
    if (auto w = stream->write_all(as_bytes(request), deadline); !w) {
        return std::unexpected(std::string{"write: "} + tls::to_string(w.error()));
    }
    std::vector<std::byte> in;
    std::optional<objstore::ResponseHead> head;
    std::array<std::byte, 4096> buf{};
    while (true) {
        if (!head) {
            auto parsed = objstore::parse_response_head(in);
            if (parsed) {
                head = *parsed;
                if (!head->content_length || *head->content_length > enroll::max_body) {
                    return std::unexpected("reply is not length-delimited or too large");
                }
            } else if (parsed.error() != objstore::HttpError::incomplete) {
                return std::unexpected(std::string{"reply head: "} +
                                       objstore::to_string(parsed.error()));
            }
        }
        if (head && in.size() >= head->head_bytes + *head->content_length) {
            break;
        }
        auto got = stream->read_some(buf);
        if (!got) {
            return std::unexpected(std::string{"read: "} + tls::to_string(got.error()));
        }
        if (*got > 0) {
            in.insert(in.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*got));
            continue;
        }
        const auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - tls::Clock::now());
        if (left.count() <= 0) {
            return std::unexpected("timed out");
        }
        pollfd p{.fd = stream->fd(), .events = POLLIN, .revents = 0};
        (void)::poll(&p, 1, static_cast<int>(std::min<std::int64_t>(left.count(), 1000)));
    }
    stream->close();
    const auto body_bytes = std::span{in}.subspan(head->head_bytes, *head->content_length);
    return EnrollReply{.status = head->status, .body = std::string{as_text(body_bytes)}};
}

}  // namespace ak::helm
