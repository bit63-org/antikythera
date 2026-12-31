// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/server-provisioning/ task 2b: helm's enrollment sequence
// against a stand-in endpoint (MakeCredential for the element's EK and AK,
// a throwaway CA for the certificate), and https_post against a local TLS
// server that, like the metal endpoint's begin and finish, asks for no
// client certificate. Task 2b-3: helm's flow around it (enrollment_flow.hpp)
// against the same stand-in.

#define BOOST_TEST_MODULE enrollment_client_test
#include <boost/test/unit_test.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "helm/enrollment_client.hpp"
#include "helm/enrollment_flow.hpp"
#include "tls_test_support.hpp"

namespace {

namespace helm = ak::helm;
namespace enroll = ak::helm::enroll;
namespace tpm2 = ak::helm::tpm2;
using namespace std::chrono_literals;

constexpr std::uint64_t server = 4242;

auto pem_to_der(const std::string& pem) -> std::vector<std::byte> {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    X509_REQ* req = PEM_read_bio_X509_REQ(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    BOOST_REQUIRE(req != nullptr);
    const int n = i2d_X509_REQ(req, nullptr);
    std::vector<std::byte> out(static_cast<std::size_t>(n));
    auto* p = reinterpret_cast<unsigned char*>(out.data());
    (void)i2d_X509_REQ(req, &p);
    X509_REQ_free(req);
    return out;
}

auto der_to_pem(const std::vector<std::byte>& der) -> std::string {
    const auto* p = reinterpret_cast<const unsigned char*>(der.data());
    X509* cert = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
    BOOST_REQUIRE(cert != nullptr);
    auto pem = ak::test::detail::to_pem(cert);
    X509_free(cert);
    return pem;
}

// The metal endpoint, as far as helm can tell.
struct Endpoint {
    helm::AttestationElement* element{nullptr};
    ak::test::TestCa ca{"metal-ca"};
    std::string san = "URI:urn:kythira:metal:host:4242,URI:urn:antikythera:server:4242";
    bool credential_for_other_ak{false};
    std::optional<helm::EnrollReply> refuse;  // instead of the next answer
    std::vector<std::string> paths;
    std::vector<std::string> bodies;
    tpm2::Bytes nonce = tpm2::Bytes(32, std::byte{0x6E});
    long valid_for = 3600;  // seconds, from a minute ago
    // The server begin says helm is (kythira metal's lookup by EK); 0: none.
    std::uint64_t found_host_id{0};

    auto post() -> helm::EnrollPost {
        return [this](std::string_view path,
                      std::string_view body) -> std::expected<helm::EnrollReply, std::string> {
            paths.emplace_back(path);
            bodies.emplace_back(body);
            if (refuse) {
                auto r = *refuse;
                refuse.reset();
                return r;
            }
            const std::string pcrs = R"("pcrs":[0,11],"expires_in":600)";
            const auto nonce_json = "\"nonce\":\"" + enroll::base64_encode(nonce) + "\",";
            if (path == enroll::begin_path) {
                auto ak = element->attestation_key();
                if (credential_for_other_ak) {
                    ak->x.front() ^= std::byte{1};
                }
                const auto cred =
                    tpm2::make_credential(*element->endorsement_key(), tpm2::name_of(*ak),
                                          tpm2::Bytes(32, std::byte{0x5A}));
                return helm::EnrollReply{
                    .status = 200,
                    .body = R"({"id_object":")" + enroll::base64_encode(cred->id_object) +
                            R"(","encrypted_secret":")" +
                            enroll::base64_encode(cred->encrypted_secret) + "\"," + nonce_json +
                            pcrs +
                            (found_host_id == 0 ? std::string{}
                                                : ",\"host_id\":" + std::to_string(found_host_id)) +
                            "}"};
            }
            if (path == enroll::renew_begin_path) {
                return helm::EnrollReply{.status = 200, .body = "{" + nonce_json + pcrs + "}"};
            }
            // finish: sign the CSR helm sent.
            const auto at = body.find(R"("csr":")");
            BOOST_REQUIRE(at != std::string_view::npos);
            std::string csr;
            for (std::size_t i = at + 7; i < body.size() && body[i] != '"'; ++i) {
                if (body[i] == '\\' && body[i + 1] == 'n') {
                    csr.push_back('\n');
                    ++i;
                } else {
                    csr.push_back(body[i]);
                }
            }
            const auto leaf = der_to_pem(ca.sign_request(pem_to_der(csr), san, -60, valid_for));
            std::string escaped;
            for (const char c : leaf) {
                escaped += c == '\n' ? std::string{"\\n"} : std::string{c};
            }
            return helm::EnrollReply{.status = 200,
                                     .body = R"({"certificate":")" + escaped +
                                             R"(","chain":"","not_after":"2026-12-05T00:00:00Z"})"};
        };
    }
};

auto element() -> std::unique_ptr<helm::SoftwareAttestation> {
    auto se = helm::SoftwareAttestation::ephemeral();
    BOOST_REQUIRE(se.has_value());
    return std::move(*se);
}

// A private directory, removed at the end.
struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::string tmpl = (std::filesystem::temp_directory_path() / "ak-enroll-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

auto slurp(const std::filesystem::path& p) -> std::string {
    std::ifstream in{p, std::ios::binary};
    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

}  // namespace

BOOST_AUTO_TEST_CASE(helm_enrolls_and_renews) {
    auto se = element();
    Endpoint ep;
    ep.element = se.get();
    helm::EnrollmentClient client{*se, ep.post()};
    const auto issued = client.enroll(server);
    BOOST_REQUIRE_MESSAGE(issued.has_value(),
                          (issued ? std::string{} : std::string{issued.error().detail}));
    BOOST_TEST(ep.paths == (std::vector<std::string>{"/v1/enroll/begin", "/v1/enroll/finish"}));
    // begin named the EK and the fresh AK; finish carried the activated
    // credential, the PCRs asked for and a CSR for the right name.
    BOOST_TEST(ep.bodies[0] == enroll::encode_begin(server,
                                                    tpm2::tpm2b_public(*se->endorsement_key()),
                                                    tpm2::tpm2b_public(*se->attestation_key())));
    BOOST_TEST(ep.bodies[1].find(R"("credential":")" +
                                 enroll::base64_encode(tpm2::Bytes(32, std::byte{0x5A})) + "\"") !=
               std::string::npos);
    BOOST_TEST(ep.bodies[1].find(R"("pcrs":{"0":")") != std::string::npos);
    BOOST_TEST(ep.bodies[1].find(R"(,"11":")") != std::string::npos);
    BOOST_TEST(helm::check_issued(issued->certificate, server, *se->tls_key()).has_value());

    const auto tls = se->tls_key();
    const auto renewed = client.renew(server);
    BOOST_REQUIRE_MESSAGE(renewed.has_value(),
                          (renewed ? std::string{} : std::string{renewed.error().detail}));
    BOOST_TEST(ep.paths[2] == "/v1/enroll/renew/begin");
    BOOST_TEST(ep.paths[3] == "/v1/enroll/renew/finish");
    BOOST_TEST(ep.bodies[3].find("credential") == std::string::npos);
    BOOST_TEST(tpm2::tpm2b_public(*se->tls_key()) == tpm2::tpm2b_public(*tls));  // kept
}

BOOST_AUTO_TEST_CASE(a_certificate_for_another_server_or_key_is_refused) {
    auto se = element();
    Endpoint ep;
    ep.element = se.get();
    ep.san = "URI:urn:kythira:metal:host:4242,URI:urn:antikythera:server:4243";
    helm::EnrollmentClient client{*se, ep.post()};
    const auto r = client.enroll(server);
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error().failure == helm::EnrollFailure::wrong_identity));

    // A certificate for some other key, naming the right server.
    ak::test::TestCa ca{"other"};
    const auto other = ca.issue("x", "URI:urn:antikythera:server:4242");
    BOOST_TEST(!helm::check_issued(other.cert, server, *se->tls_key()).has_value());
    BOOST_TEST(!helm::check_issued("not a certificate", server, *se->tls_key()).has_value());
}

BOOST_AUTO_TEST_CASE(refusals_and_bad_replies_stop_enrollment) {
    auto se = element();
    Endpoint ep;
    ep.element = se.get();
    helm::EnrollmentClient client{*se, ep.post()};

    ep.refuse = helm::EnrollReply{
        .status = 403, .body = R"({"error":"unknown_host","message":"EK not registered"})"};
    auto r = client.enroll(server);
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error().failure == helm::EnrollFailure::refused));
    BOOST_TEST(r.error().detail == "unknown_host: EK not registered");

    ep.refuse = helm::EnrollReply{.status = 502, .body = "<html>bad gateway</html>"};
    r = client.enroll(server);
    BOOST_TEST(r.error().detail == "HTTP 502");

    ep.refuse = helm::EnrollReply{.status = 200, .body = "{}"};
    r = client.enroll(server);
    BOOST_TEST((r.error().failure == helm::EnrollFailure::bad_reply));

    // A begin answered without a credential is not an enrollment.
    ep.refuse =
        helm::EnrollReply{.status = 200, .body = R"({"nonce":"bg==","pcrs":[0],"expires_in":1})"};
    r = client.enroll(server);
    BOOST_TEST((r.error().failure == helm::EnrollFailure::bad_reply));

    // A credential for another AK does not activate: nothing is sent on.
    ep.credential_for_other_ak = true;
    const auto sent = ep.paths.size();
    r = client.enroll(server);
    BOOST_TEST((r.error().failure == helm::EnrollFailure::element));
    BOOST_TEST(ep.paths.size() == sent + 1);  // begin only

    const helm::EnrollPost down =
        [](std::string_view, std::string_view) -> std::expected<helm::EnrollReply, std::string> {
        return std::unexpected("refused");
    };
    helm::EnrollmentClient offline{*se, down};
    BOOST_TEST((offline.renew(server).error().failure == helm::EnrollFailure::transport));
}

BOOST_AUTO_TEST_CASE(https_post_speaks_http_over_tls_without_a_client_certificate) {
    ak::test::TestCa ca{"metal-ca"};
    const auto leaf = ca.issue("metal", "IP:127.0.0.1");
    SSL_CTX* sctx = SSL_CTX_new(TLS_server_method());
    BIO* cb = BIO_new_mem_buf(leaf.cert.data(), static_cast<int>(leaf.cert.size()));
    BIO* kb = BIO_new_mem_buf(leaf.key.data(), static_cast<int>(leaf.key.size()));
    X509* cert = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
    EVP_PKEY* key = PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr);
    BOOST_REQUIRE(SSL_CTX_use_certificate(sctx, cert) == 1);
    BOOST_REQUIRE(SSL_CTX_use_PrivateKey(sctx, key) == 1);
    X509_free(cert);
    EVP_PKEY_free(key);
    BIO_free(cb);
    BIO_free(kb);

    const int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        BOOST_FAIL("socket");
        return;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    BOOST_REQUIRE(::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0);
    BOOST_REQUIRE(::listen(lfd, 4) == 0);
    socklen_t len = sizeof addr;
    BOOST_REQUIRE(::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const auto port = ntohs(addr.sin_port);

    std::string request;
    std::atomic<int> served{0};
    // Answers each connection with `replies[i]`.
    const std::vector<std::string> replies{
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n"
        R"({"ok":true})",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    };
    std::thread srv{[&] {
        for (const auto& reply : replies) {
            const int fd = ::accept(lfd, nullptr, nullptr);
            SSL* ssl = SSL_new(sctx);
            (void)SSL_set_fd(ssl, fd);
            if (SSL_accept(ssl) == 1) {
                std::string in;
                std::array<char, 4096> buf{};
                const auto complete = [&in] {
                    const auto head = in.find("\r\n\r\n");
                    const auto cl = in.find("Content-Length: ");
                    return head != std::string::npos && cl != std::string::npos &&
                           in.size() >= head + 4 + std::stoul(in.substr(cl + 16));
                };
                while (!complete()) {
                    const int n = SSL_read(ssl, buf.data(), static_cast<int>(buf.size()));
                    if (n <= 0) {
                        break;
                    }
                    in.append(buf.data(), static_cast<std::size_t>(n));
                }
                if (served == 0) {
                    request = in;
                }
                (void)SSL_write(ssl, reply.data(), static_cast<int>(reply.size()));
                (void)SSL_shutdown(ssl);
            }
            SSL_free(ssl);
            ::close(fd);
            ++served;
        }
    }};

    auto ctx = ak::tls::Context::create({.role = ak::tls::Role::client,
                                         .ca_pem = ca.cert_pem(),
                                         .cert_pem = {},
                                         .key_pem = {},
                                         .peer_name = "127.0.0.1"});
    BOOST_REQUIRE(ctx.has_value());
    const auto reply =
        helm::https_post(*ctx, "127.0.0.1", port, "/v1/enroll/begin", R"({"a":12})", 5s);
    BOOST_REQUIRE_MESSAGE(reply.has_value(), (reply ? std::string{} : std::string{reply.error()}));
    BOOST_TEST(reply->status == 200U);
    BOOST_TEST(reply->body == R"({"ok":true})");
    BOOST_TEST(request.starts_with("POST /v1/enroll/begin HTTP/1.1\r\nHost: 127.0.0.1\r\n"));
    BOOST_TEST(request.find("Content-Length: 8\r\n") != std::string::npos);
    BOOST_TEST(request.ends_with("\r\n\r\n{\"a\":12}"));

    // A body that is not length-delimited is refused.
    const auto chunked = helm::https_post(*ctx, "127.0.0.1", port, "/x", "{}", 5s);
    BOOST_TEST(!chunked.has_value());
    srv.join();
    ::close(lfd);
    SSL_CTX_free(sctx);

    // A server certificate from another CA fails the handshake.
    ak::test::TestCa other{"other"};
    auto wrong = ak::tls::Context::create({.role = ak::tls::Role::client,
                                           .ca_pem = other.cert_pem(),
                                           .cert_pem = {},
                                           .key_pem = {},
                                           .peer_name = "127.0.0.1"});
    BOOST_REQUIRE(wrong.has_value());
    // Nothing listens any more: the connection fails either way, quickly.
    BOOST_TEST(!helm::https_post(*wrong, "127.0.0.1", port, "/x", "{}", 2s).has_value());

    // A server context still needs its own certificate.
    BOOST_TEST(!ak::tls::Context::create({.role = ak::tls::Role::server,
                                          .ca_pem = ca.cert_pem(),
                                          .cert_pem = {},
                                          .key_pem = {},
                                          .peer_name = {}})
                    .has_value());
}

BOOST_AUTO_TEST_CASE(ensure_enrolled_takes_helm_from_unenrolled_to_enrolled) {
    const TempDir dir;
    const auto cert = dir.path / "helm.crt";
    auto se = element();
    Endpoint ep;
    ep.element = se.get();
    helm::EnrollmentClient client{*se, ep.post()};
    helm::Enrollment enrollment{nullptr};

    auto ok = helm::ensure_enrolled(enrollment, client, server, cert);
    BOOST_REQUIRE_MESSAGE(ok.has_value(), (ok ? std::string{} : ok.error().detail));
    BOOST_TEST(enrollment.enrolled());
    BOOST_TEST(enrollment.server_id() == server);
    BOOST_TEST(ep.paths.size() == 2U);
    // The certificate file names this server and carries the TLS key.
    const auto pem = slurp(cert);
    BOOST_TEST(helm::check_issued(pem, server, *se->tls_key()).has_value());
    BOOST_TEST(((std::filesystem::status(cert).permissions() & std::filesystem::perms::all) ==
                (std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                 std::filesystem::perms::group_read | std::filesystem::perms::others_read)));

    // Enrolled: nothing more to do, and nothing is asked.
    BOOST_TEST(helm::ensure_enrolled(enrollment, client, server, cert).has_value());
    BOOST_TEST(ep.paths.size() == 2U);

    // Decommissioning: left for the daemon to resume.
    BOOST_REQUIRE(enrollment.apply(helm::EnrollmentEvent::decommission).has_value());
    BOOST_TEST(helm::ensure_enrolled(enrollment, client, server, cert).has_value());
    BOOST_TEST((enrollment.state() == helm::EnrollmentState::decommissioning));
    BOOST_TEST(ep.paths.size() == 2U);
}

// A fleet's shared image names no server (server-provisioning Requirement
// 2.5): helm begins as server 0, metal's challenge names the server its EK
// is registered to, and helm finishes, makes its CSR and checks the
// certificate under that ID.
BOOST_AUTO_TEST_CASE(helm_with_no_server_id_learns_it_from_the_challenge) {
    auto se = element();
    Endpoint ep;
    ep.element = se.get();
    ep.found_host_id = server;
    helm::EnrollmentClient client{*se, ep.post()};
    const auto issued = client.enroll(0);
    BOOST_REQUIRE_MESSAGE(issued.has_value(),
                          (issued ? std::string{} : std::string{issued.error().detail}));
    BOOST_TEST(issued->server_id == server);
    BOOST_TEST(ep.bodies[0].starts_with(R"({"host_id":0,)"));
    BOOST_TEST(ep.bodies[1].starts_with(R"({"host_id":)" + std::to_string(server) + ","));
    BOOST_TEST(helm::check_issued(issued->certificate, server, *se->tls_key()).has_value());

    // A begin that names nobody leaves helm unenrolled.
    ep.found_host_id = 0;
    auto refused = client.enroll(0);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().failure == helm::EnrollFailure::bad_reply));

    // Metal names a server whose certificate the CA does not issue for.
    ep.found_host_id = server + 1;
    refused = client.enroll(0);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().failure == helm::EnrollFailure::wrong_identity));

    // helm configured with an ID hears another one back: refused before
    // anything is finished.
    ep.paths.clear();
    refused = client.enroll(server);
    BOOST_REQUIRE(!refused.has_value());
    BOOST_TEST((refused.error().failure == helm::EnrollFailure::wrong_identity));
    BOOST_TEST(ep.paths.size() == 1U);

    // The same ID back is fine.
    ep.found_host_id = server;
    BOOST_TEST(client.enroll(server).has_value());
}

// ensure_enrolled with server 0 records the learned ID.
BOOST_AUTO_TEST_CASE(ensure_enrolled_keeps_the_learned_server_id) {
    const TempDir dir;
    const auto cert = dir.path / "helm.crt";
    auto se = element();
    Endpoint ep;
    ep.element = se.get();
    ep.found_host_id = server;
    helm::EnrollmentClient client{*se, ep.post()};
    helm::Enrollment enrollment{nullptr};
    auto ok = helm::ensure_enrolled(enrollment, client, 0, cert);
    BOOST_REQUIRE_MESSAGE(ok.has_value(), (ok ? std::string{} : ok.error().detail));
    BOOST_TEST(enrollment.enrolled());
    BOOST_TEST(enrollment.server_id() == server);
    BOOST_TEST(helm::check_issued(slurp(cert), server, *se->tls_key()).has_value());
}

BOOST_AUTO_TEST_CASE(a_failed_or_interrupted_enrollment_starts_again) {
    const TempDir dir;
    const auto cert = dir.path / "helm.crt";
    auto se = element();
    Endpoint ep;
    ep.element = se.get();
    helm::EnrollmentClient client{*se, ep.post()};
    helm::Enrollment enrollment{nullptr};

    // Refused: back to unenrolled, no certificate.
    ep.refuse = helm::EnrollReply{.status = 403, .body = R"({"error":"x","message":"y"})"};
    auto r = helm::ensure_enrolled(enrollment, client, server, cert);
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error().failure == helm::EnrollFailure::refused));
    BOOST_TEST((enrollment.state() == helm::EnrollmentState::unenrolled));
    BOOST_TEST(!std::filesystem::exists(cert));

    // A certificate that cannot be kept is no enrollment either.
    const auto nowhere = dir.path / "missing" / "helm.crt";
    r = helm::ensure_enrolled(enrollment, client, server, nowhere);
    BOOST_REQUIRE(!r.has_value());
    BOOST_TEST((r.error().failure == helm::EnrollFailure::store_failed));
    BOOST_TEST((enrollment.state() == helm::EnrollmentState::unenrolled));

    // A power loss left helm enrolling: it begins again with fresh keys.
    BOOST_REQUIRE(enrollment.apply(helm::EnrollmentEvent::begin).has_value());
    const auto old_ak = tpm2::tpm2b_public(*se->attestation_key());
    const auto sent = ep.paths.size();
    auto ok = helm::ensure_enrolled(enrollment, client, server, cert);
    BOOST_REQUIRE_MESSAGE(ok.has_value(), (ok ? std::string{} : ok.error().detail));
    BOOST_TEST(enrollment.enrolled());
    BOOST_TEST(ep.paths[sent] == "/v1/enroll/begin");
    BOOST_TEST(tpm2::tpm2b_public(*se->attestation_key()) != old_ak);
}

BOOST_AUTO_TEST_CASE(renewal_keeps_the_new_certificate_and_is_due_a_third_before_expiry) {
    const TempDir dir;
    const auto cert = dir.path / "helm.crt";
    auto se = element();
    Endpoint ep;
    ep.element = se.get();
    helm::EnrollmentClient client{*se, ep.post()};
    helm::Enrollment enrollment{nullptr};
    BOOST_REQUIRE(helm::ensure_enrolled(enrollment, client, server, cert).has_value());
    const auto first = helm::certificate_lifetime(slurp(cert));
    BOOST_REQUIRE(first.has_value());
    BOOST_TEST(first->not_after - first->not_before == 3660);

    ep.valid_for = 7 * 24 * 3600;
    const auto renewed = helm::renew_certificate(client, server, cert);
    BOOST_REQUIRE_MESSAGE(renewed.has_value(), (renewed ? std::string{} : renewed.error().detail));
    BOOST_TEST(ep.paths.back() == "/v1/enroll/renew/finish");
    BOOST_TEST((*helm::certificate_lifetime(slurp(cert)) == *renewed));
    BOOST_TEST(renewed->not_after > first->not_after);

    // A failed renewal leaves the certificate as it was.
    const auto kept = slurp(cert);
    ep.refuse = helm::EnrollReply{.status = 500, .body = ""};
    BOOST_TEST(!helm::renew_certificate(client, server, cert).has_value());
    BOOST_TEST(slurp(cert) == kept);

    BOOST_TEST(helm::renewal_due({.not_before = 0, .not_after = 7 * 86400}) ==
               7 * 86400 - (7 * 86400 / 3));
    BOOST_TEST(helm::renewal_due({.not_before = 100, .not_after = 400}) == 300);
    BOOST_TEST(!helm::certificate_lifetime("not a certificate").has_value());
}

BOOST_AUTO_TEST_CASE(helm_measures_its_image_into_pcr_11) {
    const TempDir dir;
    const auto image = dir.path / "helm.efi";
    {
        std::ofstream out{image, std::ios::binary};
        out << "helm image";
    }
    auto se = element();
    BOOST_REQUIRE(helm::measure_image(*se, image).has_value());
    // PCR 11 = SHA-256(zeros || SHA-256(image)), as a TPM extends.
    auto expected = element();
    const std::string text = "helm image";
    BOOST_REQUIRE(expected->extend(11, std::as_bytes(std::span{text})).has_value());
    BOOST_TEST((*se->pcr(11) == *expected->pcr(11)));
    BOOST_TEST((*se->pcr(11) != tpm2::Digest{}));
    BOOST_TEST((*se->pcr(0) == tpm2::Digest{}));
    BOOST_TEST(!helm::measure_image(*se, dir.path / "missing").has_value());
}
