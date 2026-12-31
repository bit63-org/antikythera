// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/server-provisioning/ task 2b: the secure element's TPM half.
// Its structures are kythira metal's (kythira PR #1033, simulated_tpm.hpp):
// the credential vector below was made by kythira's MakeCredential for the
// EK and AK these fixed files give, so activation is checked against an
// independent implementation; the quote, certify and CSR were checked
// end to end by kythira's finish_tpm_enrollment when this was written.

#define BOOST_TEST_MODULE attestation_test
#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <sys/stat.h>

#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "helm/attestation.hpp"
#include "helm/tpm2.hpp"

namespace {

namespace helm = ak::helm;
namespace tpm2 = ak::helm::tpm2;

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::string tmpl = (std::filesystem::temp_directory_path() / "ak-attest-XXXXXX").string();
        BOOST_REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
        path = tmpl;
    }
    TempDir(const TempDir&) = delete;
    auto operator=(const TempDir&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
    ~TempDir() { std::filesystem::remove_all(path); }
};

auto unhex(std::string_view s) -> tpm2::Bytes {
    tpm2::Bytes out;
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
        out.push_back(static_cast<std::byte>(std::stoi(std::string{s.substr(i, 2)}, nullptr, 16)));
    }
    return out;
}

auto write_file(const std::filesystem::path& p, std::byte fill, std::size_t n, mode_t mode) {
    {
        std::ofstream f{p, std::ios::binary};
        for (std::size_t i = 0; i < n; ++i) {
            f.put(static_cast<char>(fill));
        }
    }
    BOOST_REQUIRE(::chmod(p.c_str(), mode) == 0);
}

// Fixed keys: endorsement seed 0x11 x 32, AK scalar 0x22 x 32.
auto fixed(const TempDir& dir) -> std::unique_ptr<helm::SoftwareAttestation> {
    write_file(dir.path / "endorsement-seed", std::byte{0x11}, 32, 0600);
    write_file(dir.path / "attestation-key", std::byte{0x22}, 32, 0600);
    auto se = helm::SoftwareAttestation::open(dir.path, dir.path / "tls.pem");
    BOOST_REQUIRE(se.has_value());
    return std::move(*se);
}

// Recorded with kythira metal's tpm2 functions (PR #1033).
constexpr std::string_view fixed_ek_public =
    "007a0023000b000300b20020837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa"
    "0006008000430010000300100020407bbe83b80749370f47d14b21e3651bd460175451d8601973a0e6957b4df6"
    "1d00201be386d318e4764eaa681aa54175de68bc6ffdbb31ce536080d0b1944f1c1129";
constexpr std::string_view fixed_ek_hash =
    "895f2216a396a8bf256d60edd68f9a5841eaead243f42768bba2feb96bcb7a40";
constexpr std::string_view fixed_ak_name =
    "000b1721b984d267c0afd79e6aeff2985795321ea039c3adca9fbdd8c77bcd3cae22";
constexpr std::string_view kythira_id_object =
    "004400201cc0e241468d2bd38e6d64257ec4baff7e2dfbfcddef4262d5fef9a4b344cc1e09d292265436d88501"
    "6a813f00a098c828e5e5ada8fa0d9f87d55b89b02a8d92d5e9";
constexpr std::string_view kythira_encrypted_secret =
    "00440020bb12f86d72638562cd0b4e06490b1c35bc52dc188760416ad7f5d37eadb4c2960020e47bb95cc12e72"
    "dbc96f50a214c34e403956bccd4cc29e68c0f5c32c61c6e89b";

auto be16(std::span<const std::byte> b, std::size_t at) -> unsigned {
    return (std::to_integer<unsigned>(b[at]) << 8U) | std::to_integer<unsigned>(b[at + 1]);
}

// Checks a TPMT_SIGNATURE (ECDSA, SHA-256) by `key` over `message`.
auto verify(const tpm2::EccPublic& key, std::span<const std::byte> message,
            std::span<const std::byte> signature) -> bool {
    if (signature.size() != 4 + 2 + 32 + 2 + 32 || be16(signature, 0) != tpm2::alg::ecdsa ||
        be16(signature, 2) != tpm2::alg::sha256 || be16(signature, 4) != 32 ||
        be16(signature, 38) != 32) {
        return false;
    }
    const auto* p = reinterpret_cast<const unsigned char*>(signature.data());
    ECDSA_SIG* sig = ECDSA_SIG_new();
    (void)ECDSA_SIG_set0(sig, BN_bin2bn(p + 6, 32, nullptr), BN_bin2bn(p + 40, 32, nullptr));
    unsigned char* der = nullptr;
    const int der_len = i2d_ECDSA_SIG(sig, &der);
    ECDSA_SIG_free(sig);
    // The key as SubjectPublicKeyInfo through a CSR-free route: an X9.62
    // point in a PEM-less EVP_PKEY.
    std::array<unsigned char, 65> point{};
    point[0] = 0x04;
    std::ranges::transform(key.x, point.begin() + 1,
                           [](std::byte b) { return std::to_integer<unsigned char>(b); });
    std::ranges::transform(key.y, point.begin() + 33,
                           [](std::byte b) { return std::to_integer<unsigned char>(b); });
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("group", const_cast<char*>("prime256v1"), 0),
        OSSL_PARAM_construct_octet_string("pub", point.data(), point.size()), OSSL_PARAM_END};
    EVP_PKEY_CTX* fctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    EVP_PKEY* pkey = nullptr;
    (void)EVP_PKEY_fromdata_init(fctx);
    (void)EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
    EVP_PKEY_CTX_free(fctx);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const bool ok = pkey != nullptr &&
                    EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
                    EVP_DigestVerify(ctx, der, static_cast<std::size_t>(der_len),
                                     reinterpret_cast<const unsigned char*>(message.data()),
                                     message.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    OPENSSL_free(der);
    return ok;
}

auto bytes_of(const auto& a) -> tpm2::Bytes {
    return {a.begin(), a.end()};
}

}  // namespace

BOOST_AUTO_TEST_CASE(the_endorsement_key_is_the_registered_one_and_stable) {
    TempDir dir;
    auto se = fixed(dir);
    const auto ek = se->endorsement_key();
    BOOST_REQUIRE(ek.has_value());
    BOOST_TEST(tpm2::tpm2b_public(*ek) == unhex(fixed_ek_public));
    BOOST_TEST(bytes_of(helm::endorsement_key_hash(*ek)) == unhex(fixed_ek_hash));
    BOOST_TEST(bytes_of(tpm2::name_of(*se->attestation_key())) == unhex(fixed_ak_name));

    // A fresh seed on first open, the same EK every open after.
    TempDir fresh;
    auto first = helm::SoftwareAttestation::open(fresh.path / "se", fresh.path / "tls.pem");
    BOOST_REQUIRE(first.has_value());
    const auto ek1 = (*first)->endorsement_key();
    BOOST_TEST(!(*first)->attestation_key().has_value());  // not created yet
    auto again = helm::SoftwareAttestation::open(fresh.path / "se", fresh.path / "tls.pem");
    BOOST_REQUIRE(again.has_value());
    BOOST_TEST(tpm2::tpm2b_public(*(*again)->endorsement_key()) == tpm2::tpm2b_public(*ek1));
    BOOST_TEST(tpm2::tpm2b_public(*ek1) != unhex(fixed_ek_public));
}

BOOST_AUTO_TEST_CASE(a_kythira_credential_activates) {
    TempDir dir;
    auto se = fixed(dir);
    const auto secret =
        se->activate_credential(unhex(kythira_id_object), unhex(kythira_encrypted_secret));
    BOOST_REQUIRE(secret.has_value());
    BOOST_TEST(*secret == tpm2::Bytes(32, std::byte{0x5a}));

    // For another AK, the integrity check fails: the secret never shows.
    BOOST_REQUIRE(se->create_attestation_key().has_value());
    BOOST_TEST((se->activate_credential(unhex(kythira_id_object), unhex(kythira_encrypted_secret))
                    .error() == helm::AttestError::credential_rejected));
}

BOOST_AUTO_TEST_CASE(credentials_round_trip_and_tampering_is_refused) {
    auto made = helm::SoftwareAttestation::ephemeral();
    BOOST_REQUIRE(made.has_value());
    auto& se = **made;
    BOOST_TEST((se.activate_credential({}, {}).error() == helm::AttestError::no_key));
    const auto ak = se.create_attestation_key();
    BOOST_REQUIRE(ak.has_value());
    const auto ek = se.endorsement_key();
    const tpm2::Bytes secret(20, std::byte{7});
    const auto cred = tpm2::make_credential(*ek, tpm2::name_of(*ak), secret);
    BOOST_REQUIRE(cred.has_value());
    BOOST_TEST(*se.activate_credential(cred->id_object, cred->encrypted_secret) == secret);

    // Every single-byte change, and every truncation, is refused.
    for (std::size_t i = 0; i < cred->id_object.size(); ++i) {
        auto bad = cred->id_object;
        bad[i] ^= std::byte{0x01};
        BOOST_TEST(!se.activate_credential(bad, cred->encrypted_secret).has_value());
        const tpm2::Bytes cut(cred->id_object.begin(),
                              cred->id_object.begin() + static_cast<std::ptrdiff_t>(i));
        BOOST_TEST(!se.activate_credential(cut, cred->encrypted_secret).has_value());
    }
    for (std::size_t i = 0; i < cred->encrypted_secret.size(); ++i) {
        auto bad = cred->encrypted_secret;
        bad[i] ^= std::byte{0x01};
        BOOST_TEST(!se.activate_credential(cred->id_object, bad).has_value());
    }
    auto longer = cred->id_object;
    longer.push_back(std::byte{0});
    BOOST_TEST(!se.activate_credential(longer, cred->encrypted_secret).has_value());

    // MakeCredential refuses what no TPM would protect.
    BOOST_TEST(!tpm2::make_credential(*ek, tpm2::name_of(*ak), tpm2::Bytes(33)).has_value());
    BOOST_TEST(!tpm2::make_credential(*ek, tpm2::Bytes(10), secret).has_value());
}

// hull-host-agent task 13e: harbor's stand-in endpoint reads helm's EK and
// AK back from the TPM2B_PUBLIC helm sends, names and all.
BOOST_AUTO_TEST_CASE(public_areas_parse_back) {
    auto made = helm::SoftwareAttestation::ephemeral();
    BOOST_REQUIRE(made.has_value());
    auto& se = **made;
    const auto ak = se.create_attestation_key();
    BOOST_REQUIRE(ak.has_value());
    const auto ek = se.endorsement_key();
    BOOST_REQUIRE(ek.has_value());
    for (const auto& key : {*ek, *ak}) {
        const auto wire = tpm2::tpm2b_public(key);
        const auto back = tpm2::parse_tpm2b_public(wire);
        BOOST_REQUIRE(back.has_value());
        BOOST_TEST(back->attributes == key.attributes);
        BOOST_TEST((tpm2::name_of(*back) == tpm2::name_of(key)));
        // Every truncation, an extra byte and a changed size word fail.
        for (std::size_t n = 0; n < wire.size(); ++n) {
            BOOST_TEST(!tpm2::parse_tpm2b_public(std::span{wire}.first(n)).has_value());
        }
        auto longer = wire;
        longer.push_back(std::byte{0});
        BOOST_TEST(!tpm2::parse_tpm2b_public(longer).has_value());
        auto other = wire;
        other[5] ^= std::byte{0x01};  // nameAlg's low byte
        BOOST_TEST(!tpm2::parse_tpm2b_public(other).has_value());
    }
    // The credential made from the parsed keys activates.
    const auto parsed_ek = tpm2::parse_tpm2b_public(tpm2::tpm2b_public(*ek));
    const auto parsed_ak = tpm2::parse_tpm2b_public(tpm2::tpm2b_public(*ak));
    const tpm2::Bytes secret(32, std::byte{5});
    const auto cred = tpm2::make_credential(*parsed_ek, tpm2::name_of(*parsed_ak), secret);
    BOOST_REQUIRE(cred.has_value());
    BOOST_TEST(*se.activate_credential(cred->id_object, cred->encrypted_secret) == secret);
}

BOOST_AUTO_TEST_CASE(a_quote_covers_the_selected_pcrs_and_the_nonce) {
    auto made = helm::SoftwareAttestation::ephemeral();
    BOOST_REQUIRE(made.has_value());
    auto& se = **made;
    const std::array<std::byte, 32> nonce{std::byte{0xAB}};
    BOOST_TEST((se.quote(nonce, 1U << 11).error() == helm::AttestError::no_key));
    const auto ak = se.create_attestation_key();
    BOOST_REQUIRE(ak.has_value());
    const std::array<std::byte, 3> image{std::byte{1}, std::byte{2}, std::byte{3}};
    BOOST_REQUIRE(se.extend(11, image).has_value());
    BOOST_TEST(*se.pcr(11) == tpm2::extend(tpm2::Digest{}, image));
    BOOST_TEST((se.extend(24, image).error() == helm::AttestError::bad_request));
    BOOST_TEST((se.pcr(24).error() == helm::AttestError::bad_request));

    const std::uint32_t selection = (1U << 0) | (1U << 7) | (1U << 11);
    const auto q = se.quote(nonce, selection);
    BOOST_REQUIRE(q.has_value());
    BOOST_TEST(verify(*ak, q->attest, q->signature));
    // magic | type | signer (TPM2B name) | extraData (TPM2B nonce) | ...
    const auto& a = q->attest;
    BOOST_TEST(be16(a, 4) == tpm2::st_attest_quote);
    BOOST_TEST(be16(a, 6) == tpm2::name_size);
    BOOST_TEST(tpm2::Bytes(a.begin() + 8, a.begin() + 8 + tpm2::name_size) ==
               bytes_of(tpm2::name_of(*ak)));
    BOOST_TEST(be16(a, 8 + tpm2::name_size) == nonce.size());
    // ... then the selection and the digest of PCRs 0, 7 and 11 in order.
    tpm2::Bytes concat;
    for (const unsigned p : {0U, 7U, 11U}) {
        const auto v = *se.pcr(p);
        concat.insert(concat.end(), v.begin(), v.end());
    }
    tpm2::Digest digest{};
    unsigned int n = 0;
    (void)EVP_Digest(concat.data(), concat.size(), reinterpret_cast<unsigned char*>(digest.data()),
                     &n, EVP_sha256(), nullptr);
    BOOST_TEST(tpm2::Bytes(a.end() - 32, a.end()) == bytes_of(digest));
    BOOST_TEST(std::to_integer<unsigned>(a[a.size() - 34 - 3]) == 0x81U);  // PCRs 0 and 7
    BOOST_TEST(std::to_integer<unsigned>(a[a.size() - 34 - 2]) == 0x08U);  // PCR 11

    BOOST_TEST((se.quote(nonce, 0).error() == helm::AttestError::bad_request));
    BOOST_TEST((se.quote(nonce, 1U << 24).error() == helm::AttestError::bad_request));
    BOOST_TEST((se.quote(tpm2::Bytes(65), 1).error() == helm::AttestError::bad_request));
}

BOOST_AUTO_TEST_CASE(the_tls_key_is_certified_by_the_ak_and_signs_the_csr) {
    TempDir dir;
    auto se = fixed(dir);
    BOOST_TEST((se->certify_tls_key().error() == helm::AttestError::no_key));
    BOOST_TEST((se->tls_csr("x").error() == helm::AttestError::no_key));
    const auto tls = se->create_tls_key();
    BOOST_REQUIRE(tls.has_value());
    BOOST_TEST(tls->attributes == tpm2::tls_key_attributes);
    const auto c = se->certify_tls_key();
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(verify(*se->attestation_key(), c->attest, c->signature));
    BOOST_TEST(be16(c->attest, 4) == tpm2::st_attest_certify);
    const auto name = bytes_of(tpm2::name_of(*tls));
    BOOST_TEST(tpm2::Bytes(c->attest.end() - 2 * static_cast<std::ptrdiff_t>(tpm2::name_size) - 2,
                           c->attest.end() - static_cast<std::ptrdiff_t>(tpm2::name_size) - 2) ==
               name);

    const auto pem = se->tls_csr(helm::host_common_name(4242));
    BOOST_REQUIRE(pem.has_value());
    BIO* bio = BIO_new_mem_buf(pem->data(), static_cast<int>(pem->size()));
    X509_REQ* req = PEM_read_bio_X509_REQ(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    BOOST_REQUIRE(req != nullptr);
    EVP_PKEY* pub = X509_REQ_get0_pubkey(req);
    BOOST_TEST(X509_REQ_verify(req, pub) == 1);
    const auto point = tpm2::public_point(pub);
    BOOST_TEST((point && point->x == tls->x && point->y == tls->y));
    std::array<char, 64> cn{};
    BOOST_TEST(X509_NAME_get_text_by_NID(X509_REQ_get_subject_name(req), NID_commonName, cn.data(),
                                         cn.size()) > 0);
    BOOST_TEST(std::string_view{cn.data()} == "kythira-metal-host-4242");
    X509_REQ_free(req);

    // The TLS key is where helm's TLS configuration loads it, private, and
    // reopens as the same key.
    struct stat st{};
    BOOST_REQUIRE(::stat((dir.path / "tls.pem").c_str(), &st) == 0);
    BOOST_TEST((st.st_mode & 0777) == 0600U);
    auto reopened = helm::SoftwareAttestation::open(dir.path, dir.path / "tls.pem");
    BOOST_REQUIRE(reopened.has_value());
    BOOST_TEST(tpm2::tpm2b_public(*(*reopened)->tls_key()) == tpm2::tpm2b_public(*tls));
}

BOOST_AUTO_TEST_CASE(forgetting_keeps_only_the_endorsement_key) {
    TempDir dir;
    auto se = fixed(dir);
    BOOST_REQUIRE(se->create_tls_key().has_value());
    BOOST_REQUIRE(se->forget_keys().has_value());
    BOOST_TEST(!se->attestation_key().has_value());
    BOOST_TEST(!se->tls_key().has_value());
    BOOST_TEST(!std::filesystem::exists(dir.path / "attestation-key"));
    BOOST_TEST(!std::filesystem::exists(dir.path / "tls.pem"));
    auto reopened = helm::SoftwareAttestation::open(dir.path, dir.path / "tls.pem");
    BOOST_REQUIRE(reopened.has_value());
    BOOST_TEST(tpm2::tpm2b_public(*(*reopened)->endorsement_key()) == unhex(fixed_ek_public));
    BOOST_TEST(!(*reopened)->attestation_key().has_value());
}

BOOST_AUTO_TEST_CASE(unsafe_key_files_are_refused) {
    {
        TempDir dir;
        write_file(dir.path / "endorsement-seed", std::byte{0x11}, 32, 0644);
        BOOST_TEST((helm::SoftwareAttestation::open(dir.path, dir.path / "tls.pem").error() ==
                    helm::AttestError::store_failed));
    }
    {
        TempDir dir;
        write_file(dir.path / "endorsement-seed", std::byte{0x11}, 31, 0600);
        BOOST_TEST(!helm::SoftwareAttestation::open(dir.path, dir.path / "tls.pem").has_value());
    }
    {
        TempDir dir;
        write_file(dir.path / "real-seed", std::byte{0x11}, 32, 0600);
        std::filesystem::create_symlink(dir.path / "real-seed", dir.path / "endorsement-seed");
        BOOST_TEST(!helm::SoftwareAttestation::open(dir.path, dir.path / "tls.pem").has_value());
    }
    {
        TempDir dir;
        write_file(dir.path / "endorsement-seed", std::byte{0x11}, 32, 0600);
        write_file(dir.path / "tls.pem", std::byte{'x'}, 10, 0600);  // not a key
        BOOST_TEST(!helm::SoftwareAttestation::open(dir.path, dir.path / "tls.pem").has_value());
    }
    {
        // An AK scalar that is not a valid P-256 scalar (above the order).
        TempDir dir;
        write_file(dir.path / "endorsement-seed", std::byte{0x11}, 32, 0600);
        write_file(dir.path / "attestation-key", std::byte{0xFF}, 32, 0600);
        BOOST_TEST(!helm::SoftwareAttestation::open(dir.path, dir.path / "tls.pem").has_value());
    }
}

BOOST_AUTO_TEST_CASE(kdfs_match_the_tpm_definitions) {
    // KDFa output length follows the requested bits; KDFe is a hash chain.
    const tpm2::Bytes key(32, std::byte{1});
    BOOST_TEST(tpm2::kdfa(key, "STORAGE", {}, {}, 128).size() == 16U);
    BOOST_TEST(tpm2::kdfa(key, "INTEGRITY", {}, {}, 256).size() == 32U);
    BOOST_TEST(tpm2::kdfa(key, "X", {}, {}, 520).size() == 65U);
    // The first 16 bytes of a 256-bit KDFa differ from a 128-bit one: the
    // bit count is part of every block.
    const auto a = tpm2::kdfa(key, "STORAGE", {}, {}, 128);
    const auto b = tpm2::kdfa(key, "STORAGE", {}, {}, 256);
    BOOST_TEST(!std::equal(a.begin(), a.end(), b.begin()));
    BOOST_TEST(tpm2::kdfe(key, "IDENTITY", {}, {}, 256).size() == 32U);
}
