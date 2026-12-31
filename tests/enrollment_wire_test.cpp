// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/server-provisioning/ task 2b: the enrollment endpoint's JSON
// (kythira metal enrollment_json.hpp, PR #1033). When this was written,
// kythira's decoders accepted these encodings and these decoders accepted
// kythira's replies, through a full enroll and renewal.

#define BOOST_TEST_MODULE enrollment_wire_test
#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "helm/enrollment_wire.hpp"

namespace {

namespace enroll = ak::helm::enroll;
namespace tpm2 = ak::helm::tpm2;

auto bytes(std::string_view s) -> tpm2::Bytes {
    tpm2::Bytes out;
    for (const char c : s) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(base64_is_canonical) {
    // RFC 4648 section 10.
    const std::vector<std::pair<std::string_view, std::string_view>> vectors{
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"}};
    for (const auto& [plain, coded] : vectors) {
        BOOST_TEST(enroll::base64_encode(bytes(plain)) == coded);
        BOOST_TEST(*enroll::base64_decode(coded) == bytes(plain));
    }
    for (const std::string_view bad :
         {"Zg=", "Zh==", "Zm9=", "Zg==Zg==", "Z===", "Zm 9v", "Zm9v\n", "Zm-v", "=Zm9", "Zm=v"}) {
        BOOST_TEST(!enroll::base64_decode(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_CASE(requests_encode_as_the_endpoint_reads_them) {
    BOOST_TEST(enroll::encode_begin(7, bytes("ek"), bytes("ak")) ==
               R"({"host_id":7,"ek_public":"ZWs=","ak_public":"YWs="})");
    BOOST_TEST(enroll::encode_renew_begin(18446744073709551615ULL) ==
               R"({"host_id":18446744073709551615})");
    enroll::Evidence e;
    e.credential = bytes("c");
    e.quote_attest = bytes("qa");
    e.quote_signature = bytes("qs");
    e.pcrs[11] = tpm2::Digest{};
    e.pcrs[0] = tpm2::Digest{};
    e.key_public = bytes("k");
    e.certify_attest = bytes("ca");
    e.certify_signature = bytes("cs");
    e.csr_pem = "-----BEGIN CERTIFICATE REQUEST-----\nAB\"\\\x01\n";
    const std::string zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    BOOST_TEST(enroll::encode_finish(9, e) ==
               R"({"host_id":9,"credential":"Yw==","quote":{"attest":"cWE=","signature":"cXM="},)"
               R"("pcrs":{"0":")" +
                   zero + R"(","11":")" + zero +
                   R"("},)"
                   R"("key":{"public":"aw==","certify_attest":"Y2E=","certify_signature":"Y3M="},)"
                   R"("csr":"-----BEGIN CERTIFICATE REQUEST-----\nAB\"\\\u0001\n"})");
    // A renewal carries no credential field at all.
    e.credential.clear();
    BOOST_TEST(enroll::encode_finish(9, e).find("credential") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(replies_decode) {
    const auto c = enroll::decode_challenge(
        R"({"id_object":"aWQ=","encrypted_secret":"c2U=","nonce":"bm9uY2U=",)"
        R"("pcrs":[0,2,7,11],"expires_in":600})");
    BOOST_REQUIRE(c.has_value());
    BOOST_TEST(c->id_object == bytes("id"));
    BOOST_TEST(c->encrypted_secret == bytes("se"));
    BOOST_TEST(c->nonce == bytes("nonce"));
    BOOST_TEST(c->selection == ((1U << 0) | (1U << 2) | (1U << 7) | (1U << 11)));
    BOOST_TEST(c->expires_in == 600U);
    BOOST_TEST(c->host_id == 0U);
    const auto found =
        enroll::decode_challenge(R"({"nonce":"bg==","pcrs":[11],"expires_in":1,"host_id":7})");
    BOOST_REQUIRE(found.has_value());
    BOOST_TEST(found->host_id == 7U);

    // A renewal's challenge, with whitespace and a field helm does not know.
    const auto r = enroll::decode_challenge(
        " {\n\t\"nonce\" : \"bg==\", \"pcrs\": [23], \"expires_in\": 0,"
        " \"later\": {\"x\": [true, null, -1.5e3, \"\\u00e9\\ud83d\\ude00\"]}}\r\n");
    BOOST_REQUIRE(r.has_value());
    BOOST_TEST(r->id_object.empty());
    BOOST_TEST(r->selection == (1U << 23));

    const auto issued =
        enroll::decode_issued(R"({"certificate":"-----BEGIN CERTIFICATE-----\nMII\n","chain":"",)"
                              R"("not_after":"2026-12-05T00:00:00Z"})");
    BOOST_REQUIRE(issued.has_value());
    BOOST_TEST(issued->certificate == "-----BEGIN CERTIFICATE-----\nMII\n");
    BOOST_TEST(issued->not_after == "2026-12-05T00:00:00Z");

    const auto refusal =
        enroll::decode_refusal(R"({"error":"attestation_failed","message":"quote: PCR 11"})");
    BOOST_REQUIRE(refusal.has_value());
    BOOST_TEST(refusal->error == "attestation_failed");
    BOOST_TEST(refusal->message == "quote: PCR 11");
}

BOOST_AUTO_TEST_CASE(bad_replies_are_refused) {
    using enroll::WireError;
    const auto challenge_error = [](std::string_view body) {
        const auto r = enroll::decode_challenge(body);
        return r ? std::optional<WireError>{} : std::optional{r.error()};
    };
    const std::string good = R"("nonce":"bg==","pcrs":[11],"expires_in":1)";
    BOOST_TEST(!challenge_error("{" + good + "}").has_value());
    // A found server is a positive whole number.
    BOOST_TEST((challenge_error("{" + good + R"(,"host_id":0})") == WireError::wrong_type));
    BOOST_TEST(challenge_error("{" + good + R"(,"host_id":"7"})").has_value());
    BOOST_TEST(challenge_error("{" + good + R"(,"host_id":-7})").has_value());
    // Not JSON, or not strict JSON.
    for (const std::string& body : std::vector<std::string>{
             std::string{}, std::string{"{"}, "{" + good + ",}", "{" + good + "} x",
             "{" + good + R"(,"nonce":"bg=="})", "{'nonce':1}", "{" + good + R"(,"x":01})",
             "{" + good + R"(,"x":1.})", "{" + good + R"(,"x":"\x"})",
             "{" + good + R"(,"x":"\ud800"})", "{" + good + R"(,"x":"\udc00x"})",
             "{" + good + ",\"x\":\"\x01\"}", "{" + good + ",\"x\":\"\xC0\xAF\"}",
             "{" + good + ",\"x\":\"\xED\xA0\x80\"}", "{" + good + ",\"x\":tru}",
             "{" + good + R"(,"x":[[[[[[[[[1]]]]]]]]]})"}) {
        BOOST_TEST((challenge_error(body) == WireError::not_json), body);
    }
    BOOST_TEST((challenge_error("[1]") == WireError::not_object));
    BOOST_TEST((challenge_error(R"({"pcrs":[11],"expires_in":1})") == WireError::missing_field));
    BOOST_TEST((challenge_error(R"({"id_object":"aWQ=",)" + good + "}") ==
                WireError::missing_field));  // half a credential
    BOOST_TEST(
        (challenge_error(R"({"nonce":1,"pcrs":[11],"expires_in":1})") == WireError::wrong_type));
    BOOST_TEST((challenge_error(R"({"nonce":"bg==","pcrs":[24],"expires_in":1})") ==
                WireError::wrong_type));
    BOOST_TEST(
        (challenge_error(R"({"nonce":"bg==","pcrs":[],"expires_in":1})") == WireError::wrong_type));
    BOOST_TEST((challenge_error(R"({"nonce":"bg==","pcrs":[-1],"expires_in":1})") ==
                WireError::wrong_type));
    BOOST_TEST((challenge_error(R"({"nonce":"bg==","pcrs":[1],"expires_in":1.5})") ==
                WireError::wrong_type));
    BOOST_TEST(
        (challenge_error(R"({"nonce":"bg==","pcrs":[1],"expires_in":18446744073709551616})") ==
         WireError::wrong_type));
    BOOST_TEST(
        (challenge_error(R"({"nonce":"bg=","pcrs":[1],"expires_in":1})") == WireError::bad_base64));
    BOOST_TEST((challenge_error("{" + good + R"(,"pad":")" + std::string(enroll::max_body, 'x') +
                                "\"}") == WireError::too_large));
    BOOST_TEST(!enroll::decode_issued(R"({"certificate":"x","chain":""})").has_value());
    BOOST_TEST(!enroll::decode_refusal(R"({"error":"x","message":3})").has_value());
}

// hull-host-agent task 13e: harbor's stand-in endpoint reads what helm
// sends and answers what helm reads.
BOOST_AUTO_TEST_CASE(the_endpoint_side_round_trips) {
    const auto begin = enroll::decode_begin(enroll::encode_begin(7, bytes("ek"), bytes("ak")));
    BOOST_REQUIRE(begin.has_value());
    BOOST_TEST(begin->host_id == 7U);
    BOOST_TEST((begin->ek_public == bytes("ek")));
    BOOST_TEST((begin->ak_public == bytes("ak")));
    BOOST_TEST(*enroll::decode_renew_begin(enroll::encode_renew_begin(42)) == 42U);

    enroll::Evidence e;
    e.credential = bytes("c");
    e.quote_attest = bytes("qa");
    e.quote_signature = bytes("qs");
    e.pcrs[11] = tpm2::Digest{std::byte{11}};
    e.pcrs[0] = tpm2::Digest{};
    e.key_public = bytes("k");
    e.certify_attest = bytes("ca");
    e.certify_signature = bytes("cs");
    e.csr_pem = "-----BEGIN CERTIFICATE REQUEST-----\nAB\"\\\x01\n";
    for (const bool renewal : {false, true}) {
        if (renewal) {
            e.credential.clear();
        }
        const auto f = enroll::decode_finish(enroll::encode_finish(9, e));
        BOOST_REQUIRE(f.has_value());
        BOOST_TEST(f->host_id == 9U);
        const auto& d = f->evidence;
        BOOST_TEST((d.credential == e.credential));
        BOOST_TEST((d.quote_attest == e.quote_attest));
        BOOST_TEST((d.quote_signature == e.quote_signature));
        BOOST_TEST((d.pcrs == e.pcrs));
        BOOST_TEST((d.key_public == e.key_public));
        BOOST_TEST((d.certify_attest == e.certify_attest));
        BOOST_TEST((d.certify_signature == e.certify_signature));
        BOOST_TEST(d.csr_pem == e.csr_pem);
    }
    // A PCR name that is not a plain index, or a digest of the wrong size.
    const std::string zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const auto finish_with = [](const std::string& pcrs) {
        return std::string{R"({"host_id":1,"quote":{"attest":"","signature":""},"pcrs":{)"} + pcrs +
               R"(},"key":{"public":"","certify_attest":"","certify_signature":""},)" +
               R"("csr":""})";
    };
    BOOST_TEST(enroll::decode_finish(finish_with(R"("11":")" + zero + "\"")).has_value());
    for (const std::string& bad :
         {R"("011":")" + zero + "\"", R"("24":")" + zero + "\"", R"("x":")" + zero + "\"",
          R"("":")" + zero + "\"", std::string{R"("1":"AAAA")"}, std::string{R"("1":3)"}}) {
        BOOST_TEST(!enroll::decode_finish(finish_with(bad)).has_value(), bad);
    }
    BOOST_TEST(!enroll::decode_begin(R"({"host_id":7,"ek_public":"ZWs="})").has_value());
    BOOST_TEST(!enroll::decode_finish(R"({"host_id":1})").has_value());

    enroll::Challenge c{.id_object = bytes("id"),
                        .encrypted_secret = bytes("es"),
                        .nonce = bytes("n"),
                        .selection = (1U << 0U) | (1U << 11U) | (1U << 15U),
                        .expires_in = 600};
    for (const bool renewal : {false, true}) {
        if (renewal) {
            c.id_object.clear();
            c.encrypted_secret.clear();
        }
        const auto back = enroll::decode_challenge(enroll::encode_challenge(c));
        BOOST_REQUIRE(back.has_value());
        BOOST_TEST((back->id_object == c.id_object));
        BOOST_TEST((back->encrypted_secret == c.encrypted_secret));
        BOOST_TEST((back->nonce == c.nonce));
        BOOST_TEST(back->selection == c.selection);
        BOOST_TEST(back->expires_in == c.expires_in);
        BOOST_TEST(back->host_id == 0U);
    }
    // The server metal found helm to be (server-provisioning Requirement
    // 2.5) travels too, and only when there is one.
    c.host_id = 4242;
    BOOST_TEST(enroll::decode_challenge(enroll::encode_challenge(c))->host_id == 4242U);
    const enroll::Issued i{.certificate = "-----BEGIN\n\"x\"\n", .chain = "", .not_after = "t"};
    const auto issued = enroll::decode_issued(enroll::encode_issued(i));
    BOOST_REQUIRE(issued.has_value());
    BOOST_TEST(issued->certificate == i.certificate);
    BOOST_TEST(issued->not_after == i.not_after);
    const auto refusal = enroll::decode_refusal(enroll::encode_refusal({"not_yet", "wait"}));
    BOOST_REQUIRE(refusal.has_value());
    BOOST_TEST(refusal->error == "not_yet");
}
