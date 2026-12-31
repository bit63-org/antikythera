// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-harbor-enroll: the TPM half of harbor's stand-in for kythira metal's
// enrollment endpoint (harbor/enroll_endpoint.py; hull-host-agent task
// 13e). The endpoint serves TLS and HTTP and signs the CSR; this answers
// one begin request with a challenge whose credential only helm's EK can
// activate for its AK, as metal's MakeCredential does.
//
//   ak-harbor-enroll challenge SECRET_OUT < BEGIN_JSON > CHALLENGE_JSON
//
// Reads helm's begin body on stdin (helm/enrollment_wire.hpp), makes a
// fresh 32-byte secret and nonce, writes the secret to SECRET_OUT as
// base64 (what finish's credential must be), and prints the challenge,
// asking for a quote of PCR 11 (helm's image). Exits 1 on a request it
// cannot read, with the reason on stderr; 2 on a usage error.
//
// harbor only: nothing checks the quote or the TLS key's certification.

#include <openssl/rand.h>
#include <sys/stat.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>

#include "helm/enrollment_wire.hpp"
#include "helm/tpm2.hpp"

namespace {

namespace enroll = ak::helm::enroll;
namespace tpm2 = ak::helm::tpm2;

constexpr int exit_failed = 1;
constexpr int exit_usage = 2;
constexpr std::size_t secret_size = 32;
constexpr unsigned quoted_pcr = 11;
constexpr std::uint64_t expires_in_s = 600;

auto fail(std::string_view why) -> int {
    std::fprintf(stderr, "ak-harbor-enroll: %.*s\n", static_cast<int>(why.size()), why.data());
    return exit_failed;
}

auto random_bytes(std::size_t n) -> std::optional<tpm2::Bytes> {
    tpm2::Bytes out(n);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), static_cast<int>(n)) != 1) {
        return std::nullopt;
    }
    return out;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    if (argc != 3 || std::string_view{argv[1]} != "challenge") {
        std::fputs("usage: ak-harbor-enroll challenge SECRET_OUT < BEGIN_JSON\n", stderr);
        return exit_usage;
    }
    std::string body;
    char c = 0;
    while (body.size() <= enroll::max_body && std::cin.get(c)) {
        body.push_back(c);
    }
    const auto begin = enroll::decode_begin(body);
    if (!begin) {
        return fail(std::string{"begin: "} + enroll::to_string(begin.error()));
    }
    const auto ek = tpm2::parse_tpm2b_public(begin->ek_public);
    const auto ak = tpm2::parse_tpm2b_public(begin->ak_public);
    if (!ek || !ak) {
        return fail(std::string{"begin: "} + (!ek ? "ek_public: " : "ak_public: ") +
                    tpm2::to_string(!ek ? ek.error() : ak.error()));
    }
    const auto secret = random_bytes(secret_size);
    const auto nonce = random_bytes(secret_size);
    if (!secret || !nonce) {
        return fail("no random bytes");
    }
    const auto cred = tpm2::make_credential(*ek, tpm2::name_of(*ak), *secret);
    if (!cred) {
        return fail(std::string{"MakeCredential: "} + tpm2::to_string(cred.error()));
    }
    {
        const auto old = ::umask(077);
        std::ofstream out{argv[2], std::ios::trunc};
        ::umask(old);
        out << enroll::base64_encode(*secret) << '\n';
        if (!out.flush()) {
            return fail(std::string{"cannot write "} + argv[2]);
        }
    }
    std::cout << enroll::encode_challenge({.id_object = cred->id_object,
                                           .encrypted_secret = cred->encrypted_secret,
                                           .nonce = *nonce,
                                           .selection = 1U << quoted_pcr,
                                           .expires_in = expires_in_s})
              << '\n';
    return std::cout.flush() ? 0 : exit_failed;
}
