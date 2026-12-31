// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Fuzzes helm's ActivateCredential (.kiro/specs/server-provisioning/
// task 2b): the ID object and encrypted secret come from the network.
// Arbitrary input must be refused without reading out of bounds, and a
// genuine credential with one byte changed must never activate. The same
// input as a TPM2B_PUBLIC (harbor's stand-in endpoint reads helm's EK and
// AK this way, hull-host-agent task 13e): what parses is exactly what
// tpm2b_public() writes for it.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <span>

#include "helm/attestation.hpp"
#include "helm/tpm2.hpp"

namespace {

struct Fixture {
    std::unique_ptr<ak::helm::SoftwareAttestation> se;
    ak::helm::tpm2::Credential genuine;
    Fixture() {
        auto made = ak::helm::SoftwareAttestation::ephemeral();
        if (!made) {
            std::abort();
        }
        se = std::move(*made);
        const auto ak = se->create_attestation_key();
        const auto ek = se->endorsement_key();
        const ak::helm::tpm2::Bytes secret(32, std::byte{0x42});
        auto cred = ak::helm::tpm2::make_credential(*ek, ak::helm::tpm2::name_of(*ak), secret);
        if (!ak || !ek || !cred) {
            std::abort();
        }
        genuine = std::move(*cred);
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const Fixture f;
    const std::span bytes{reinterpret_cast<const std::byte*>(data), size};
    if (const auto pub = ak::helm::tpm2::parse_tpm2b_public(bytes);
        pub && !std::ranges::equal(ak::helm::tpm2::tpm2b_public(*pub), bytes)) {
        std::abort();
    }
    if (bytes.empty()) {
        return 0;
    }
    // First byte: where to split arbitrary input into the two structures.
    const std::size_t split = std::to_integer<std::size_t>(bytes[0]) % bytes.size();
    const auto rest = bytes.subspan(1);
    const auto id = rest.first(std::min(split, rest.size()));
    const auto secret = rest.subspan(id.size());
    if (f.se->activate_credential(id, secret).has_value()) {
        std::abort();  // a credential nobody protected to this EK
    }
    // The genuine credential with the input's bytes XORed in at the offset
    // the first byte picks: activates only when nothing changed.
    auto mutated = f.genuine;
    bool changed = false;
    for (std::size_t i = 0; i < rest.size() && i < mutated.id_object.size(); ++i) {
        const auto at = (i + split) % mutated.id_object.size();
        mutated.id_object[at] ^= rest[i];
        changed = changed || rest[i] != std::byte{0};
    }
    const auto r = f.se->activate_credential(mutated.id_object, mutated.encrypted_secret);
    if (changed && r.has_value()) {
        std::abort();
    }
    return 0;
}
