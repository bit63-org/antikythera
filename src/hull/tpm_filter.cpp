// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/tpm_filter.hpp"

#include <algorithm>
#include <vector>

#include "common/wire.hpp"

namespace ak::hull {

namespace {

constexpr std::uint16_t st_no_sessions = 0x8001;
constexpr std::uint16_t st_sessions = 0x8002;

enum class NvUse : std::uint8_t {
    write,  // defines, writes or locks: its own range only
    read,   // its own range or the EK certificates
};

struct Allowed {
    std::uint32_t code;
    std::uint8_t handles;  // handles in the command's handle area
    NvUse nv;
};

// TPM 2.0 Part 3, by command code. Sorted for the binary search.
constexpr auto allowed = std::to_array<Allowed>({
    {0x0122, 2, NvUse::write},  // NV_UndefineSpace (auth, index)
    {0x012A, 1, NvUse::write},  // NV_DefineSpace (auth); index in parameters
    {0x0131, 1, NvUse::write},  // CreatePrimary
    {0x0134, 2, NvUse::write},  // NV_Increment
    {0x0135, 2, NvUse::write},  // NV_SetBits
    {0x0136, 2, NvUse::write},  // NV_Extend
    {0x0137, 2, NvUse::write},  // NV_Write
    {0x0138, 2, NvUse::write},  // NV_WriteLock
    {0x013B, 1, NvUse::write},  // NV_ChangeAuth
    {0x013E, 1, NvUse::write},  // SequenceComplete
    {0x0142, 0, NvUse::write},  // IncrementalSelfTest
    {0x0143, 0, NvUse::write},  // SelfTest
    {0x0146, 0, NvUse::write},  // StirRandom
    {0x0147, 2, NvUse::write},  // ActivateCredential
    {0x0148, 2, NvUse::write},  // Certify
    {0x0149, 3, NvUse::read},   // PolicyNV
    {0x014A, 2, NvUse::write},  // CertifyCreation
    {0x014C, 2, NvUse::write},  // GetTime
    {0x014E, 2, NvUse::read},   // NV_Read
    {0x014F, 2, NvUse::write},  // NV_ReadLock (locks: its own range only)
    {0x0150, 2, NvUse::write},  // ObjectChangeAuth
    {0x0151, 2, NvUse::write},  // PolicySecret
    {0x0153, 1, NvUse::write},  // Create
    {0x0154, 1, NvUse::write},  // ECDH_ZGen
    {0x0155, 1, NvUse::write},  // HMAC
    {0x0157, 1, NvUse::write},  // Load
    {0x0158, 1, NvUse::write},  // Quote
    {0x0159, 1, NvUse::write},  // RSA_Decrypt
    {0x015B, 1, NvUse::write},  // HMAC_Start
    {0x015C, 1, NvUse::write},  // SequenceUpdate
    {0x015D, 1, NvUse::write},  // Sign
    {0x015E, 1, NvUse::write},  // Unseal
    {0x0160, 2, NvUse::write},  // PolicySigned
    {0x0161, 0, NvUse::write},  // ContextLoad
    {0x0162, 1, NvUse::write},  // ContextSave
    {0x0163, 1, NvUse::write},  // ECDH_KeyGen
    {0x0164, 1, NvUse::write},  // EncryptDecrypt
    {0x0165, 0, NvUse::write},  // FlushContext (its handle is a parameter)
    {0x0167, 0, NvUse::write},  // LoadExternal
    {0x0168, 1, NvUse::write},  // MakeCredential
    {0x0169, 1, NvUse::read},   // NV_ReadPublic
    {0x016A, 1, NvUse::write},  // PolicyAuthorize
    {0x016B, 1, NvUse::write},  // PolicyAuthValue
    {0x016C, 1, NvUse::write},  // PolicyCommandCode
    {0x016D, 1, NvUse::write},  // PolicyCounterTimer
    {0x016E, 1, NvUse::write},  // PolicyCpHash
    {0x016F, 1, NvUse::write},  // PolicyLocality
    {0x0170, 1, NvUse::write},  // PolicyNameHash
    {0x0171, 1, NvUse::write},  // PolicyOR
    {0x0172, 1, NvUse::write},  // PolicyTicket
    {0x0173, 1, NvUse::write},  // ReadPublic
    {0x0174, 1, NvUse::write},  // RSA_Encrypt
    {0x0176, 2, NvUse::write},  // StartAuthSession
    {0x0177, 1, NvUse::write},  // VerifySignature
    {0x0178, 0, NvUse::write},  // ECC_Parameters
    {0x017A, 0, NvUse::write},  // GetCapability
    {0x017B, 0, NvUse::write},  // GetRandom
    {0x017C, 0, NvUse::write},  // GetTestResult
    {0x017D, 0, NvUse::write},  // Hash
    {0x017E, 0, NvUse::write},  // PCR_Read
    {0x017F, 1, NvUse::write},  // PolicyPCR
    {0x0180, 1, NvUse::write},  // PolicyRestart
    {0x0181, 0, NvUse::write},  // ReadClock
    {0x0184, 3, NvUse::read},   // NV_Certify
    {0x0186, 0, NvUse::write},  // HashSequenceStart
    {0x0189, 1, NvUse::write},  // PolicyGetDigest
    {0x018A, 0, NvUse::write},  // TestParms
    {0x018B, 1, NvUse::write},  // Commit
    {0x018C, 1, NvUse::write},  // PolicyPassword
    {0x018D, 1, NvUse::write},  // ZGen_2Phase
    {0x018E, 0, NvUse::write},  // EC_Ephemeral
    {0x018F, 1, NvUse::write},  // PolicyNvWritten
    {0x0190, 1, NvUse::write},  // PolicyTemplate
    {0x0191, 1, NvUse::write},  // CreateLoaded
    {0x0192, 3, NvUse::read},   // PolicyAuthorizeNV
    {0x0193, 1, NvUse::write},  // EncryptDecrypt2
    {0x0197, 2, NvUse::write},  // CertifyX509
});

static_assert(std::ranges::is_sorted(allowed, {}, &Allowed::code));

auto find_allowed(std::uint32_t code) noexcept -> const Allowed* {
    const auto* it = std::ranges::lower_bound(allowed, code, {}, &Allowed::code);
    return it != allowed.end() && it->code == code ? it : nullptr;
}

constexpr auto is_nv_index(std::uint32_t h) noexcept -> bool {
    return (h >> 24U) == 0x01U;
}
constexpr auto is_permanent(std::uint32_t h) noexcept -> bool {
    return (h >> 24U) == 0x40U;
}

auto nv_allowed(std::uint32_t index, NvUse use, const TpmPolicy& policy) noexcept -> bool {
    if (index >= policy.nv_first && index <= policy.nv_last) {
        return true;
    }
    return use == NvUse::read && index >= tpm_ek_nv_first && index <= tpm_ek_nv_last;
}

// NV_DefineSpace's parameters: [authorizationSize, authorization area]
// TPM2B_AUTH, then TPM2B_NV_PUBLIC whose first field is the index.
auto define_space_index(std::span<const std::byte> command, std::uint16_t tag)
    -> std::expected<std::uint32_t, TpmRefusal> {
    wire::Reader r{command};
    if (!r.skip(tpm_header_bytes + 4U)) {
        return std::unexpected(TpmRefusal::malformed);
    }
    if (tag == st_sessions) {
        auto auth_size = r.be32();
        if (!auth_size || !r.skip(*auth_size)) {
            return std::unexpected(TpmRefusal::malformed);
        }
    }
    auto auth = r.be16();
    if (!auth || !r.skip(*auth)) {
        return std::unexpected(TpmRefusal::malformed);
    }
    auto public_size = r.be16();
    auto index = r.be32();
    if (!public_size || !index || *public_size < 4U) {
        return std::unexpected(TpmRefusal::malformed);
    }
    return *index;
}

}  // namespace

auto tpm_command_allowed(std::uint32_t code) noexcept -> bool {
    return find_allowed(code) != nullptr;
}

auto parse_tpm_command(std::span<const std::byte> command)
    -> std::expected<TpmCommand, TpmRefusal> {
    wire::Reader r{command};
    auto tag = r.be16();
    auto size = r.be32();
    auto code = r.be32();
    if (!tag || !size || !code || *size != command.size() ||
        (*tag != st_no_sessions && *tag != st_sessions)) {
        return std::unexpected(TpmRefusal::malformed);
    }
    TpmCommand c{.tag = *tag, .code = *code, .handles = {}, .handle_count = 0};
    const auto* entry = find_allowed(*code);
    if (entry == nullptr) {
        return c;  // handles unknown; check_tpm_command refuses it
    }
    for (std::uint8_t i = 0; i < entry->handles; ++i) {
        auto h = r.be32();
        if (!h) {
            return std::unexpected(TpmRefusal::malformed);
        }
        c.handles.at(i) = *h;
        c.handle_count = static_cast<std::uint8_t>(i + 1U);
    }
    return c;
}

auto check_tpm_command(std::span<const std::byte> command, const TpmPolicy& policy)
    -> std::expected<TpmCommand, TpmDenied> {
    auto c = parse_tpm_command(command);
    if (!c) {
        return std::unexpected(TpmDenied{.refusal = c.error(), .handle = 0});
    }
    auto deny = [](TpmRefusal r, std::uint8_t handle = 0) {
        return std::unexpected(TpmDenied{.refusal = r, .handle = handle});
    };
    if (c->code == tpm_cc::startup) {
        return deny(TpmRefusal::startup);
    }
    if (c->code == tpm_cc::shutdown) {
        return deny(TpmRefusal::shutdown);
    }
    const auto* entry = find_allowed(c->code);
    if (entry == nullptr) {
        return deny(TpmRefusal::command);
    }
    for (std::uint8_t i = 0; i < c->handle_count; ++i) {
        const auto h = c->handles.at(i);
        const bool ok = is_permanent(h)
                            ? h == tpm_rh::owner || h == tpm_rh::endorsement || h == tpm_rh::null
                            : !is_nv_index(h) || nv_allowed(h, entry->nv, policy);
        if (!ok) {
            return deny(is_permanent(h) ? TpmRefusal::hierarchy : TpmRefusal::nv_range,
                        static_cast<std::uint8_t>(i + 1U));
        }
    }
    if (c->code == tpm_cc::nv_define_space) {
        auto index = define_space_index(command, c->tag);
        if (!index) {
            return deny(index.error());
        }
        if (!is_nv_index(*index) || !nv_allowed(*index, NvUse::write, policy)) {
            return deny(TpmRefusal::nv_range);
        }
    }
    return *c;
}

auto tpm_refusal_response(const TpmDenied& denied) -> std::array<std::byte, tpm_header_bytes> {
    std::uint32_t rc = tpm_rc::command_code;
    switch (denied.refusal) {
        case TpmRefusal::malformed:
            rc = tpm_rc::command_size;
            break;
        case TpmRefusal::command:
            rc = tpm_rc::command_code;
            break;
        case TpmRefusal::hierarchy:
            // A format-one handle error names the handle (TPM_RC_H + n).
            rc = tpm_rc::hierarchy | (static_cast<std::uint32_t>(denied.handle & 0x7U) << 8U);
            break;
        case TpmRefusal::nv_range:
            rc = tpm_rc::nv_range;
            break;
        case TpmRefusal::startup:
            rc = tpm_rc::initialize;
            break;
        case TpmRefusal::shutdown:
            rc = tpm_rc::success;
            break;
    }
    std::vector<std::byte> bytes;
    wire::Writer w{bytes};
    w.be16(st_no_sessions);
    w.be32(static_cast<std::uint32_t>(tpm_header_bytes));
    w.be32(rc);
    std::array<std::byte, tpm_header_bytes> out{};
    std::ranges::copy(bytes, out.begin());
    return out;
}

}  // namespace ak::hull
