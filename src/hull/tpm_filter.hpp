// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The host TPM proxy's command filter (.kiro/specs/helm-kvm-guests/
// Requirement 7.2, task 6).
//
// A helm guest's virtual TPM is the host's own TPM, reached through hull.
// The guest may use the TPM the way helm's secure element and attestation
// need (keys under its own primaries, quotes, credential activation, PCR
// reads, policy sessions, the EK certificate, sealing to its NV range),
// and nothing that changes what the host's TPM measures or who controls
// it. Every command is checked here before it reaches /dev/tpmrm0:
//
//   - the command code must be on the allow-list; everything else (PCR
//     extend, event and reset, clear, hierarchy control and auth, EPS and
//     PPS changes, persistent objects, dictionary-attack settings, field
//     upgrade, clock changes, ...) is answered TPM_RC_COMMAND_CODE;
//   - a permanent handle in the handle area may be the owner or
//     endorsement hierarchy or TPM_RH_NULL only: never platform or
//     lockout (TPM_RC_HIERARCHY);
//   - an NV index in the handle area, or the one NV_DefineSpace names,
//     must be in the proxy's own range for anything that defines, writes
//     or locks it; reads may also name the TCG EK certificate range
//     (TPM_RC_NV_RANGE);
//   - TPM2_Startup and TPM2_Shutdown never reach the TPM: the host's
//     firmware started it and hull owns its shutdown. Startup is answered
//     TPM_RC_INITIALIZE (already started, which Cloud Hypervisor and the
//     guest kernel accept) and Shutdown success.
//
// The command bytes come from a guest and are parsed with ak::wire; only
// the header, the handle area and NV_DefineSpace's index are read.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

namespace ak::hull {

inline constexpr std::size_t tpm_header_bytes = 10;
inline constexpr std::size_t max_tpm_command = 4096;

namespace tpm_cc {
inline constexpr std::uint32_t nv_undefine_space = 0x0122;
inline constexpr std::uint32_t nv_define_space = 0x012A;
inline constexpr std::uint32_t create_primary = 0x0131;
inline constexpr std::uint32_t nv_write = 0x0137;
inline constexpr std::uint32_t pcr_reset = 0x013D;
inline constexpr std::uint32_t startup = 0x0144;
inline constexpr std::uint32_t shutdown = 0x0145;
inline constexpr std::uint32_t nv_read = 0x014E;
inline constexpr std::uint32_t quote = 0x0158;
inline constexpr std::uint32_t nv_read_public = 0x0169;
inline constexpr std::uint32_t get_capability = 0x017A;
inline constexpr std::uint32_t get_random = 0x017B;
inline constexpr std::uint32_t pcr_read = 0x017E;
inline constexpr std::uint32_t pcr_extend = 0x0182;
}  // namespace tpm_cc

namespace tpm_rh {
inline constexpr std::uint32_t owner = 0x4000'0001;
inline constexpr std::uint32_t null = 0x4000'0007;
inline constexpr std::uint32_t lockout = 0x4000'000A;
inline constexpr std::uint32_t endorsement = 0x4000'000B;
inline constexpr std::uint32_t platform = 0x4000'000C;
}  // namespace tpm_rh

namespace tpm_rc {
inline constexpr std::uint32_t success = 0x000;
inline constexpr std::uint32_t hierarchy = 0x085;  // + handle number << 8
inline constexpr std::uint32_t initialize = 0x100;
inline constexpr std::uint32_t command_size = 0x142;
inline constexpr std::uint32_t command_code = 0x143;
inline constexpr std::uint32_t nv_range = 0x146;
}  // namespace tpm_rc

// The TCG EK certificate indices (EK Credential Profile 2.0, 2.2.1.4):
// readable by every guest, written only by the manufacturer.
inline constexpr std::uint32_t tpm_ek_nv_first = 0x01C0'0000;
inline constexpr std::uint32_t tpm_ek_nv_last = 0x01C0'7FFF;

struct TpmPolicy {
    std::uint32_t nv_first{0};  // this proxy's NV index range, inclusive
    std::uint32_t nv_last{0};
};

enum class TpmRefusal : std::uint8_t {
    malformed,  // short, or its size field is not its length
    command,    // not on the allow-list
    hierarchy,  // names platform or lockout
    nv_range,   // an NV index outside the range it may use
    startup,    // answered locally: TPM_RC_INITIALIZE
    shutdown,   // answered locally: success
};

struct TpmCommand {
    std::uint16_t tag{0};
    std::uint32_t code{0};
    std::array<std::uint32_t, 3> handles{};
    std::uint8_t handle_count{0};
};

struct TpmDenied {
    TpmRefusal refusal{TpmRefusal::malformed};
    std::uint8_t handle{0};  // the 1-based handle it names, or 0
    friend auto operator==(const TpmDenied&, const TpmDenied&) -> bool = default;
};

// The header and handle area of one whole command (no more, no less).
[[nodiscard]] auto parse_tpm_command(std::span<const std::byte> command)
    -> std::expected<TpmCommand, TpmRefusal>;

// parse_tpm_command, then the policy. On success the command may go to
// the TPM unchanged.
[[nodiscard]] auto check_tpm_command(std::span<const std::byte> command, const TpmPolicy& policy)
    -> std::expected<TpmCommand, TpmDenied>;

// The TPM response the guest gets instead (tag TPM_ST_NO_SESSIONS, size
// 10). A hierarchy refusal names its handle in the response code.
[[nodiscard]] auto tpm_refusal_response(const TpmDenied& denied)
    -> std::array<std::byte, tpm_header_bytes>;

// Whether `code` is on the allow-list.
[[nodiscard]] auto tpm_command_allowed(std::uint32_t code) noexcept -> bool;

}  // namespace ak::hull
