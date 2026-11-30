// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Ed25519 verification of mailbox commands against the controller's public
// keys (.kiro/specs/hull-host-agent/ Requirement 4, design "SignatureVerifier").
//
// The key table is fixed when the verifier is built: in the agent it comes
// from keys compiled into the signed host image, so nothing at runtime can
// add a key. Each key carries the key ID the controller signs under, so keys
// can be rotated by shipping an image with both the old and new key.
//
// Delegated cell keys (kythira .kiro/specs/fleet-cells/ Requirement 5,
// design "Keys and certificates"): the compiled-in keys are root keys. A
// verifier built with a CellTrust also accepts certified keys: a key is
// added at runtime only by a CellKeyCertificate that a root key signed,
// that names this verifier's cell (or, for the regional network key, no
// cell), and that is inside its validity window and not revoked by the
// newest CellKeyRevocations list a root key signed. A certified cell key
// verifies commands and per-server frames (verify, verify_slot); the
// regional network key verifies only regional frames (verify_regional),
// so no cell key can forge another cell's network view and the regional
// key cannot command a server. Root keys verify both, which is how a
// one-cell deployment with a single key table keeps working
// (Requirement 5.5). Certified keys are kept in memory only: helm pushes
// them again after a restart.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <openssl/types.h>

#include "helm/mailbox.hpp"
#include "proto/cell_key.hpp"

namespace ak::hull {

using KeyId = std::uint16_t;

inline constexpr std::size_t ed25519_public_key_size = 32;
inline constexpr std::size_t ed25519_signature_size = 64;
static_assert(ed25519_signature_size == helm::mailbox::signature_size);

// Upper bound on compiled-in keys: enough for an overlapping rotation plus
// spares, small enough that a key-table mistake is obvious.
inline constexpr std::size_t max_controller_keys = 8;

// Upper bound on certified keys held at once: a cell key and the regional
// network key, each with one rotation in flight, plus spares.
inline constexpr std::size_t max_certified_keys = 8;

using PublicKey = std::array<std::byte, ed25519_public_key_size>;
using Signature = std::span<const std::byte, ed25519_signature_size>;

struct ControllerKey {
    KeyId id{0};
    PublicKey key{};
};

enum class KeyTableError : std::uint8_t {
    empty,             // no keys: every command would be rejected
    too_many_keys,     // more than max_controller_keys
    duplicate_key_id,  // two keys share an ID, so the choice would be ambiguous
    invalid_key,       // OpenSSL refused the raw public key
};

enum class VerifyError : std::uint8_t {
    unknown_key,     // no compiled-in or certified key has this ID
    bad_signature,   // the signature does not verify under the key
    crypto_failure,  // OpenSSL failed for a reason other than a bad signature
    wrong_purpose,   // a certified key used for frames its certificate does not cover
    not_valid_now,   // a certified key outside its certificate's window, or revoked
};

enum class CertificateError : std::uint8_t {
    no_cell_trust,     // the verifier was built without a CellTrust
    undecodable,       // proto refused the frame
    not_a_root_key,    // signed by a key that is not a compiled-in root key
    bad_signature,     // the root key's signature does not verify
    wrong_cell,        // a cell key certificate for another cell
    key_id_collision,  // the certified key ID is a root key's ID
    expired,           // past not_after (with skew)
    revoked,           // its serial is on the revocation list
    stale,             // older than the certificate or list already held
    table_full,        // max_certified_keys held and none to replace
    invalid_key,       // OpenSSL refused the certified public key
};

enum class InstallResult : std::uint8_t {
    installed,    // new or replacing an older certificate or list
    redelivered,  // exactly what is already held
};

[[nodiscard]] auto to_string(KeyTableError e) noexcept -> const char*;
[[nodiscard]] auto to_string(VerifyError e) noexcept -> const char*;
[[nodiscard]] auto to_string(CertificateError e) noexcept -> const char*;

// What a verifier needs to accept certified keys: its own cell (0 when the
// deployment has none) and a wall clock for certificate windows, with an
// allowance for skew.
struct CellTrust {
    std::uint32_t cell_id{0};
    std::chrono::seconds skew{std::chrono::minutes{5}};
    std::function<std::chrono::system_clock::time_point()> wall_clock{
        [] { return std::chrono::system_clock::now(); }};
};

class SignatureVerifier {
public:
    [[nodiscard]] static auto create(std::span<const ControllerKey> keys)
        -> std::expected<SignatureVerifier, KeyTableError>;
    // As above, and accepting certified keys for `trust`'s cell.
    [[nodiscard]] static auto create(std::span<const ControllerKey> keys, CellTrust trust)
        -> std::expected<SignatureVerifier, KeyTableError>;

    SignatureVerifier(SignatureVerifier&&) noexcept;
    auto operator=(SignatureVerifier&&) noexcept -> SignatureVerifier&;
    SignatureVerifier(const SignatureVerifier&) = delete;
    auto operator=(const SignatureVerifier&) -> SignatureVerifier& = delete;
    ~SignatureVerifier();

    // Verifies a pure Ed25519 (RFC 8032, no context, no prehash) signature
    // over `message` under the key with ID `key_id`: a root key or a
    // certified cell key. For commands and per-server frames.
    [[nodiscard]] auto verify(std::span<const std::byte> message, Signature signature,
                              KeyId key_id) const -> std::expected<void, VerifyError>;

    // As verify, for regional frames (VPC streams, edge prefix plans): a
    // root key or the certified regional network key.
    [[nodiscard]] auto verify_regional(std::span<const std::byte> message, Signature signature,
                                       KeyId key_id) const -> std::expected<void, VerifyError>;

    // Installs a CellKeyCertificate (the frame's exact bytes). A newer
    // certificate (higher serial) for a held cell_key_id replaces it.
    // Safe to call while other threads verify.
    auto install_certificate(std::span<const std::byte> frame)
        -> std::expected<InstallResult, CertificateError>;

    // Installs a CellKeyRevocations list. Only a higher list_version
    // replaces the held list; held certificates it names are dropped.
    auto install_revocations(std::span<const std::byte> frame)
        -> std::expected<InstallResult, CertificateError>;

    // The certificates held now (each still decodable to its fields), for
    // reporting and tests.
    [[nodiscard]] auto certificates() const -> std::vector<proto::CellKeyCertificate>;
    [[nodiscard]] auto revocations_version() const -> std::uint64_t;

    // Verifies a command slot: the signature at [0xC0, 0x100) over the slot
    // bytes [0x00, 0xC0), taken from the raw slot rather than a re-encoding.
    [[nodiscard]] auto verify_slot(const helm::mailbox::Slot& slot, KeyId key_id) const
        -> std::expected<void, VerifyError>;

    [[nodiscard]] auto key_count() const noexcept -> std::size_t { return _keys.size(); }

private:
    struct PkeyDeleter {
        auto operator()(EVP_PKEY* p) const noexcept -> void;
    };
    struct Entry {
        KeyId id{0};
        std::unique_ptr<EVP_PKEY, PkeyDeleter> pkey;
    };
    struct Delegation;  // certified keys and the revocation list, behind a lock

    explicit SignatureVerifier(std::vector<Entry> keys,
                               std::unique_ptr<Delegation> delegation) noexcept;

    [[nodiscard]] auto verify_as(std::span<const std::byte> message, Signature signature,
                                 KeyId key_id, proto::CellKeyPurpose purpose) const
        -> std::expected<void, VerifyError>;
    [[nodiscard]] auto root_verify(std::span<const std::byte> message, Signature signature,
                                   KeyId key_id) const -> std::expected<void, VerifyError>;

    std::vector<Entry> _keys;
    std::unique_ptr<Delegation> _delegation;  // null without a CellTrust
};

}  // namespace ak::hull
