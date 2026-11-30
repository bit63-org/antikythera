// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/signature_verifier.hpp"

#include <algorithm>
#include <map>
#include <mutex>
#include <utility>

#include <openssl/err.h>
#include <openssl/evp.h>

namespace ak::hull {

namespace {

struct MdCtxDeleter {
    auto operator()(EVP_MD_CTX* c) const noexcept -> void { EVP_MD_CTX_free(c); }
};

auto as_uchar(std::span<const std::byte> b) noexcept -> const unsigned char* {
    return reinterpret_cast<const unsigned char*>(b.data());
}

auto ed25519_verify(EVP_PKEY* pkey, std::span<const std::byte> message, Signature signature)
    -> std::expected<void, VerifyError> {
    const std::unique_ptr<EVP_MD_CTX, MdCtxDeleter> ctx{EVP_MD_CTX_new()};
    // Ed25519 is a one-shot scheme: no digest is named, and the whole
    // message goes to EVP_DigestVerify in one call.
    if (!ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey) != 1) {
        ERR_clear_error();
        return std::unexpected(VerifyError::crypto_failure);
    }
    const int rc = EVP_DigestVerify(ctx.get(), as_uchar(signature), signature.size(),
                                    as_uchar(message), message.size());
    if (rc == 1) {
        return {};
    }
    // 0 is a signature that does not verify; OpenSSL also reports some
    // malformed signatures (e.g. S >= L) as a negative error. Both are
    // rejections; only the caller's log tells them apart, so fold them.
    ERR_clear_error();
    return std::unexpected(VerifyError::bad_signature);
}

auto unix_seconds(std::chrono::system_clock::time_point t) -> std::int64_t {
    return std::chrono::duration_cast<std::chrono::seconds>(t.time_since_epoch()).count();
}

}  // namespace

struct SignatureVerifier::Delegation {
    struct Certified {
        proto::CellKeyCertificate cert;
        std::unique_ptr<EVP_PKEY, PkeyDeleter> pkey;
    };

    CellTrust trust;
    // Held only to read or swap entries, never across an Ed25519 verify,
    // so installs are not starved by a busy verifier.
    mutable std::mutex mutex;
    std::map<KeyId, std::shared_ptr<const Certified>> keys;  // by cell_key_id
    std::uint64_t revocations_version{0};
    std::vector<proto::CellKeyRevocation> revoked;  // serials ascending

    [[nodiscard]] auto now() const -> std::int64_t { return unix_seconds(trust.wall_clock()); }

    [[nodiscard]] auto is_revoked(std::uint64_t serial) const -> bool {
        return std::ranges::binary_search(revoked, serial, {}, &proto::CellKeyRevocation::serial);
    }

    // Inside the window with the skew allowance either side.
    [[nodiscard]] auto in_window(const proto::CellKeyCertificate& c) const -> bool {
        const auto t = now();
        const auto skew = trust.skew.count();
        return t + skew >= static_cast<std::int64_t>(c.not_before) &&
               t - skew <= static_cast<std::int64_t>(c.not_after);
    }
};

SignatureVerifier::SignatureVerifier(std::vector<Entry> keys,
                                     std::unique_ptr<Delegation> delegation) noexcept
    : _keys{std::move(keys)}, _delegation{std::move(delegation)} {}
SignatureVerifier::SignatureVerifier(SignatureVerifier&&) noexcept = default;
auto SignatureVerifier::operator=(SignatureVerifier&&) noexcept -> SignatureVerifier& = default;
SignatureVerifier::~SignatureVerifier() = default;

auto to_string(KeyTableError e) noexcept -> const char* {
    switch (e) {
        case KeyTableError::empty:
            return "empty";
        case KeyTableError::too_many_keys:
            return "too_many_keys";
        case KeyTableError::duplicate_key_id:
            return "duplicate_key_id";
        case KeyTableError::invalid_key:
            return "invalid_key";
    }
    return "unknown";
}

auto to_string(VerifyError e) noexcept -> const char* {
    switch (e) {
        case VerifyError::unknown_key:
            return "unknown_key";
        case VerifyError::bad_signature:
            return "bad_signature";
        case VerifyError::crypto_failure:
            return "crypto_failure";
        case VerifyError::wrong_purpose:
            return "wrong_purpose";
        case VerifyError::not_valid_now:
            return "not_valid_now";
    }
    return "unknown";
}

auto to_string(CertificateError e) noexcept -> const char* {
    switch (e) {
        case CertificateError::no_cell_trust:
            return "no_cell_trust";
        case CertificateError::undecodable:
            return "undecodable";
        case CertificateError::not_a_root_key:
            return "not_a_root_key";
        case CertificateError::bad_signature:
            return "bad_signature";
        case CertificateError::wrong_cell:
            return "wrong_cell";
        case CertificateError::key_id_collision:
            return "key_id_collision";
        case CertificateError::expired:
            return "expired";
        case CertificateError::revoked:
            return "revoked";
        case CertificateError::stale:
            return "stale";
        case CertificateError::table_full:
            return "table_full";
        case CertificateError::invalid_key:
            return "invalid_key";
    }
    return "unknown";
}

auto SignatureVerifier::PkeyDeleter::operator()(EVP_PKEY* p) const noexcept -> void {
    EVP_PKEY_free(p);
}

auto SignatureVerifier::create(std::span<const ControllerKey> keys)
    -> std::expected<SignatureVerifier, KeyTableError> {
    if (keys.empty()) {
        return std::unexpected(KeyTableError::empty);
    }
    if (keys.size() > max_controller_keys) {
        return std::unexpected(KeyTableError::too_many_keys);
    }
    std::vector<Entry> entries;
    entries.reserve(keys.size());
    for (const auto& k : keys) {
        if (std::ranges::any_of(entries, [&](const Entry& e) { return e.id == k.id; })) {
            return std::unexpected(KeyTableError::duplicate_key_id);
        }
        std::unique_ptr<EVP_PKEY, PkeyDeleter> pkey{
            EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, as_uchar(k.key), k.key.size())};
        if (!pkey) {
            ERR_clear_error();
            return std::unexpected(KeyTableError::invalid_key);
        }
        entries.push_back(Entry{.id = k.id, .pkey = std::move(pkey)});
    }
    return SignatureVerifier{std::move(entries), nullptr};
}

auto SignatureVerifier::create(std::span<const ControllerKey> keys, CellTrust trust)
    -> std::expected<SignatureVerifier, KeyTableError> {
    auto v = create(keys);
    if (!v) {
        return v;
    }
    v->_delegation = std::make_unique<Delegation>();
    v->_delegation->trust = std::move(trust);
    return v;
}

auto SignatureVerifier::root_verify(std::span<const std::byte> message, Signature signature,
                                    KeyId key_id) const -> std::expected<void, VerifyError> {
    const auto it = std::ranges::find(_keys, key_id, &Entry::id);
    if (it == _keys.end()) {
        return std::unexpected(VerifyError::unknown_key);
    }
    return ed25519_verify(it->pkey.get(), message, signature);
}

auto SignatureVerifier::verify_as(std::span<const std::byte> message, Signature signature,
                                  KeyId key_id, proto::CellKeyPurpose purpose) const
    -> std::expected<void, VerifyError> {
    // Root keys verify everything, and certified IDs never collide with
    // them (install_certificate refuses that), so a root ID is final.
    if (auto r = root_verify(message, signature, key_id);
        r || r.error() != VerifyError::unknown_key || !_delegation) {
        return r;
    }
    std::shared_ptr<const Delegation::Certified> entry;
    {
        const std::lock_guard lock{_delegation->mutex};
        const auto it = _delegation->keys.find(key_id);
        if (it == _delegation->keys.end()) {
            return std::unexpected(VerifyError::unknown_key);
        }
        entry = it->second;
        // Revoked certificates are dropped when the list arrives; this
        // also covers a list installed between that and now.
        if (_delegation->is_revoked(entry->cert.serial)) {
            return std::unexpected(VerifyError::not_valid_now);
        }
    }
    if (entry->cert.purpose != purpose) {
        return std::unexpected(VerifyError::wrong_purpose);
    }
    // The window is checked on every use because time moves.
    if (!_delegation->in_window(entry->cert)) {
        return std::unexpected(VerifyError::not_valid_now);
    }
    return ed25519_verify(entry->pkey.get(), message, signature);
}

auto SignatureVerifier::verify(std::span<const std::byte> message, Signature signature,
                               KeyId key_id) const -> std::expected<void, VerifyError> {
    return verify_as(message, signature, key_id, proto::CellKeyPurpose::cell);
}

auto SignatureVerifier::verify_regional(std::span<const std::byte> message, Signature signature,
                                        KeyId key_id) const -> std::expected<void, VerifyError> {
    return verify_as(message, signature, key_id, proto::CellKeyPurpose::regional_network);
}

auto SignatureVerifier::install_certificate(std::span<const std::byte> frame)
    -> std::expected<InstallResult, CertificateError> {
    if (!_delegation) {
        return std::unexpected(CertificateError::no_cell_trust);
    }
    auto cert = proto::decode_cell_key_certificate(frame);
    if (!cert) {
        return std::unexpected(CertificateError::undecodable);
    }
    // Only a compiled-in root key may certify: a certified key never
    // certifies another.
    const auto sig = std::span<const std::byte, ed25519_signature_size>{cert->signature};
    if (auto r = root_verify(proto::cell_key_signed_bytes(frame), sig, cert->key_id); !r) {
        return std::unexpected(r.error() == VerifyError::unknown_key
                                   ? CertificateError::not_a_root_key
                                   : CertificateError::bad_signature);
    }
    if (cert->purpose == proto::CellKeyPurpose::cell &&
        cert->cell_id != _delegation->trust.cell_id) {
        return std::unexpected(CertificateError::wrong_cell);
    }
    if (std::ranges::any_of(_keys, [&](const Entry& e) { return e.id == cert->cell_key_id; })) {
        return std::unexpected(CertificateError::key_id_collision);
    }
    std::unique_ptr<EVP_PKEY, PkeyDeleter> pkey{EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519, nullptr, as_uchar(cert->public_key), cert->public_key.size())};
    if (!pkey) {
        ERR_clear_error();
        return std::unexpected(CertificateError::invalid_key);
    }

    auto fresh = std::make_shared<const Delegation::Certified>(
        Delegation::Certified{.cert = *cert, .pkey = std::move(pkey)});
    const std::lock_guard lock{_delegation->mutex};
    auto& d = *_delegation;
    if (d.now() - d.trust.skew.count() > static_cast<std::int64_t>(cert->not_after)) {
        return std::unexpected(CertificateError::expired);
    }
    if (d.is_revoked(cert->serial)) {
        return std::unexpected(CertificateError::revoked);
    }
    if (auto it = d.keys.find(cert->cell_key_id); it != d.keys.end()) {
        if (it->second->cert == *cert) {
            return InstallResult::redelivered;
        }
        if (it->second->cert.serial >= cert->serial) {
            return std::unexpected(CertificateError::stale);
        }
        it->second = std::move(fresh);
        return InstallResult::installed;
    }
    if (d.keys.size() >= max_certified_keys) {
        // Make room by dropping expired certificates only; a live one is
        // never pushed out by a newcomer.
        std::erase_if(d.keys, [&](const auto& kv) {
            return d.now() - d.trust.skew.count() >
                   static_cast<std::int64_t>(kv.second->cert.not_after);
        });
        if (d.keys.size() >= max_certified_keys) {
            return std::unexpected(CertificateError::table_full);
        }
    }
    d.keys.emplace(cert->cell_key_id, std::move(fresh));
    return InstallResult::installed;
}

auto SignatureVerifier::install_revocations(std::span<const std::byte> frame)
    -> std::expected<InstallResult, CertificateError> {
    if (!_delegation) {
        return std::unexpected(CertificateError::no_cell_trust);
    }
    auto list = proto::decode_cell_key_revocations(frame);
    if (!list) {
        return std::unexpected(CertificateError::undecodable);
    }
    const auto sig = std::span<const std::byte, ed25519_signature_size>{list->signature};
    if (auto r = root_verify(proto::cell_key_signed_bytes(frame), sig, list->key_id); !r) {
        return std::unexpected(r.error() == VerifyError::unknown_key
                                   ? CertificateError::not_a_root_key
                                   : CertificateError::bad_signature);
    }
    const std::lock_guard lock{_delegation->mutex};
    auto& d = *_delegation;
    if (list->list_version == d.revocations_version && list->entries == d.revoked) {
        return InstallResult::redelivered;
    }
    if (list->list_version <= d.revocations_version) {
        return std::unexpected(CertificateError::stale);
    }
    d.revocations_version = list->list_version;
    d.revoked = std::move(list->entries);
    std::erase_if(d.keys, [&](const auto& kv) { return d.is_revoked(kv.second->cert.serial); });
    return InstallResult::installed;
}

auto SignatureVerifier::certificates() const -> std::vector<proto::CellKeyCertificate> {
    std::vector<proto::CellKeyCertificate> out;
    if (!_delegation) {
        return out;
    }
    const std::lock_guard lock{_delegation->mutex};
    for (const auto& [id, c] : _delegation->keys) {
        out.push_back(c->cert);
    }
    return out;
}

auto SignatureVerifier::revocations_version() const -> std::uint64_t {
    if (!_delegation) {
        return 0;
    }
    const std::lock_guard lock{_delegation->mutex};
    return _delegation->revocations_version;
}

auto SignatureVerifier::verify_slot(const helm::mailbox::Slot& slot, KeyId key_id) const
    -> std::expected<void, VerifyError> {
    const std::span<const std::byte> bytes{slot};
    return verify(bytes.first<helm::mailbox::signature_offset>(),
                  bytes.subspan<helm::mailbox::signature_offset, ed25519_signature_size>(), key_id);
}

}  // namespace ak::hull
