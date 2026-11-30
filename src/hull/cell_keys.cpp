// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/cell_keys.hpp"

#include <charconv>
#include <utility>

#include "common/wire.hpp"
#include "proto/cell_key.hpp"

namespace ak::hull {

// The sideband carries the largest of either frame whole.
static_assert(helm::oar::max_cell_key_frame == proto::max_cell_key_revocations_size);
static_assert(helm::oar::max_cell_key_frame >= proto::cell_key_certificate_size);
static_assert(helm::mailbox::max_cell_key_transfer == proto::max_cell_key_revocations_size);

auto parse_cell_option(std::string_view flag, std::string_view value,
                       std::optional<std::uint32_t>& out) -> std::optional<bool> {
    if (flag != cell_id_option) {
        return std::nullopt;
    }
    int base = 10;
    if (value.starts_with("0x") || value.starts_with("0X")) {
        value.remove_prefix(2);
        base = 16;
    }
    std::uint32_t v = 0;
    const auto [p, ec] = std::from_chars(value.data(), value.data() + value.size(), v, base);
    if (value.empty() || ec != std::errc{} || p != value.data() + value.size()) {
        return false;
    }
    out = v;
    return true;
}

auto make_controller_verifier(std::span<const ControllerKey> keys,
                              std::optional<std::uint32_t> cell)
    -> std::expected<SignatureVerifier, KeyTableError> {
    if (!cell) {
        return SignatureVerifier::create(keys);
    }
    return SignatureVerifier::create(keys, CellTrust{.cell_id = *cell});
}

auto install_cell_key_frame(SignatureVerifier& verifier, std::span<const std::byte> frame)
    -> std::expected<InstallResult, CertificateError> {
    wire::Reader r{frame};
    const auto magic = r.le32();
    if (magic && *magic == proto::cell_key_revocations_magic) {
        return verifier.install_revocations(frame);
    }
    // Anything else is tried as a certificate, whose decoder refuses it.
    return verifier.install_certificate(frame);
}

auto cell_key_status(const std::expected<InstallResult, CertificateError>& r) -> helm::oar::Status {
    if (r) {
        return helm::oar::Status::ok;
    }
    switch (r.error()) {
        case CertificateError::no_cell_trust:
            return helm::oar::Status::unsupported;
        case CertificateError::undecodable:
            return helm::oar::Status::bad_request;
        default:
            return helm::oar::Status::failed;
    }
}

auto cell_key_sink(std::shared_ptr<SignatureVerifier> verifier)
    -> std::function<helm::oar::Status(std::span<const std::byte>)> {
    return [v = std::move(verifier)](std::span<const std::byte> frame) {
        return cell_key_status(install_cell_key_frame(*v, frame));
    };
}

auto mailbox_status(const std::expected<InstallResult, CertificateError>& r)
    -> helm::mailbox::Status {
    using helm::mailbox::Status;
    if (r) {
        return Status::ok;
    }
    switch (r.error()) {
        case CertificateError::no_cell_trust:
            return Status::unsupported;
        case CertificateError::undecodable:
        case CertificateError::invalid_key:
            return Status::malformed;
        case CertificateError::not_a_root_key:
        case CertificateError::bad_signature:
            return Status::bad_signature;
        case CertificateError::wrong_cell:
        case CertificateError::key_id_collision:
        case CertificateError::expired:
        case CertificateError::revoked:
        case CertificateError::stale:
        case CertificateError::table_full:
            return Status::conflict;
    }
    return Status::internal_error;
}

auto CellKeyReceiver::chunk(const helm::mailbox::CellKeyChunk& c) -> helm::mailbox::Status {
    ++_stats.chunks;
    if (c.offset == 0) {
        _buffer.clear();
        _buffer.reserve(c.total);
        _total = c.total;
    } else if (_total == 0 || c.total != _total || c.offset != _buffer.size()) {
        _buffer.clear();
        _total = 0;
        ++_stats.transfers_aborted;
        return helm::mailbox::Status::malformed;
    }
    const auto bytes = c.chunk_bytes();
    _buffer.insert(_buffer.end(), bytes.begin(), bytes.end());
    if (_buffer.size() < _total) {
        return helm::mailbox::Status::ok;
    }
    const auto frame = std::exchange(_buffer, {});
    _total = 0;
    const auto r = install_cell_key_frame(*_verifier, frame);
    if (!r) {
        ++_stats.refused;
    } else if (*r == InstallResult::installed) {
        ++_stats.installed;
    } else {
        ++_stats.redelivered;
    }
    return mailbox_status(r);
}

}  // namespace ak::hull
