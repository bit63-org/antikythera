// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Wiring delegated cell keys (kythira .kiro/specs/fleet-cells/
// Requirement 5) into a process that verifies controller signatures: the
// shared --cell-id option, building the verifier with or without a
// CellTrust, and the OarLink sink that installs the cell key frames helm
// forwards (helm::OarHandler::set_cell_key_sink).
//
// A process started without --cell-id builds a plain verifier: its root
// keys verify everything, and cell key frames are answered unsupported.
// With --cell-id N (0 for a deployment with no cells) it accepts certified
// keys for cell N and the regional network key.
//
// hull-agent takes the same frames over the mailbox (CELL_KEY_CHUNK, a
// helm command) through a CellKeyReceiver.

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "helm/mailbox.hpp"
#include "helm/oar_protocol.hpp"
#include "hull/signature_verifier.hpp"

namespace ak::hull {

inline constexpr std::string_view cell_id_option = "--cell-id";

// --cell-id N (decimal or 0x hex, 32 bits). Empty when `flag` is not it;
// false when its value is bad; true when it was taken into `out`.
[[nodiscard]] auto parse_cell_option(std::string_view flag, std::string_view value,
                                     std::optional<std::uint32_t>& out) -> std::optional<bool>;

// A verifier over `keys`, delegating to `cell`'s keys when one is given.
[[nodiscard]] auto make_controller_verifier(std::span<const ControllerKey> keys,
                                            std::optional<std::uint32_t> cell)
    -> std::expected<SignatureVerifier, KeyTableError>;

// Installs a CellKeyCertificate or CellKeyRevocations (told apart by its
// magic) into `verifier`.
auto install_cell_key_frame(SignatureVerifier& verifier, std::span<const std::byte> frame)
    -> std::expected<InstallResult, CertificateError>;

// The OarLink answer for an install: ok for installed or redelivered,
// unsupported without a CellTrust, bad_request for a frame that does not
// decode, failed for one refused (signature, cell, window, revoked, stale).
[[nodiscard]] auto cell_key_status(const std::expected<InstallResult, CertificateError>& r)
    -> helm::oar::Status;

// A sink for helm::OarHandler::set_cell_key_sink over `verifier`.
[[nodiscard]] auto cell_key_sink(std::shared_ptr<SignatureVerifier> verifier)
    -> std::function<helm::oar::Status(std::span<const std::byte>)>;

struct CellKeyReceiverStats {
    std::uint64_t chunks{0};
    std::uint64_t transfers_aborted{0};  // a gap, a changed total, a stray continuation
    std::uint64_t installed{0};          // new or replacing (InstallResult::installed)
    std::uint64_t redelivered{0};        // exactly what was held
    std::uint64_t refused{0};            // the verifier refused the frame
};

// hull-agent's end of CELL_KEY_CHUNK: reassembles one frame at a time, in
// the STANDING_CHUNK rules (offset 0 starts a transfer, anything but the
// exact continuation aborts it), and installs it into the verifier.
class CellKeyReceiver {
public:
    explicit CellKeyReceiver(SignatureVerifier& verifier) noexcept : _verifier{&verifier} {}

    // The answer to the chunk: ok until the frame is complete, then the
    // install's (mailbox_status).
    auto chunk(const helm::mailbox::CellKeyChunk& c) -> helm::mailbox::Status;

    [[nodiscard]] auto stats() const noexcept -> const CellKeyReceiverStats& { return _stats; }

private:
    SignatureVerifier* _verifier;
    std::vector<std::byte> _buffer;
    std::uint32_t _total{0};
    CellKeyReceiverStats _stats;
};

// The mailbox answer for an install: ok for installed or redelivered,
// unsupported without a CellTrust, malformed for a frame that does not
// decode or a key OpenSSL refuses, bad_signature for one no root key
// signed, conflict for one refused by the trust rules (cell, window,
// revoked, stale, a full table).
[[nodiscard]] auto mailbox_status(const std::expected<InstallResult, CertificateError>& r)
    -> helm::mailbox::Status;

}  // namespace ak::hull
