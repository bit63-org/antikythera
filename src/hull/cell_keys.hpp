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

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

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

}  // namespace ak::hull
