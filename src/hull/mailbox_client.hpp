// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// MailboxClient: the agent's end of the control mailbox
// (.kiro/specs/hull-host-agent/ task 4, Requirements 3 and 4).
//
// It reaches helm through a MailboxTransport (mailbox_transport.hpp): BAR0
// through an MmioWindow of aligned 32-bit accesses (VfioMailbox maps the
// real one; tests and the fuzzer substitute memory or helm's
// MailboxDevice), or another transport a profile needs. On every
// interrupt, or whenever the agent's loop calls service(), it:
//
//   1. reads CMD_DOORBELL and stops if it has not changed since the last
//      command it took (a spurious or repeated interrupt);
//   2. copies CMD_SLOT out once (on BAR0, with 64 32-bit reads) into a
//      local Slot (3.4) -- nothing is ever parsed in place in device memory;
//   3. authenticates the copy (decode, signature, sequence; command_auth.hpp),
//      or, for helm's own STANDING_CHUNK, STANDING_START and CELL_KEY_CHUNK,
//      decodes it and checks the server it names (StandingStarts and
//      CellKeyReceiver verify the controller's signature over the frame
//      they carry);
//   4. decodes and validates the body;
//   5. hands the command to the CommandHandler, and
//   6. writes exactly one response into RSP_SLOT with 32-bit writes, then
//      rings RSP_DOORBELL.
//
// Rejections answer too (malformed, wrong_server, bad_signature,
// stale_sequence, unsupported), so helm's router never waits out its timeout on a command
// hull refused. The exception is a slot so broken that it names no command
// type: there is nothing a response could name, so it is only counted.
//
// The doorbell baseline is the value the doorbell holds at attach(): a
// command already in CMD_SLOT before the agent looked is never acted on
// (after an agent restart it may be one the previous run already executed,
// and the sequence floor may not survive the restart). helm's router times
// it out and the controller retries with a new sequence number.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <vector>

#include "helm/mailbox.hpp"
#include "proto/helm_group.hpp"
#include "proto/host_lifecycle.hpp"
#include "hull/command_auth.hpp"
#include "hull/mailbox_transport.hpp"
#include "hull/sequence_tracker.hpp"
#include "hull/signature_verifier.hpp"

namespace ak::hull {

class CellKeyReceiver;
class StandingStarts;

// What the agent did with an authenticated, well-formed command.
struct CommandOutcome {
    helm::mailbox::Status status{helm::mailbox::Status::ok};
    // Only on an ok reply to LIST_VMS or VM_STATUS (mailbox.hpp, Response).
    std::vector<std::byte> payload;
};

class CommandHandler {
public:
    CommandHandler() = default;
    CommandHandler(const CommandHandler&) = delete;
    auto operator=(const CommandHandler&) -> CommandHandler& = delete;
    CommandHandler(CommandHandler&&) = delete;
    auto operator=(CommandHandler&&) -> CommandHandler& = delete;
    virtual ~CommandHandler() = default;

    // `body` is decode_body(msg), already validated. Long operations answer
    // `accepted` and report completion later with MailboxClient::send_event.
    virtual auto handle(const helm::mailbox::Message& msg, const helm::mailbox::Body& body)
        -> CommandOutcome = 0;
};

// Where a verified helm_group record goes on `kvm` (helm-kvm-guests
// task 5): HelmSupervisor. The client has checked that the relayed frame
// names this server and that its signature verifies under a controller
// key; the handler decides the rest (version, size, images).
class HelmGroupHandler {
public:
    HelmGroupHandler() = default;
    HelmGroupHandler(const HelmGroupHandler&) = delete;
    auto operator=(const HelmGroupHandler&) -> HelmGroupHandler& = delete;
    HelmGroupHandler(HelmGroupHandler&&) = delete;
    auto operator=(HelmGroupHandler&&) -> HelmGroupHandler& = delete;
    virtual ~HelmGroupHandler() = default;

    [[nodiscard]] virtual auto apply_group(const proto::HelmGroup& group)
        -> helm::mailbox::Status = 0;
    // HELM_HANDOVER (task 5b): the active guest handed over to a standby
    // on `image`. A handler without planned handovers refuses it.
    [[nodiscard]] virtual auto handover_ready(const proto::ImageDigest& /*image*/)
        -> helm::mailbox::Status {
        return helm::mailbox::Status::unsupported;
    }
};

// Where a verified host_power record goes on `kvm` (helm-kvm-guests
// Requirement 9.2, task 11): HullPower. The client has checked that the
// relayed frame names this server, that its signature verifies under a
// controller key, and that its seq is above the sequence floor it shares
// with signed commands (the record's seq is in the envelope space).
class HostPowerHandler {
public:
    HostPowerHandler() = default;
    HostPowerHandler(const HostPowerHandler&) = delete;
    auto operator=(const HostPowerHandler&) -> HostPowerHandler& = delete;
    HostPowerHandler(HostPowerHandler&&) = delete;
    auto operator=(HostPowerHandler&&) -> HostPowerHandler& = delete;
    virtual ~HostPowerHandler() = default;

    [[nodiscard]] virtual auto apply_power(const proto::HostPower& order)
        -> helm::mailbox::Status = 0;
};

// Where HELM_DISK_BOOT goes on `kvm` (helm-kvm-guests task 5b):
// HelmDiskBoot (hull/helm_disk_boot.hpp), over the host's UEFI variables.
// Its answer is the whole reply: ok carries a HelmDiskBootState payload.
class HelmDiskBootHandler {
public:
    HelmDiskBootHandler() = default;
    HelmDiskBootHandler(const HelmDiskBootHandler&) = delete;
    auto operator=(const HelmDiskBootHandler&) -> HelmDiskBootHandler& = delete;
    HelmDiskBootHandler(HelmDiskBootHandler&&) = delete;
    auto operator=(HelmDiskBootHandler&&) -> HelmDiskBootHandler& = delete;
    virtual ~HelmDiskBootHandler() = default;

    [[nodiscard]] virtual auto helm_disk_boot(const helm::mailbox::HelmDiskBoot& request)
        -> CommandOutcome = 0;
};

struct MailboxClientStats {
    std::uint64_t commands{0};         // reached the handler
    std::uint64_t signed_accepted{0};  // signed commands whose signature and sequence passed
    std::uint64_t malformed{0};
    std::uint64_t bad_signature{0};
    std::uint64_t replayed{0};
    std::uint64_t wrong_server{0};
    std::uint64_t unsupported{0};
    std::uint64_t unanswerable{0};  // no command type to answer for
    std::uint64_t spurious{0};      // service() with an unchanged doorbell
    std::uint64_t events{0};
};

class MailboxClient {
public:
    // `server_id` is this server's provisioned identity (mailbox protocol
    // v3): commands naming another server are refused with wrong_server.
    MailboxClient(MailboxTransport& transport, helm::mailbox::ServerId server_id,
                  const SignatureVerifier& verifier, SequenceTracker& sequence,
                  CommandHandler& handler) noexcept
        : _transport{&transport},
          _server_id{server_id},
          _verifier{&verifier},
          _sequence{&sequence},
          _handler{&handler} {}

    // Over BAR0: the client keeps its own MmioTransport over `mmio`.
    MailboxClient(MmioWindow& mmio, helm::mailbox::ServerId server_id,
                  const SignatureVerifier& verifier, SequenceTracker& sequence,
                  CommandHandler& handler) noexcept
        : _mmio{std::in_place, mmio},
          _transport{&*_mmio},
          _server_id{server_id},
          _verifier{&verifier},
          _sequence{&sequence},
          _handler{&handler} {}

    // It may hold the transport it points at, so it stays where it is.
    MailboxClient(const MailboxClient&) = delete;
    auto operator=(const MailboxClient&) -> MailboxClient& = delete;
    MailboxClient(MailboxClient&&) = delete;
    auto operator=(MailboxClient&&) -> MailboxClient& = delete;
    ~MailboxClient() = default;

    // Where helm's STANDING_CHUNK and STANDING_START go (not owned). With
    // none they are answered `unsupported`. The first signed command
    // accepted closes it (StandingStarts::close).
    auto set_standing_starts(StandingStarts* standing) noexcept -> void { _standing = standing; }

    // Where helm's CELL_KEY_CHUNK goes (not owned; kythira fleet-cells
    // Requirement 5). With none it is answered `unsupported`.
    auto set_cell_keys(CellKeyReceiver* cell_keys) noexcept -> void { _cell_keys = cell_keys; }

    // Where helm's HELM_GROUP relays go (not owned; helm-kvm-guests task
    // 5). With none they are answered `unsupported`.
    auto set_helm_group(HelmGroupHandler* handler) noexcept -> void { _helm_group = handler; }

    // Where helm's HOST_POWER relays go (not owned; helm-kvm-guests task
    // 11). With none they are answered `unsupported`.
    auto set_host_power(HostPowerHandler* handler) noexcept -> void { _host_power = handler; }
    auto set_helm_disk_boot(HelmDiskBootHandler* handler) noexcept -> void {
        _helm_disk_boot = handler;
    }

    // Checks the transport (on BAR0, MAGIC and VERSION) and takes the
    // doorbell baseline.
    [[nodiscard]] auto attach() -> std::expected<void, AttachError>;

    // Takes at most one new command; true if there was one (answered or
    // counted). Call it on every MSI-X interrupt; calling it without one is
    // harmless.
    auto service() -> bool;

    // Sends an event (on BAR0, into EVT_SLOT and rings EVT_DOORBELL). False if `body`
    // is not an event.
    auto send_event(const helm::mailbox::Body& body) -> bool;

    [[nodiscard]] auto stats() const noexcept -> const MailboxClientStats& { return _stats; }

private:
    auto service_helm_command(const helm::mailbox::Message& msg) -> void;
    auto respond(std::uint64_t in_reply_to, helm::mailbox::Type command,
                 const CommandOutcome& outcome) -> void;
    auto write_slot(HullSlot which, const helm::mailbox::Body& body) -> void;

    std::optional<MmioTransport> _mmio;  // when constructed over an MmioWindow
    MailboxTransport* _transport;
    helm::mailbox::ServerId _server_id;
    const SignatureVerifier* _verifier;
    SequenceTracker* _sequence;
    CommandHandler* _handler;
    StandingStarts* _standing{nullptr};
    CellKeyReceiver* _cell_keys{nullptr};
    HelmGroupHandler* _helm_group{nullptr};
    HostPowerHandler* _host_power{nullptr};
    HelmDiskBootHandler* _helm_disk_boot{nullptr};
    std::uint32_t _last_doorbell{0};
    std::uint64_t _next_seq{1};  // header seq of hull's responses and events
    MailboxClientStats _stats;
};

}  // namespace ak::hull
