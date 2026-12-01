// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// MailboxTransport: how hull's MailboxClient reaches helm's mailbox
// (.kiro/specs/dpu-profiles/ task 2, Requirements 1.2 and 1.4).
//
// The mailbox protocol (helm/mailbox.hpp) is the same on every profile:
// three 256-byte slots, a command doorbell helm advances once per command,
// and a response and an event doorbell hull rings after filling a slot.
// Only how slots and doorbells move differs:
//
//   MmioTransport    BAR0 registers through an MmioWindow (backplane,
//                    harbor's vfio-user function, BlueField-3)
//   EthernetMailbox  frames on the host port (BlueField-2; task 3)
//
// MailboxClient keeps everything above that: the doorbell baseline, one
// copy of the command slot, authentication, and exactly one answer per
// command.

#include <cstddef>
#include <cstdint>
#include <expected>

#include "helm/mailbox.hpp"

namespace ak::hull {

// Aligned 32-bit MMIO into the mailbox's BAR0. Offsets are byte offsets
// that are multiples of four and inside helm::mailbox::reg::bar0_size.
class MmioWindow {
public:
    MmioWindow() = default;
    MmioWindow(const MmioWindow&) = delete;
    auto operator=(const MmioWindow&) -> MmioWindow& = delete;
    MmioWindow(MmioWindow&&) = delete;
    auto operator=(MmioWindow&&) -> MmioWindow& = delete;
    virtual ~MmioWindow() = default;

    [[nodiscard]] virtual auto read32(std::size_t offset) -> std::uint32_t = 0;
    virtual auto write32(std::size_t offset, std::uint32_t value) -> void = 0;
};

enum class AttachError : std::uint8_t {
    bad_magic,    // BAR0 does not hold a mailbox (wrong function, or not yet up)
    bad_version,  // the device speaks another protocol version
};

[[nodiscard]] auto to_string(AttachError e) noexcept -> const char*;

// The two slots hull writes.
enum class HullSlot : std::uint8_t {
    response,  // RSP_SLOT, then RSP_DOORBELL
    event,     // EVT_SLOT, then EVT_DOORBELL
};

class MailboxTransport {
public:
    MailboxTransport() = default;
    MailboxTransport(const MailboxTransport&) = delete;
    auto operator=(const MailboxTransport&) -> MailboxTransport& = delete;
    MailboxTransport(MailboxTransport&&) = delete;
    auto operator=(MailboxTransport&&) -> MailboxTransport& = delete;
    virtual ~MailboxTransport() = default;

    // Checks that the other end is a mailbox speaking this protocol
    // version.
    [[nodiscard]] virtual auto attach() -> std::expected<void, AttachError> = 0;
    // The command doorbell as helm last advanced it. It changes once per
    // command helm posts; hull compares it for change, not order.
    [[nodiscard]] virtual auto command_doorbell() -> std::uint32_t = 0;
    // A copy of the command slot. MailboxClient takes it once per
    // doorbell change and parses only the copy.
    [[nodiscard]] virtual auto read_command() -> helm::mailbox::Slot = 0;
    // Puts every byte of `slot` in the response or event slot, so nothing
    // of an earlier message survives (helm Requirement 1.4), then rings
    // that slot's doorbell.
    virtual auto send(HullSlot which, const helm::mailbox::Slot& slot) -> void = 0;
};

// The BAR0 register file through aligned 32-bit accesses.
class MmioTransport final : public MailboxTransport {
public:
    explicit MmioTransport(MmioWindow& mmio) noexcept : _mmio{&mmio} {}

    [[nodiscard]] auto attach() -> std::expected<void, AttachError> override;
    [[nodiscard]] auto command_doorbell() -> std::uint32_t override;
    [[nodiscard]] auto read_command() -> helm::mailbox::Slot override;
    auto send(HullSlot which, const helm::mailbox::Slot& slot) -> void override;

private:
    MmioWindow* _mmio;
};

}  // namespace ak::hull
