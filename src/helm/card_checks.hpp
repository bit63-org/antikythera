// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The BlueField card's own checks (.kiro/specs/bluefield2-control-card/
// Requirements 1 and 2, task 2), run on every card boot before helm
// serves anything:
//
//   CardChecks       what the card is: its CPU mode (DPU mode is required,
//                    Requirement 1.1), whether its Arm cores have the
//                    cryptography extensions oar-blk's XTS needs (1.2), and
//                    the identity fields hardware_identity reports (1.3).
//   HostRestrictionControl
//                    applies host restriction (no rshim, tracer, counter
//                    reads or port ownership for the host) and reads it
//                    back (Requirement 2.1, 2.2).
//   run_card_gate    runs both and decides: serve (boot the host, open the
//                    mailbox, enroll) only on a card in DPU mode whose
//                    restriction was read back as restricted; oar-blk only
//                    with the crypto extensions besides. Every failed check
//                    becomes a host fault for the controller.
//
// Two implementations of each:
//
//   bluefield2   the card's own tools, through helm's CommandRunner:
//                `mlxconfig -d DEV q INTERNAL_CPU_MODEL` for the mode,
//                `mlxprivhost -d DEV r --disable_rshim --disable_tracer
//                --disable_counter_rd --disable_port_owner` to restrict and
//                `mlxprivhost -d DEV q` to read back, `flint -d DEV q` for
//                the PSID and NIC firmware, `mlxvpd -d DEV` for the model
//                and serial, `bfver` for ATF and UEFI, `virtnet version`
//                for the virtio-net emulation (dpu-profiles Requirement
//                6.5: without it guest NICs are ConnectX VFs), and
//                /proc/cpuinfo for the extensions. The output formats are NVIDIA's as
//                documented for MLNX_OFED / DOCA on BlueField-2; bench run
//                1 (task 13) checks them on the pinned firmware.
//   harbor       files the test controls (Requirement 9.4): a facts file
//                of `key value` lines and a restriction file holding
//                `restricted` or `unrestricted`, so harbor runs both the
//                serving path and every refusal.
//
// Restriction is applied and read back on every card boot, whether or not
// the firmware keeps it across power cycles (design open question 2): the
// card's state, not a stored flag, is what helm trusts.

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "helm/host_firmware_policy.hpp"
#include "helm/host_power.hpp"
#include "proto/report.hpp"

namespace ak::helm {

enum class CardCheckError : std::uint8_t {
    tool_failed,  // a tool could not run, timed out or exited non-zero
    bad_output,   // its output did not hold what was asked
    unreadable,   // a file could not be read
};

[[nodiscard]] auto to_string(CardCheckError e) noexcept -> std::string_view;

// What the card is, as read on this boot.
struct CardFacts {
    proto::CardMode mode{proto::CardMode::nic};
    bool crypto{false};  // aes, pmull and sha2 on every core
    // Secure Boot enforcing with our keys enrolled: SecureBoot 1 and
    // SetupMode 0 (Requirement 5.3; the controller refuses a card
    // without it).
    bool secure_boot{false};
    // The debug image (ak.debug on its signed command line; Requirement
    // 4.2: enrollment refuses it outside a bench cell).
    bool debug_image{false};
    proto::IdentityText model{};
    proto::IdentityText psid{};
    proto::IdentityText serial{};
    proto::IdentityText nic_firmware{};
    proto::IdentityText atf{};
    proto::IdentityText uefi{};
    // The virtio-net emulation controller's version; empty without it
    // (the controller is not running, or this BlueField OS has none), so
    // guest NICs are ConnectX VFs (dpu-profiles Requirement 6.5).
    proto::IdentityText emulation{};
    friend auto operator==(const CardFacts&, const CardFacts&) -> bool = default;
};

class CardChecks {
public:
    CardChecks() = default;
    CardChecks(const CardChecks&) = delete;
    auto operator=(const CardChecks&) -> CardChecks& = delete;
    CardChecks(CardChecks&&) = delete;
    auto operator=(CardChecks&&) -> CardChecks& = delete;
    virtual ~CardChecks() = default;

    [[nodiscard]] virtual auto read() -> std::expected<CardFacts, CardCheckError> = 0;
};

class HostRestrictionControl {
public:
    HostRestrictionControl() = default;
    HostRestrictionControl(const HostRestrictionControl&) = delete;
    auto operator=(const HostRestrictionControl&) -> HostRestrictionControl& = delete;
    HostRestrictionControl(HostRestrictionControl&&) = delete;
    auto operator=(HostRestrictionControl&&) -> HostRestrictionControl& = delete;
    virtual ~HostRestrictionControl() = default;

    // Restricts the host. A failure here is not final: read_back() decides.
    [[nodiscard]] virtual auto apply() -> std::expected<void, CardCheckError> = 0;
    // The restriction as the card reports it now; unknown when it cannot
    // be read.
    [[nodiscard]] virtual auto read_back() -> proto::HostRestriction = 0;
};

// ---- parsers (the bluefield2 tools' output) ------------------------------------

// Every "Features" line of /proc/cpuinfo lists aes, pmull and sha2. False
// with no Features line (an x86 or unreadable cpuinfo).
[[nodiscard]] auto has_arm_crypto(std::string_view cpuinfo) -> bool;
// INTERNAL_CPU_MODEL's value in `mlxconfig q` output: EMBEDDED_CPU(1) is
// DPU mode, SEPARATED_HOST(0) or anything else is not.
[[nodiscard]] auto parse_cpu_model(std::string_view mlxconfig)
    -> std::expected<proto::CardMode, CardCheckError>;
// `mlxprivhost q`: restricted only with level RESTRICTED and each of
// disable_rshim, disable_tracer, disable_counter_rd and disable_port_owner
// TRUE; unrestricted when the output says otherwise; unknown when a field
// is missing.
[[nodiscard]] auto parse_privhost(std::string_view mlxprivhost) -> proto::HostRestriction;
// The value of a `Key:   value` line (flint q, bfver), or of a `KEY  Name
// ...  value` row (mlxvpd), trimmed. nullopt when the key is absent.
[[nodiscard]] auto colon_field(std::string_view text, std::string_view key)
    -> std::optional<std::string>;
[[nodiscard]] auto vpd_field(std::string_view mlxvpd, std::string_view keyword)
    -> std::optional<std::string>;

// ---- bluefield2 ----------------------------------------------------------------

struct Bluefield2CardConfig {
    std::string device;  // the mst device, e.g. /dev/mst/mt41686_pciconf0
    std::filesystem::path cpuinfo{"/proc/cpuinfo"};
    std::filesystem::path cmdline{"/proc/cmdline"};
    std::filesystem::path efivars{"/sys/firmware/efi/efivars"};
    std::chrono::milliseconds timeout{std::chrono::seconds{30}};
};

// The secure_boot fact from the boot variables: nullopt when neither
// variable exists (no UEFI, or the firmware does not support Secure
// Boot), else SecureBoot == 1 and SetupMode == 0.
class EfiVariables;
[[nodiscard]] auto read_secure_boot(EfiVariables& vars) -> std::optional<bool>;
// The first version number (digits and dots, starting with a digit) in
// `virtnet version`'s output; empty when there is none.
[[nodiscard]] auto parse_virtnet_version(std::string_view output) -> std::string;
// True when the command line has the word ak.debug.
[[nodiscard]] auto cmdline_debug(std::string_view cmdline) -> bool;

class Bluefield2CardChecks final : public CardChecks {
public:
    // `runner` is not owned and must outlive this.
    Bluefield2CardChecks(Bluefield2CardConfig config, CommandRunner& runner);
    [[nodiscard]] auto read() -> std::expected<CardFacts, CardCheckError> override;

private:
    Bluefield2CardConfig _config;
    CommandRunner* _runner;
    auto output(std::vector<std::string> argv) -> std::expected<std::string, CardCheckError>;
};

class MlxHostRestriction final : public HostRestrictionControl {
public:
    MlxHostRestriction(Bluefield2CardConfig config, CommandRunner& runner);
    [[nodiscard]] auto apply() -> std::expected<void, CardCheckError> override;
    [[nodiscard]] auto read_back() -> proto::HostRestriction override;

private:
    Bluefield2CardConfig _config;
    CommandRunner* _runner;
};

// ---- harbor --------------------------------------------------------------------

// `key value` lines: mode dpu|nic, crypto, secure_boot and debug_image
// yes|no (absent: no), and model, psid, serial,
// nic_firmware, atf, uefi (text, the rest of the line). Unknown keys and
// `#` comments are ignored; a missing mode is bad_output.
[[nodiscard]] auto parse_card_facts(std::string_view text)
    -> std::expected<CardFacts, CardCheckError>;

class FileCardChecks final : public CardChecks {
public:
    explicit FileCardChecks(std::filesystem::path path) : _path{std::move(path)} {}
    [[nodiscard]] auto read() -> std::expected<CardFacts, CardCheckError> override;

private:
    std::filesystem::path _path;
};

// apply() changes nothing: the test decides what read_back() finds.
class FileHostRestriction final : public HostRestrictionControl {
public:
    explicit FileHostRestriction(std::filesystem::path path) : _path{std::move(path)} {}
    [[nodiscard]] auto apply() -> std::expected<void, CardCheckError> override { return {}; }
    [[nodiscard]] auto read_back() -> proto::HostRestriction override;

private:
    std::filesystem::path _path;
};

// ---- the gate ------------------------------------------------------------------

struct CardGate {
    std::optional<CardFacts> facts;  // nullopt: the card could not be read
    std::optional<CardCheckError> facts_error;
    proto::HostRestriction restriction{proto::HostRestriction::unknown};
    // The host firmware policy, read through the BMC (Requirement 3.2,
    // task 3). nullopt: not checked here (no BMC configured).
    std::optional<FirmwareCheck> firmware;

    // The card itself may run helm and enroll (Requirements 1.1, 2.2).
    [[nodiscard]] auto card_ok() const noexcept -> bool {
        return facts && facts->mode == proto::CardMode::dpu &&
               restriction == proto::HostRestriction::restricted;
    }
    // Boot the host and open the mailbox: the card is fine and the host's
    // firmware matches the policy. A firmware difference still enrolls,
    // so the controller can send a signed apply (Requirement 3.2).
    [[nodiscard]] auto serve() const noexcept -> bool {
        return card_ok() && (!firmware || firmware->ok());
    }
    // Start or attach oar-blk (Requirement 1.2).
    [[nodiscard]] auto blk_allowed() const noexcept -> bool { return serve() && facts->crypto; }
    // One host fault per failed check, for the controller (slot 0xFF:
    // helm's own board).
    [[nodiscard]] auto faults() const -> std::vector<proto::HostFaultReport>;
    // The hardware_identity entry for this card, with `use`. Slot, image
    // digest and emulation stay empty until the card image (tasks 5-6)
    // fills them. nullopt when the facts could not be read.
    [[nodiscard]] auto identity(proto::CardUse use) const -> std::optional<proto::IdentityCard>;
};

// Restricts the host, reads the restriction back and reads the card.
[[nodiscard]] auto run_card_gate(CardChecks& checks, HostRestrictionControl& restriction)
    -> CardGate;

}  // namespace ak::helm
