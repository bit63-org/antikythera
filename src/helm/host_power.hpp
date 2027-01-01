// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Host power through the server's BMC (.kiro/specs/dpu-profiles/
// Requirement 3, design "Host power and boot on a BlueField-2"; task 4).
//
// A DPU cannot hold the host in reset the way the backplane's PERST# and
// PWR_EN lines do, so on a DPU profile helm powers the host off and on
// through the BMC instead:
//
//   HostPower      the profile interface: the host's power state, power on
//                  (after asking the firmware to boot from helm, so the host
//                  only ever boots what helm serves), power off at once,
//                  restart, and graceful shutdown. Each action first reads
//                  the state and does nothing if the host is already there:
//                  BMCs answer "already on" with an error, and helm's
//                  sequencer holds an already-held host on every boot.
//   RedfishPower   DMTF Redfish over HTTPS: PowerState from the
//                  ComputerSystem, ComputerSystem.Reset (On, ForceOff,
//                  ForceRestart, GracefulShutdown), and a one-shot
//                  Boot.BootSourceOverrideTarget = UefiHttp before every
//                  power-on and restart. The system is configured or, when
//                  the BMC lists exactly one, discovered. A BMC that lists
//                  the allowed override targets without UefiHttp is refused
//                  (no_http_boot) rather than booted from its own disks.
//   IpmiPower      the fallback for BMCs without Redfish: ipmitool over
//                  IPMI 2.0 lanplus (`chassis power`, `chassis bootdev pxe
//                  options=efiboot`). IPMI has no HTTP boot device, so the
//                  host's firmware must try UEFI HTTP in its network boot;
//                  the password reaches ipmitool through IPMI_PASSWORD
//                  (`-E`), never its command line.
//   BmcBackplane   a Backplane whose host power is a HostPower, so the
//                  PowerSequencer, cold start's staggered power-on and the
//                  daemon's enrollment gate drive the BMC unchanged. A held
//                  host is a host that is powered off: an unenrolled helm
//                  boots with release_host false, which powers the host off
//                  (Requirement 3.2). A DPU profile has no backplane slots.
//
// The BMC's credentials live in helm's sealed store (Requirement 3.3) as
// the object "helm.bmc-credentials"; seal_bmc_credentials and
// load_bmc_credentials keep them there. BmcCredentials wipes its password
// when destroyed or moved from, and every request that carried it is wiped
// once sent.
//
// TLS to the BMC (TlsTransport) is TLS 1.2 or later and verifies the BMC
// either against a CA file, with the BMC's name or address checked, or
// against a SHA-256 pin of its certificate (most BMCs carry a self-signed
// one). One of the two is required: helm never talks to a BMC it has not
// authenticated, because the BMC can power the host and reach its memory
// (Requirement 3.4: the BMC is inside the trust boundary).
//
// Not thread-safe: helm's daemon drives power from one thread.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "helm/power_sequencer.hpp"
#include "helm/redfish.hpp"
#include "helm/sealed_store.hpp"

namespace ak::helm {

enum class HostPowerState : std::uint8_t {
    off,
    on,
    powering_on,
    powering_off,
    paused,
};

[[nodiscard]] auto to_string(HostPowerState s) noexcept -> const char*;

enum class PowerError : std::uint8_t {
    bad_config,      // no BMC trust anchor, a CA file that does not load, or a bad field
    unreachable,     // the BMC's name did not resolve, or TCP did not connect
    tls,             // the handshake failed, or the certificate did not verify or match the pin
    timed_out,       // the BMC or the tool did not finish in time
    denied,          // 401 or 403: wrong credentials, or not allowed
    no_system,       // 404, or no single ComputerSystem to discover
    refused,         // any other 4xx (412 when the ETag moved, 409 when busy)
    bmc_error,       // 5xx
    bad_response,    // a reply that does not parse, or an unexpected status
    no_http_boot,    // the BMC does not allow UefiHttp as a boot override target
    tool_failed,     // ipmitool could not run or exited non-zero
    no_boot_option,  // a boot option helm named is not in the BMC's BootOptions or BootOrder
};

[[nodiscard]] auto to_string(PowerError e) noexcept -> const char*;

class HostPower {
public:
    HostPower() = default;
    HostPower(const HostPower&) = delete;
    auto operator=(const HostPower&) -> HostPower& = delete;
    HostPower(HostPower&&) = delete;
    auto operator=(HostPower&&) -> HostPower& = delete;
    virtual ~HostPower() = default;

    [[nodiscard]] virtual auto state() -> std::expected<HostPowerState, PowerError> = 0;
    // Boots from helm next (unless configured not to), then powers on.
    virtual auto power_on() -> std::expected<void, PowerError> = 0;
    // Powers off at once, with no shutdown (the host is held).
    virtual auto power_off() -> std::expected<void, PowerError> = 0;
    // Boots from helm next, then resets; powers on a host that is off.
    virtual auto restart() -> std::expected<void, PowerError> = 0;
    // Asks the host's OS to shut down (ACPI power button).
    virtual auto shutdown() -> std::expected<void, PowerError> = 0;
};

// Why the host last powered on, as its BMC says (bluefield2-control-card
// Requirement 3.5): after an AC loss the BMC's power restore policy
// started it.
enum class PowerOnReason : std::uint8_t {
    ac_restore,  // LastResetCause PowerRestorePolicy
    other,       // any other cause the BMC names
    unknown,     // the BMC does not say, or could not be read
};

// The host's BIOS settings through its BMC (bluefield2-control-card
// Requirement 3.2): read them, and stage changes for the host's next boot.
// Staging never reboots the host: that is the caller's to decide.
class HostBios {
public:
    HostBios() = default;
    HostBios(const HostBios&) = delete;
    auto operator=(const HostBios&) -> HostBios& = delete;
    HostBios(HostBios&&) = delete;
    auto operator=(HostBios&&) -> HostBios& = delete;
    virtual ~HostBios() = default;

    [[nodiscard]] virtual auto read_bios() -> std::expected<RedfishBios, PowerError> = 0;
    virtual auto stage_bios(std::span<const BiosSetting> settings)
        -> std::expected<void, PowerError> = 0;
    [[nodiscard]] virtual auto power_on_reason() -> PowerOnReason = 0;
};

// A host's UEFI boot order as its BMC keeps it (helm-kvm-guests task
// 10d): on firmware that rebuilds its BootOrder variable from its own
// settings, the helm disk's entries stay first only if they are first
// there too.
class HostBootOrder {
public:
    HostBootOrder() = default;
    HostBootOrder(const HostBootOrder&) = delete;
    auto operator=(const HostBootOrder&) -> HostBootOrder& = delete;
    HostBootOrder(HostBootOrder&&) = delete;
    auto operator=(HostBootOrder&&) -> HostBootOrder& = delete;
    virtual ~HostBootOrder() = default;

    // Puts the boot options with these display names first, in this
    // order. true: the order was changed; false: it already was so.
    virtual auto put_first(std::span<const std::string_view> names)
        -> std::expected<bool, PowerError> = 0;
};

// ---- the PowerSequencer's view ---------------------------------------------

// What holding the host means on a BMC-powered profile.
enum class HostHold : std::uint8_t {
    // Power the host off (dpu-profiles Requirement 3.2): helm is powered
    // apart from the host.
    power_off,
    // Leave it powered, in its own firmware (bluefield2-control-card
    // Requirement 3.1): helm runs on a card the host powers, so helm only
    // runs while the host is on, and a card boot is a host boot. Holding
    // changes nothing at the BMC; the host is parked because helm, its only
    // boot source, answers nothing on the host port. Releasing powers on a
    // host that is off and otherwise leaves it to the firmware's boot retry
    // (the R640 policy's BootSeqRetry), so a helm restart never resets a
    // running host. host_power `hold` restarts the host into its firmware
    // itself (task 4).
    park,
};

class BmcBackplane final : public Backplane {
public:
    // `power` must outlive the backplane.
    explicit BmcBackplane(HostPower& power, HostHold hold = HostHold::power_off) noexcept
        : _power{&power}, _hold{hold} {}

    // No slots on a DPU profile: refused, and never link-ready.
    auto set_slot_power(SlotNumber slot, bool on) -> bool override;
    auto link_ready(SlotNumber slot) -> bool override;
    // true: power_on() (a no-op on a host that is on); false: power_off(),
    // or nothing when parking.
    auto set_host_power(bool on) -> bool override;

    // Why the last set_host_power failed, if it did.
    [[nodiscard]] auto last_error() const noexcept -> std::optional<PowerError> {
        return _last_error;
    }

private:
    HostPower* _power;
    HostHold _hold;
    std::optional<PowerError> _last_error;
};

// A BlueField card's backplane: its slots are the data roles helm starts
// on the card itself (combined placement), its host is powered through the
// BMC. Neither is owned; both must outlive it.
class CardBackplane final : public Backplane {
public:
    CardBackplane(Backplane& slots, Backplane& host) noexcept : _slots{&slots}, _host{&host} {}

    auto set_slot_power(SlotNumber slot, bool on) -> bool override {
        return _slots->set_slot_power(slot, on);
    }
    auto link_ready(SlotNumber slot) -> bool override { return _slots->link_ready(slot); }
    auto set_host_power(bool on) -> bool override { return _host->set_host_power(on); }

private:
    Backplane* _slots;
    Backplane* _host;
};

// ---- credentials -------------------------------------------------------------

inline constexpr std::string_view bmc_credentials_object = "helm.bmc-credentials";
inline constexpr std::uint8_t bmc_credentials_version = 1;
inline constexpr std::size_t max_bmc_username = 64;
inline constexpr std::size_t max_bmc_password = 256;

// Overwrites every byte the string holds, up to its capacity, then clears it.
auto wipe_string(std::string& s) noexcept -> void;

struct BmcCredentials {
    std::string username;
    std::string password;

    BmcCredentials() = default;
    BmcCredentials(std::string user, std::string pass) noexcept
        : username{std::move(user)}, password{std::move(pass)} {}
    BmcCredentials(const BmcCredentials&) = delete;
    auto operator=(const BmcCredentials&) -> BmcCredentials& = delete;
    // Copies, then wipes the source: a moved std::string may leave its
    // short-string bytes behind.
    BmcCredentials(BmcCredentials&& other) noexcept;
    auto operator=(BmcCredentials&& other) noexcept -> BmcCredentials&;
    ~BmcCredentials() { wipe_string(password); }
};

enum class CredentialError : std::uint8_t {
    truncated,
    bad_version,
    too_long,  // a field over its maximum
    bad_text,  // empty username, a control byte, or ':' in the username
    trailing,  // bytes after the last field
    store,     // the sealed store failed
    file,      // the credentials file could not be read or removed
};

[[nodiscard]] auto to_string(CredentialError e) noexcept -> const char*;

// version u8 (1) | username_len u8 | username | password_len be16 | password
// The caller wipes the result.
[[nodiscard]] auto encode_bmc_credentials(const BmcCredentials& c)
    -> std::expected<std::vector<std::byte>, CredentialError>;
[[nodiscard]] auto decode_bmc_credentials(std::span<const std::byte> bytes)
    -> std::expected<BmcCredentials, CredentialError>;

auto seal_bmc_credentials(SealedStore& store, const BmcCredentials& c)
    -> std::expected<void, CredentialError>;
// nullopt: none stored.
[[nodiscard]] auto load_bmc_credentials(SealedStore& store)
    -> std::expected<std::optional<BmcCredentials>, CredentialError>;

// The operator's credentials file: the user on the first line, the
// password on the second, a final newline optional, nothing after it.
[[nodiscard]] auto parse_bmc_credentials_file(std::string_view text)
    -> std::expected<BmcCredentials, CredentialError>;
// When `path` exists: seals its credentials, overwrites the file with zeros
// and removes it, so they rest only in the sealed store (Requirement 3.3).
// true: imported; false: no file.
auto import_bmc_credentials(SealedStore& store, const std::filesystem::path& path)
    -> std::expected<bool, CredentialError>;

// ---- Redfish -----------------------------------------------------------------

// One request out, the whole reply back (the BMC closes the connection).
class HttpsTransport {
public:
    HttpsTransport() = default;
    HttpsTransport(const HttpsTransport&) = delete;
    auto operator=(const HttpsTransport&) -> HttpsTransport& = delete;
    HttpsTransport(HttpsTransport&&) = delete;
    auto operator=(HttpsTransport&&) -> HttpsTransport& = delete;
    virtual ~HttpsTransport() = default;

    [[nodiscard]] virtual auto exchange(std::string_view request)
        -> std::expected<std::vector<std::byte>, PowerError> = 0;
};

using CertificatePin = std::array<std::byte, 32>;  // SHA-256 of the DER certificate

struct BmcEndpoint {
    std::string host;  // DNS name or IP address on the control VLAN
    std::uint16_t port{443};
    std::string ca_file;                // verify the chain and the name, or
    std::optional<CertificatePin> pin;  // match the leaf certificate exactly
    std::chrono::milliseconds timeout{std::chrono::seconds{20}};  // per exchange
};

// "sha256:" and 64 hex digits, colons between byte pairs allowed.
[[nodiscard]] auto parse_certificate_pin(std::string_view text) -> std::optional<CertificatePin>;

// The Host header for an endpoint: the host, bracketed if IPv6, with
// ":port" unless 443.
[[nodiscard]] auto host_header(const BmcEndpoint& e) -> std::string;

class TlsTransport final : public HttpsTransport {
public:
    [[nodiscard]] static auto create(BmcEndpoint endpoint)
        -> std::expected<std::unique_ptr<TlsTransport>, PowerError>;

    TlsTransport(const TlsTransport&) = delete;
    auto operator=(const TlsTransport&) -> TlsTransport& = delete;
    TlsTransport(TlsTransport&&) = delete;
    auto operator=(TlsTransport&&) -> TlsTransport& = delete;
    ~TlsTransport() override;

    [[nodiscard]] auto exchange(std::string_view request)
        -> std::expected<std::vector<std::byte>, PowerError> override;

private:
    struct Context;
    TlsTransport(BmcEndpoint endpoint, std::unique_ptr<Context> ctx) noexcept;

    BmcEndpoint _endpoint;
    std::unique_ptr<Context> _ctx;
};

struct RedfishConfig {
    std::string host;    // the Host header (host_header())
    std::string system;  // e.g. /redfish/v1/Systems/System.Embedded.1; empty: discover
    bool http_boot{true};
};

class RedfishPower final : public HostPower, public HostBios, public HostBootOrder {
public:
    RedfishPower(RedfishConfig config, BmcCredentials credentials,
                 std::unique_ptr<HttpsTransport> transport) noexcept;

    [[nodiscard]] auto state() -> std::expected<HostPowerState, PowerError> override;
    auto power_on() -> std::expected<void, PowerError> override;
    auto power_off() -> std::expected<void, PowerError> override;
    auto restart() -> std::expected<void, PowerError> override;
    auto shutdown() -> std::expected<void, PowerError> override;

    // GET the system's Bios resource (its Bios link, else <system>/Bios).
    [[nodiscard]] auto read_bios() -> std::expected<RedfishBios, PowerError> override;
    // PATCH its settings object (as the last read named it, else
    // <bios>/Settings) with ApplyTime OnReset.
    auto stage_bios(std::span<const BiosSetting> settings)
        -> std::expected<void, PowerError> override;
    // From the system's LastResetCause.
    [[nodiscard]] auto power_on_reason() -> PowerOnReason override;
    // GET the system, its BootOptions collection and each option (at most
    // max_redfish_boot_order), then PATCH Boot.BootOrder with the system's ETag
    // when it changes.
    auto put_first(std::span<const std::string_view> names)
        -> std::expected<bool, PowerError> override;

    // The system path in use (after discovery), or empty.
    [[nodiscard]] auto system_path() const noexcept -> const std::string& { return _system; }

private:
    struct Fetched {
        RedfishSystem system;
        std::optional<std::string> etag;
    };

    auto call(HttpVerb verb, std::string_view path, std::string_view body,
              std::string_view if_match = {}) -> std::expected<HttpReply, PowerError>;
    auto discover() -> std::expected<void, PowerError>;
    auto fetch() -> std::expected<Fetched, PowerError>;
    auto boot_from_helm(const Fetched& f) -> std::expected<void, PowerError>;
    auto reset(std::string_view type) -> std::expected<void, PowerError>;

    RedfishConfig _config;
    BmcCredentials _credentials;
    std::unique_ptr<HttpsTransport> _transport;
    std::string _system;
    std::string _reset_target;
    std::string _bios;
    std::string _bios_settings;
};

// ---- IPMI ----------------------------------------------------------------------

struct ToolResult {
    int exit_code{0};
    std::string output;  // stdout, at most max_tool_output bytes
};

inline constexpr std::size_t max_tool_output = 64U * 1024U;

class CommandRunner {
public:
    CommandRunner() = default;
    CommandRunner(const CommandRunner&) = delete;
    auto operator=(const CommandRunner&) -> CommandRunner& = delete;
    CommandRunner(CommandRunner&&) = delete;
    auto operator=(CommandRunner&&) -> CommandRunner& = delete;
    virtual ~CommandRunner() = default;

    // Runs argv[0] (searched on PATH if it has no '/') with only PATH and
    // `env` in its environment.
    [[nodiscard]] virtual auto run(const std::vector<std::string>& argv,
                                   const std::vector<std::pair<std::string, std::string>>& env,
                                   std::chrono::milliseconds timeout)
        -> std::expected<ToolResult, PowerError> = 0;
};

// posix_spawn, stdout captured, stderr to /dev/null; SIGKILL at the timeout.
class SpawnRunner final : public CommandRunner {
public:
    [[nodiscard]] auto run(const std::vector<std::string>& argv,
                           const std::vector<std::pair<std::string, std::string>>& env,
                           std::chrono::milliseconds timeout)
        -> std::expected<ToolResult, PowerError> override;
};

// ipmitool's "Chassis Power is on|off", one line.
[[nodiscard]] auto parse_ipmi_power_status(std::string_view output)
    -> std::expected<HostPowerState, PowerError>;

struct IpmiConfig {
    std::string host;
    std::uint16_t port{623};
    std::string tool{"ipmitool"};
    std::chrono::milliseconds timeout{std::chrono::seconds{20}};
    bool http_boot{true};
};

class IpmiPower final : public HostPower {
public:
    IpmiPower(IpmiConfig config, BmcCredentials credentials,
              std::unique_ptr<CommandRunner> runner) noexcept;

    [[nodiscard]] auto state() -> std::expected<HostPowerState, PowerError> override;
    auto power_on() -> std::expected<void, PowerError> override;
    auto power_off() -> std::expected<void, PowerError> override;
    auto restart() -> std::expected<void, PowerError> override;
    auto shutdown() -> std::expected<void, PowerError> override;

private:
    auto ipmi(std::initializer_list<std::string_view> args)
        -> std::expected<ToolResult, PowerError>;
    auto chassis_power(std::string_view what) -> std::expected<void, PowerError>;
    auto boot_from_helm() -> std::expected<void, PowerError>;

    IpmiConfig _config;
    BmcCredentials _credentials;
    std::unique_ptr<CommandRunner> _runner;
};

}  // namespace ak::helm
