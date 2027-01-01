// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ak-helm: the helm daemon (.kiro/specs/helm-control-plane/), as harbor runs
// it: board processes on a ProcessBackplane, one SOCK_SEQPACKET sideband per
// slot, the ControllerLink over mTLS, the software secure element and the
// audit log, all driven by HelmDaemon's event loop.
//
//   ak-helm --config FILE [--host HOST]  run (configuration:
//                                        src/helm/helm_config.hpp)
//   ak-helm --check FILE [--host HOST]   parse the configuration and exit
//
// --host names the host section (server-provisioning Requirement 2.6): a
// card's own BMC and identity lines, kept on its state partition outside
// the signed image (/var/lib/ak/host.conf). A missing HOST is no host
// section, so a card nobody gave one starts as the image alone says.
//
// With `enroll`, helm first enrolls with kythira metal (helm/
// enrollment_flow.hpp) and renews its certificate while it runs. Without
// `server-id` it learns its ID there, keeps it in the sealed enrollment
// record, and starts again under it (server-provisioning Requirement 2.5).
//
// Order: the slots boot and attach first (the host is released once they
// are up), then the ControllerLink starts, so the controller's first
// inventory already lists every function. SIGTERM or SIGINT stops the loop,
// then holds the host and powers the slots off.
//
// The mailbox to hull (MailboxDevice, helm task 8) is served over vfio-user
// on the `mailbox` socket, where harbor's L1 QEMU connects its
// vfio-user-pci client; that needs ak-helm built with libvfio-user. Without
// a mailbox, every command the router relays fails to post and is answered
// internal_error, and hull's agent is never heard, so the host start
// timeout is off unless configured. Everything else (registration,
// inventory, slot power, cleaning, mapping updates to net roles, status
// reports) runs either way.
//
// Exit status: 0 after a clean stop, 1 for a runtime failure, 2 for a usage
// or configuration error.

#include <poll.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <mutex>
#include <memory>
#include <optional>
#include <random>
#include <pthread.h>
#include <print>
#include <stop_token>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "common/identity_file.hpp"
#include "helm/attestation.hpp"
#include "helm/audit_log.hpp"
#include "helm/boot_state.hpp"
#include "helm/cold_start_reports.hpp"
#include "helm/controller_link.hpp"
#include "helm/enrollment.hpp"
#include "helm/enrollment_client.hpp"
#include "helm/enrollment_flow.hpp"
#include "helm/ethernet_mailbox.hpp"
#include "helm/flash.hpp"
#include "helm/frame_link.hpp"
#include "helm/hardware_identity.hpp"
#include "helm/helm_config.hpp"
#include "helm/helm_daemon.hpp"
#include "helm/host_boot.hpp"
#include "helm/image_cache.hpp"
#include "helm/image_store_table.hpp"
#include "helm/image_keys.hpp"
#include "helm/key_store.hpp"
#include "helm/mailbox_transport.hpp"
#if AK_HAS_LIBVFIO_USER
#include "helm/mailbox_vfu_server.hpp"
#endif
#include "helm/power_on.hpp"
#include "helm/standing_frames.hpp"
#include "helm/standing_set_keeper.hpp"
#include "helm/power_sequencer.hpp"
#include "helm/http_boot.hpp"
#include "helm/profile.hpp"
#include "helm/bmc_power_on.hpp"
#include "helm/card_checks.hpp"
#include "helm/card_placement.hpp"
#include "helm/card_slots.hpp"
#include "helm/card_status.hpp"
#include "helm/efi_vars.hpp"
#include "helm/host_firmware_policy.hpp"
#include "helm/host_power.hpp"
#include "helm/release_fetch.hpp"
#include "helm/sealed_store.hpp"
#include "helm/secure_element.hpp"
#include "helm/helm_disk.hpp"
#include "helm/helm_disk_boot.hpp"
#if AK_CARDLESS_HOSTS
#include "helm/image_stream.hpp"
#include "helm/kvm_provisioning.hpp"
#endif
#include "helm/sideband_binding.hpp"
#include "helm/sideband_port.hpp"
#include "helm/vsock_binding.hpp"
#include "helm/store_anchor.hpp"
#include "helm/time_floor.hpp"
#include "hull/host_setup.hpp"
#include "hull/cell_keys.hpp"
#include "hull/signature_verifier.hpp"
#include "objstore/image_store_config.hpp"
#include "objstore/s3_object_store.hpp"

namespace {

namespace helm = ak::helm;

constexpr int exit_failed = 1;
constexpr int exit_usage = 2;
constexpr std::string_view log_name = "ak-helm";

constexpr std::string_view usage =
    "usage: ak-helm --config FILE [--host HOST] | --check FILE [--host HOST]\n";

auto read_file(const std::filesystem::path& path) -> std::optional<std::string> {
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

// The metal boot layer from an image store file (as ak-oar-blk reads
// one): the store and its key prefix. A file holding a secret key must
// not be readable by group or others.
auto load_boot_layer(const std::filesystem::path& path)
    -> std::expected<std::pair<std::unique_ptr<ak::objstore::S3ObjectStore>, std::string>,
                     std::string> {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return std::unexpected(path.string() + ": cannot stat");
    }
    const auto text = read_file(path);
    if (!text) {
        return std::unexpected(path.string() + ": cannot read");
    }
    auto cfg = ak::objstore::parse_image_store_config(*text);
    if (!cfg) {
        return std::unexpected(path.string() + ": " + cfg.error());
    }
    if (cfg->s3.credentials && (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        return std::unexpected(path.string() +
                               ": holds a secret key but is readable by group or others");
    }
    auto store = ak::objstore::S3ObjectStore::create(std::move(cfg->s3));
    if (!store) {
        return std::unexpected(path.string() + ": " + ak::objstore::to_string(store.error()));
    }
    return std::pair{std::move(*store), std::move(cfg->prefix)};
}

// A fresh, non-zero boot ID: the controller drops duplicate reports by
// (boot ID, sequence), so a restarted helm must not reuse one.
auto fresh_boot_id() -> std::optional<std::uint64_t> {
    std::uint64_t id = 0;
    while (id == 0) {
        if (::getrandom(&id, sizeof id, 0) != static_cast<ssize_t>(sizeof id)) {
            return std::nullopt;
        }
    }
    return id;
}

// Sleeps until `until` (wall clock: certificate times are) or a stop
// request; true if stopped.
auto stopped_before(const std::stop_token& stop, std::chrono::system_clock::time_point until)
    -> bool {
    std::mutex m;
    std::condition_variable_any cv;
    std::unique_lock lock{m};
    return cv.wait_until(lock, stop, until, [] { return false; }) || stop.stop_requested();
}

// A renewal wanted now (hull-host-agent task 13: on kvm, hull's
// PROVISIONED says PCR 15 is final), which cuts the renewer's wait short.
class RenewSignal {
public:
    auto request() -> void {
        {
            const std::scoped_lock lock{_m};
            _wanted = true;
        }
        _cv.notify_all();
    }
    // Waits until `until`, a request, or a stop; true on a stop. A request
    // is taken by the wait it ends.
    auto wait(const std::stop_token& stop, std::chrono::system_clock::time_point until) -> bool {
        std::unique_lock lock{_m};
        (void)_cv.wait_until(lock, stop, until, [this] { return _wanted; });
        _wanted = false;
        return stop.stop_requested();
    }

private:
    std::mutex _m;
    std::condition_variable_any _cv;
    bool _wanted{false};
};

// How long one enrollment request may take.
constexpr auto enroll_timeout = std::chrono::seconds{30};
// How long an attach waits for the data card's sideband session (task
// 12). The daemon's loop waits with it, so it is short: a data card that
// is not up yet is tried again on the next check.
constexpr auto split_open_wait = std::chrono::milliseconds{1000};

// helm's RecordVerifier over hull's Ed25519 verifier and the configured
// controller keys.
class ControllerRecordVerifier final : public helm::RecordVerifier {
public:
    explicit ControllerRecordVerifier(ak::hull::SignatureVerifier verifier) noexcept
        : _verifier{std::move(verifier)} {}
    [[nodiscard]] auto verify(std::span<const std::byte> message,
                              std::span<const std::byte, ak::proto::ed25519_signature_size> sig,
                              std::uint16_t key_id) const -> bool override {
        return _verifier.verify(message, sig, key_id).has_value();
    }
    // A cell key frame helm keeps (fleet-cells Requirement 5).
    auto install_cell_key(std::span<const std::byte> frame) -> void {
        static_cast<void>(ak::hull::install_cell_key_frame(_verifier, frame));
    }

private:
    ak::hull::SignatureVerifier _verifier;
};

// The kvm profile's boards and host (helm-kvm-guests Requirement 4): hull
// runs both. A board is up when its sideband answers, which the daemon
// finds by connecting to it and retries on every check, so slot power is
// hull's and link-ready is always true here. The host is the one this
// guest runs on: it is released already, and powering it off goes to hull
// as a relayed host_power command, not through the backplane.
class HullBackplane final : public helm::Backplane {
public:
    auto set_slot_power(helm::SlotNumber /*slot*/, bool /*on*/) -> bool override { return true; }
    auto link_ready(helm::SlotNumber /*slot*/) -> bool override { return true; }
    auto set_host_power(bool /*on*/) -> bool override { return true; }
};

// Stands in for the MailboxDevice (helm task 8) when there is no mailbox.
class DetachedHostPort final : public helm::HostPort {
public:
    auto post_command(const helm::mailbox::Slot& /*slot*/) -> bool override { return false; }
};

// Where the host's boot is kept for a helm that restarts in place: beside
// the power marker, on the same tmpfs, so a card boot forgets both.
auto host_boot_record(const helm::HelmConfig& cfg) -> std::filesystem::path {
    return cfg.power_marker.parent_path() / "host-boot";
}

auto make_daemon_config(const helm::HelmConfig& cfg) -> helm::DaemonConfig {
    helm::DaemonConfig dc;
    for (const auto& [slot, entry] : cfg.slots) {
        helm::LinkConfig link{.address = entry.address};
        if (cfg.sideband_timeout) {
            link.timeout = *cfg.sideband_timeout;
        }
        dc.slots.push_back({.slot = slot, .link = link});
    }
    dc.router.server_id = cfg.server_id;
    if (cfg.command_timeout) {
        dc.router.command_timeout = *cfg.command_timeout;
    }
    if (cfg.release_timeout) {
        dc.router.release_timeout = *cfg.release_timeout;
    }
    if (cfg.clean_timeout) {
        dc.router.clean_timeout = *cfg.clean_timeout;
    }
    if (cfg.link_timeout) {
        dc.sequencer.link_timeout = *cfg.link_timeout;
    }
    if (cfg.check_interval) {
        dc.check_interval = *cfg.check_interval;
    }
    return dc;
}

// The host's BMC on a BlueField card (dpu-profiles Requirement 3): the
// credentials file, if the operator left one, goes into the sealed store
// first, then helm talks to the BMC with the stored credentials only.
// `http_boot` false leaves the host's boot order alone (a kvm host).
auto open_bmc(const helm::HelmConfig& cfg, helm::SealedStore& store, bool http_boot = true)
    -> std::expected<std::unique_ptr<helm::HostPower>, std::string> {
    if (cfg.bmc_credentials) {
        auto imported = helm::import_bmc_credentials(store, *cfg.bmc_credentials);
        if (!imported) {
            // The stored ones, if any, still work: report and go on.
            std::println(stderr, "{}: bmc-credentials {}: {}; using the stored credentials",
                         log_name, cfg.bmc_credentials->string(),
                         helm::to_string(imported.error()));
        } else if (*imported) {
            std::println(stderr, "{}: bmc-credentials: sealed into the store, {} removed", log_name,
                         cfg.bmc_credentials->string());
        }
    }
    auto creds = helm::load_bmc_credentials(store);
    if (!creds) {
        return std::unexpected(std::string{"stored credentials: "} +
                               helm::to_string(creds.error()));
    }
    if (!*creds) {
        return std::unexpected("no credentials in the sealed store (give bmc-credentials)");
    }
    const auto timeout = cfg.bmc_timeout.value_or(std::chrono::seconds{20});
    if (*cfg.bmc_protocol == helm::HelmConfig::BmcProtocol::ipmi) {
        return std::make_unique<helm::IpmiPower>(helm::IpmiConfig{.host = cfg.bmc_host,
                                                                  .port = cfg.bmc_port,
                                                                  .tool = "ipmitool",
                                                                  .timeout = timeout,
                                                                  .http_boot = http_boot},
                                                 std::move(**creds),
                                                 std::make_unique<helm::SpawnRunner>());
    }
    helm::BmcEndpoint ep{.host = cfg.bmc_host,
                         .port = cfg.bmc_port,
                         .ca_file = cfg.bmc_ca ? cfg.bmc_ca->string() : std::string{},
                         .pin = cfg.bmc_pin,
                         .timeout = timeout};
    const auto host = helm::host_header(ep);
    auto transport = helm::TlsTransport::create(std::move(ep));
    if (!transport) {
        return std::unexpected(std::string{"TLS: "} + helm::to_string(transport.error()));
    }
    return std::make_unique<helm::RedfishPower>(
        helm::RedfishConfig{.host = host, .system = cfg.bmc_system, .http_boot = http_boot},
        std::move(**creds), std::move(*transport));
}

// main's argv, for restart_as().
char** helm_argv = nullptr;

// Set across the restart that follows a learned enrollment: the server ID
// learned. Only the boot that enrolled may take a host firmware apply
// (bluefield2-control-card Requirement 3.2), and that boot goes on in the
// restarted process.
constexpr const char* learned_env = "AK_HELM_LEARNED_SERVER";

auto learned_this_boot(std::uint64_t server_id) -> bool {
    const char* v = std::getenv(learned_env);
    const bool learned = v != nullptr && std::string_view{v} == std::to_string(server_id);
    (void)::unsetenv(learned_env);
    return learned;
}

// Runs ak-helm again with the same arguments (server-provisioning
// Requirement 2.5): it now finds its server ID in the enrollment record.
// The software attestation's PCRs live in this process, so the new one
// measures its image afresh. Returns only if exec fails.
void restart_as(std::uint64_t server_id) {
    std::println(stderr, "{}: starting again as server {}", log_name, server_id);
    (void)::setenv(learned_env, std::to_string(server_id).c_str(), 1);
    (void)std::fflush(nullptr);
    if (helm_argv != nullptr) {
        (void)::execv("/proc/self/exe", helm_argv);
    }
    std::println(stderr, "{}: cannot start again: {}; exiting for init to restart", log_name,
                 std::strerror(errno));
    (void)::unsetenv(learned_env);
}

auto run(helm::HelmConfig cfg) -> int {
#if !AK_HAS_LIBVFIO_USER
    if (cfg.mailbox) {
        std::println(stderr, "{}: mailbox {}: ak-helm was built without libvfio-user", log_name,
                     cfg.mailbox->string());
        return exit_usage;
    }
#endif
    const auto ca = read_file(cfg.ca);
    if (!ca) {
        std::println(stderr, "{}: cannot read {}", log_name, cfg.ca.string());
        return exit_usage;
    }

    // Signals go to one thread, which asks the loop (or an enrollment
    // waiting to retry) to stop.
    std::stop_source stop;  // SIGTERM, SIGINT, or a finished decommission
    sigset_t stop_signals;
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGTERM);
    sigaddset(&stop_signals, SIGINT);
    std::jthread signal_waiter{[&stop, stop_signals](const std::stop_token& st) {
        while (!st.stop_requested()) {
            const timespec poll_interval{.tv_sec = 0, .tv_nsec = 200'000'000};
            if (::sigtimedwait(&stop_signals, nullptr, &poll_interval) > 0) {
                (void)stop.request_stop();
                return;
            }
        }
    }};

    auto audit = helm::AuditLog::open(cfg.audit_log.string(), {});
    if (!audit) {
        std::println(stderr, "{}: audit log {}: {} (line {})", log_name, cfg.audit_log.string(),
                     helm::to_string(audit.error().code), audit.error().line);
        return exit_failed;
    }

    const auto boot_id = fresh_boot_id();
    if (!boot_id) {
        std::println(stderr, "{}: getrandom failed", log_name);
        return exit_failed;
    }

    // The split placement (task 12): on the control card, the boards init
    // would run here run on the data card instead, and their sidebands
    // come over the direct cable. The part is the one this boot runs as.
    std::optional<helm::SidebandKeyPair> split_key;
    std::optional<helm::CardRunAs> run_as;
    if (cfg.card_efivars) {
        helm::EfivarfsVariables part_vars{*cfg.card_efivars};
        run_as = helm::read_run_as(part_vars);
    }
    if (cfg.split_sideband) {
        if (run_as == helm::CardRunAs::control) {
            auto k = helm::load_sideband_key(*cfg.sideband_key);
            if (!k) {
                std::println(stderr, "{}: sideband-key: {}", log_name, k.error());
                return exit_failed;
            }
            split_key = *k;
            std::println(stderr, "{}: control card of a split placement: sidebands on {}", log_name,
                         *cfg.split_sideband);
        }
    }
    const auto on_data_card = [&split_key](const helm::SlotEntry& entry) {
        return split_key && entry.process.argv.empty() && !entry.vsock_port &&
               !entry.host_storage_vm;
    };
    // The host_storage placement (storage-vm-nvme Requirement 19): oar-blk
    // runs in storage VMs on the host, and each host-storage-vm slot's
    // sideband crosses the host port to one. helm's key is fresh at every
    // start, and each storage VM's at every VM boot: the VM's key is in host
    // memory, which the host can read, so pinning it would protect nothing
    // the host could not reach anyway (Requirement 19.7). The session keeps
    // the frames from anything on the port that is neither end.
    std::optional<helm::SidebandKeyPair> host_storage_key;
    if (run_as == helm::CardRunAs::host_storage) {
        host_storage_key = helm::make_sideband_key();
        if (!host_storage_key) {
            std::println(stderr, "{}: host storage sideband key: X25519 failed", log_name);
            return exit_failed;
        }
        std::println(stderr, "{}: host_storage placement: storage VM sidebands on {}", log_name,
                     cfg.mailbox_link.value_or("-"));
    }

    std::map<helm::SlotNumber, helm::ProcessSpec> boards;
    for (const auto& [slot, entry] : cfg.slots) {
        boards.emplace(slot, on_data_card(entry) ? helm::ProcessSpec{} : entry.process);
    }
    helm::ProcessBackplane backplane{std::move(boards),
                                     helm::ProcessSpec{.argv = cfg.host_argv, .ready_path = {}}};
    if (cfg.host_argv.empty() && !cfg.bmc_protocol && cfg.profile != ak::proto::Profile::kvm) {
        std::println(stderr, "{}: no host process configured; the host stays in reset", log_name);
    }

    // The sealed store, if configured (.kiro/specs/cold-start/
    // Requirements 1 and 6.3): the router records every relayed sequence
    // number there and starts from the recorded one.
    std::unique_ptr<helm::StoreAnchor> anchor;
    std::unique_ptr<helm::FileFlash> flash;
    std::optional<helm::SealedStore> store;
    std::optional<helm::StoreSequenceRecorder> recorder;
    auto daemon_config = make_daemon_config(cfg);
    if (cfg.store) {
        auto a = cfg.store_anchor ? helm::SoftwareStoreAnchor::open(*cfg.store_anchor)
                                  : helm::SoftwareStoreAnchor::ephemeral();
        if (!a) {
            std::println(stderr, "{}: store anchor: {}", log_name, helm::to_string(a.error()));
            return exit_failed;
        }
        anchor = std::move(*a);
        auto f = helm::FileFlash::open(*cfg.store, cfg.store_size);
        if (!f) {
            std::println(stderr, "{}: store {}: {}", log_name, cfg.store->string(),
                         helm::to_string(f.error()));
            return exit_failed;
        }
        flash = std::move(*f);
        auto st = helm::SealedStore::open(*flash, *anchor);
        if (!st) {
            std::println(stderr, "{}: sealed store: {}", log_name, helm::to_string(st.error()));
            return exit_failed;
        }
        store.emplace(std::move(*st));
        if (store->rolled_back() || store->degraded()) {
            std::println(stderr, "{}: sealed store {} ({} fault(s))", log_name,
                         store->rolled_back() ? "rolled back" : "degraded", store->faults());
        }
        const auto floor = helm::load_sequence_floor(*store);
        if (!floor) {
            std::println(stderr, "{}: sequence floor: {}", log_name,
                         helm::to_string(floor.error().error));
            return exit_failed;
        }
        recorder.emplace(*store, *floor);
        daemon_config.router.last_seq = *floor;
        daemon_config.router.sequence_recorder = &*recorder;
    }
    // A fleet's shared image names no server (server-provisioning
    // Requirement 2.5): an enrolled helm's ID is its sealed enrollment
    // record's, read before anything keyed by it is loaded. An unenrolled
    // one learns it below, then starts again under it.
    bool enrolled_before_restart = false;
    if (cfg.server_id == 0 && store) {
        helm::Enrollment stored{&*store};
        if (auto ok = stored.load(); ok && stored.server_id() != 0) {
            cfg.server_id = stored.server_id();
            daemon_config.router.server_id = cfg.server_id;
            std::println(stderr, "{}: server {} (from the enrollment record)", log_name,
                         cfg.server_id);
            enrolled_before_restart = learned_this_boot(cfg.server_id);
        }
    }
    // The roles beside helm take the same server (Requirement 2.7): an
    // unenrolled helm writes nothing until it has learned the ID and
    // started again.
    if (cfg.identity_file && cfg.server_id != 0) {
        const ak::IdentityFile id{.server_id = cfg.server_id, .vtep = cfg.vtep};
        if (auto wrote = ak::write_identity_file(*cfg.identity_file, id); !wrote) {
            std::println(stderr, "{}: identity-file {}: {}", log_name, cfg.identity_file->string(),
                         wrote.error());
            return exit_failed;
        }
        std::println(stderr, "{}: wrote server {} to {}", log_name, cfg.server_id,
                     cfg.identity_file->string());
    }

    // The power-on policy (cold-start Requirement 3): the newest verified
    // record, or the defaults.
    std::unique_ptr<ControllerRecordVerifier> verifier;
    if (!cfg.controller_keys.empty()) {
        const auto controller_keys = ak::hull::parse_controller_keys(cfg.controller_keys);
        if (!controller_keys) {
            std::println(stderr, "{}: controller-keys: {}", log_name,
                         controller_keys.error().reason);
            return exit_usage;
        }
        auto v = ak::hull::make_controller_verifier(*controller_keys, cfg.cell_id);
        if (!v) {
            std::println(stderr, "{}: controller-keys: {}", log_name,
                         ak::hull::to_string(v.error()));
            return exit_usage;
        }
        verifier = std::make_unique<ControllerRecordVerifier>(std::move(*v));
    } else {
        std::println(stderr, "{}: no controller-keys: power policies and host_power are refused",
                     log_name);
    }
#if AK_CARDLESS_HOSTS
    // The host's service VM lines (hull-host-agent task 13b), written into
    // every frame helm makes for the host: the card's boot function or
    // HTTP Boot, or on kvm the frame hull asks the helm guest for. Service
    // VMs are built only with CONFIG_AK_CARDLESS_HOSTS, so without it
    // the record is refused and counted.
    helm::ServiceVmLayoutKeeper service_layouts{cfg.server_id, store ? &*store : nullptr,
                                                verifier.get()};
    if (const auto v = service_layouts.load();
        v != helm::PolicyVerdict::kept && v != helm::PolicyVerdict::none) {
        std::println(stderr, "{}: stored service VM layout: {}", log_name, helm::to_string(v));
    } else if (const auto& kept = service_layouts.current()) {
        // What the next host boot's frame carries (harbor's case 13e reads it).
        std::println(stderr, "{}: stored service VM layout: generation {}, {} byte(s)", log_name,
                     kept->generation, kept->layout.size());
    }
    daemon_config.service_layouts = &service_layouts;
#endif
    // The hull images in the sealed store (cold-start Requirement 2):
    // verified under the image signing keys, compiled in or configured.
    std::unique_ptr<ControllerRecordVerifier> image_verifier;
    std::string_view image_keys = ak::helm::compiled_image_keys();
    if (!image_keys.empty() && !cfg.image_keys.empty()) {
        std::println(stderr, "{}: image-keys: this build has its image keys compiled in", log_name);
        return exit_usage;
    }
    if (image_keys.empty()) {
        image_keys = cfg.image_keys;
    }
    if (!image_keys.empty()) {
        const auto parsed = ak::hull::parse_controller_keys(image_keys);
        if (!parsed) {
            std::println(stderr, "{}: image-keys: {}", log_name, parsed.error().reason);
            return exit_usage;
        }
        auto v = ak::hull::SignatureVerifier::create(*parsed);
        if (!v) {
            std::println(stderr, "{}: image-keys: {}", log_name, ak::hull::to_string(v.error()));
            return exit_usage;
        }
        image_verifier = std::make_unique<ControllerRecordVerifier>(std::move(*v));
    }
    std::optional<helm::ImageCache> images;
    if (store) {
        images.emplace(*store, image_verifier.get());
        if (auto ok = images->load(); !ok) {
            std::println(stderr, "{}: image cache: {}", log_name, helm::to_string(ok.error()));
            images.reset();
        } else if (images->faults() != 0) {
            std::println(stderr, "{}: image cache: {} slot(s) discarded", log_name,
                         images->faults());
        }
    }
    daemon_config.images = images ? &*images : nullptr;
    // The controller's image assignment and the boot function
    // (server-provisioning Requirement 4, cold-start Requirement 2.1): with
    // a boot-function file helm writes the disk the host boots before
    // every release, from the images in its store.
    helm::BootImageKeeper boot_images{cfg.server_id, store ? &*store : nullptr, verifier.get(),
                                      image_verifier.get()};
    if (const auto v = boot_images.load();
        v != helm::PolicyVerdict::kept && v != helm::PolicyVerdict::none) {
        std::println(stderr, "{}: stored boot image assignment: {}", log_name, helm::to_string(v));
    }
    daemon_config.boot_images = &boot_images;
    // host_power records (server-provisioning Requirement 3) under the
    // same controller keys.
    daemon_config.controller_keys = verifier.get();
    daemon_config.on_slot_change = [](helm::SlotNumber slot, bool recovered) {
        std::println(stderr, "{}: slot {}: {}", log_name, unsigned{slot},
                     recovered ? "recovered, its sideband reopened" : "faulted");
    };
    daemon_config.on_sideband_dropped = [](helm::SlotNumber slot) {
        std::println(stderr, "{}: slot {}: sideband dropped, dialling it again", log_name,
                     unsigned{slot});
    };
    daemon_config.on_functions_held = [](helm::SlotNumber slot, std::size_t held) {
        std::println(stderr, "{}: slot {}: {} function(s) still serve guests: kept, not cleaned",
                     log_name, unsigned{slot}, held);
    };
    daemon_config.on_card_image =
        [](const std::expected<helm::CardUpdateResult, helm::PolicyVerdict>& r) {
            if (r) {
                std::println(stderr, "{}: card image: {}", log_name, helm::to_string(*r));
            } else {
                std::println(stderr, "{}: card image assignment refused: {}", log_name,
                             helm::to_string(r.error()));
            }
        };
    daemon_config.on_card_placement = [](helm::PolicyVerdict v, std::optional<helm::CardRunAs> next,
                                         bool written) {
        if (v == helm::PolicyVerdict::kept && next && written) {
            std::println(stderr,
                         "{}: card placement: kept, this card runs as {} from its next boot",
                         log_name, helm::to_string(*next));
        } else if (v == helm::PolicyVerdict::kept && next) {
            std::println(stderr,
                         "{}: card placement: kept, but AkPlacement could not be set to {}: the "
                         "next boot runs as before",
                         log_name, helm::to_string(*next));
        } else {
            std::println(stderr, "{}: card placement refused: {}", log_name, helm::to_string(v));
        }
    };
    daemon_config.on_card_kept = [](bool primary) {
        std::println(stderr, "{}: card image: {}", log_name,
                     primary ? "the running slot is the primary"
                             : "keep_image came after the trial; the next boot falls back");
    };
    if (verifier && cfg.cell_id) {
        daemon_config.on_cell_key = [v = verifier.get()](std::span<const std::byte> frame) {
            v->install_cell_key(frame);
        };
    }
    // helm's enrollment state (server-provisioning task 2). With an
    // enrollment endpoint, helm measures its own image into PCR 11 and
    // enrolls by credential activation and a quote (Requirement 2.1),
    // retrying until it is enrolled; the host stays in reset meanwhile
    // because nothing has started. Without one, a helm configured with its
    // server ID and certificate (as harbor's are) adopts that enrollment
    // the first time. Once enrolled, a configuration naming another server
    // keeps the host in reset (Requirement 2.4).
    // The BlueField card's checks (bluefield2-control-card Requirements 1
    // and 2), on every card boot and before anything else talks to the
    // host or the enrollment endpoint: host restriction applied and read
    // back, DPU mode, crypto extensions. A card that fails them does not
    // enroll, keeps the host parked and opens no mailbox; the daemon
    // reports why.
    // On a BlueField card the host is the BMC's (dpu-profiles Requirement
    // 3, bluefield2-control-card Requirement 3.1): helm parks it rather
    // than powering it off, since helm runs only while the host does, and
    // over Redfish reads its BIOS for the firmware policy and the AC
    // recovery delay. A BMC that cannot be reached here leaves the policy
    // unreadable, which keeps the host parked.
    std::unique_ptr<helm::HostPower> bmc_power;
    helm::HostBios* host_bios = nullptr;
    std::optional<helm::BmcBackplane> bmc_backplane;
    std::optional<helm::CardBackplane> card_backplane;
    HullBackplane hull_backplane;
    helm::Backplane* active_backplane = cfg.profile == ak::proto::Profile::kvm
                                            ? static_cast<helm::Backplane*>(&hull_backplane)
                                            : &backplane;
    // On kvm cycle and off go to hull (task 11). A kvm host's BMC, when
    // helm.conf names one, is only the relay's fallback (Requirement 9.3):
    // it powers nothing else and is not the backplane, and it sets no
    // boot override, since the host boots its own helm disk.
    const bool kvm = cfg.profile == ak::proto::Profile::kvm;
    daemon_config.relay_host_power = kvm;
    daemon_config.relay_helm_group = kvm;  // the controller's helm group, to hull
    if (cfg.bmc_protocol && kvm) {
        auto opened = open_bmc(cfg, *store, false);
        if (!opened) {
            // hull still powers the host: run without the fallback.
            std::println(stderr, "{}: bmc {}:{}: {}; the power relay has no fallback", log_name,
                         cfg.bmc_host, cfg.bmc_port, opened.error());
        } else {
            bmc_power = std::move(*opened);
            daemon_config.relay_fallback = bmc_power.get();
            // Over Redfish it also keeps the helm disk's entries first in
            // the BMC's boot order (task 10d), for firmware that rebuilds
            // the BootOrder variable hull sets.
            daemon_config.boot_order = dynamic_cast<helm::HostBootOrder*>(bmc_power.get());
        }
    } else if (cfg.bmc_protocol) {
        auto opened = open_bmc(cfg, *store);
        if (!opened) {
            std::println(stderr, "{}: bmc {}:{}: {}", log_name, cfg.bmc_host, cfg.bmc_port,
                         opened.error());
            return exit_failed;
        }
        bmc_power = std::move(*opened);
        host_bios = dynamic_cast<helm::HostBios*>(bmc_power.get());
        bmc_backplane.emplace(*bmc_power, helm::HostHold::park);
        card_backplane.emplace(backplane, *bmc_backplane);
        active_backplane = &*card_backplane;
        daemon_config.card_power = bmc_power.get();
        daemon_config.host_bios = host_bios;
    }
    std::optional<helm::HostFirmwarePolicy> firmware_policy;
    if (!cfg.host_firmware_http.empty()) {
        firmware_policy = helm::host_firmware_policy({.model = ak::proto::HostFirmwareModel::r640,
                                                      .http_interface = cfg.host_firmware_http,
                                                      .boot_entry = cfg.host_firmware_boot});
        if (!firmware_policy) {
            std::println(stderr, "{}: host firmware policy: unknown model", log_name);
            return exit_usage;
        }
        daemon_config.firmware_policy = &*firmware_policy;
    }

    helm::SpawnRunner card_runner;
    std::unique_ptr<helm::CardChecks> card_checks;
    std::unique_ptr<helm::HostRestrictionControl> card_restriction;
    if (cfg.card_device) {
        const helm::Bluefield2CardConfig card_cfg{.device = *cfg.card_device};
        card_checks = std::make_unique<helm::Bluefield2CardChecks>(card_cfg, card_runner);
        card_restriction = std::make_unique<helm::MlxHostRestriction>(card_cfg, card_runner);
    } else if (cfg.card_facts) {
        card_checks = std::make_unique<helm::FileCardChecks>(*cfg.card_facts);
        card_restriction = std::make_unique<helm::FileHostRestriction>(*cfg.card_restriction);
    }
    // The mailbox function's MAC (host-model-profiles task 3): before hull
    // can boot, so a hull with no mailbox line finds this function and not
    // a guest NIC. A card that refuses it would leave hull on the
    // fallback port while helm listens here, so helm stops instead.
    if (cfg.mailbox_virtnet) {
        const auto argv = helm::mailbox_mac_command(*cfg.mailbox_virtnet);
        const auto r = card_runner.run(argv, {}, std::chrono::seconds{30});
        if (!r || r->exit_code != 0) {
            std::println(stderr, "{}: mailbox-virtnet {}: {} failed", log_name,
                         *cfg.mailbox_virtnet, argv.front());
            return exit_failed;
        }
        std::println(stderr, "{}: mailbox-virtnet {}: mailbox MAC {}", log_name,
                     *cfg.mailbox_virtnet, argv.back());
    }
    std::optional<helm::CardGate> card_gate;
    if (card_checks) {
        card_gate = helm::run_card_gate(*card_checks, *card_restriction);
        // The host firmware policy joins the gate (Requirement 3.2): a
        // difference, or a BIOS that cannot be read, keeps the host parked.
        if (firmware_policy && host_bios != nullptr) {
            card_gate->firmware = helm::check_host_firmware(*host_bios, *firmware_policy);
            if (card_gate->firmware->error) {
                std::println(stderr, "{}: host firmware: BIOS unreadable: {}", log_name,
                             helm::to_string(*card_gate->firmware->error));
            }
            for (const auto& name : card_gate->firmware->differences) {
                std::println(stderr, "{}: host firmware: {} differs from the policy", log_name,
                             name);
            }
        }
        daemon_config.card_gate = &*card_gate;
        if (card_gate->facts_error) {
            std::println(stderr, "{}: card: {}", log_name,
                         helm::to_string(*card_gate->facts_error));
        }
        for (const auto& f : card_gate->faults()) {
            std::println(stderr, "{}: card check failed: fault {} detail {}", log_name,
                         static_cast<int>(f.code), f.detail);
        }
    }
    const bool card_refuses = card_gate && !card_gate->card_ok();
    const bool card_parks = card_gate && !card_gate->serve();

    helm::Enrollment enrollment{store ? &*store : nullptr};
    if (auto ok = enrollment.load(); !ok) {
        std::println(stderr, "{}: stored enrollment: {}", log_name, helm::to_string(ok.error()));
    }
    std::unique_ptr<helm::SoftwareAttestation> attestation;
    std::optional<std::string> enroll_ca;
    // A host firmware apply is taken only at enrollment (Requirement 3.2):
    // on the card boot that enrolled.
    bool enrolled_now = false;
    if (card_refuses) {
        // Requirement 1.1: no enrollment on a card that failed its checks.
        std::println(stderr, "{}: card checks failed: not enrolling, host parked", log_name);
    } else if (!cfg.enroll_host.empty()) {
        enroll_ca = read_file(cfg.enroll_ca);
        if (!enroll_ca) {
            std::println(stderr, "{}: cannot read {}", log_name, cfg.enroll_ca.string());
            return exit_usage;
        }
        auto a = helm::SoftwareAttestation::open(*cfg.attestation, cfg.key);
        if (!a) {
            std::println(stderr, "{}: attestation {}: {}", log_name, cfg.attestation->string(),
                         helm::to_string(a.error()));
            return exit_failed;
        }
        attestation = std::move(*a);
        if (auto m = helm::measure_image(*attestation, "/proc/self/exe"); !m) {
            std::println(stderr, "{}: measure helm's image: {}", log_name, m.error());
            return exit_failed;
        }
        auto anonymous = ak::tls::Context::create({.role = ak::tls::Role::client,
                                                   .ca_pem = *enroll_ca,
                                                   .cert_pem = {},
                                                   .key_pem = {},
                                                   .peer_name = cfg.enroll_name});
        if (!anonymous) {
            std::println(stderr, "{}: enroll TLS configuration: {}", log_name,
                         ak::tls::to_string(anonymous.error()));
            return exit_usage;
        }
        helm::EnrollmentClient client{
            *attestation, [&cfg, &anonymous](std::string_view path, std::string_view body) {
                return helm::https_post(*anonymous, cfg.enroll_host, cfg.enroll_port, path, body,
                                        enroll_timeout);
            }};
#if AK_CARDLESS_HOSTS
        // kvm (hull-host-agent task 13e): hull asks this guest for its
        // frame as soon as it is promoted, and the daemon's mailbox opens
        // only once helm is enrolled. Until then hull is told
        // "unprovisioned" on a connection of its own, with helm's
        // heartbeat, and the connection closes when helm is enrolled (the
        // link goes before the thread that uses it is joined).
        std::unique_ptr<helm::RedialLink> unenrolled_link;
        std::jthread unenrolled_runner;
        if (cfg.mailbox_vsock && !enrollment.enrolled()) {
            const auto port = *cfg.mailbox_vsock;
            unenrolled_link = std::make_unique<helm::RedialLink>(
                [port] { return helm::VsockLink::connect_vsock(helm::vsock_host_cid, port); });
            std::println(stderr, "{}: mailbox: vsock port {}: unprovisioned until enrolled",
                         log_name, port);
            unenrolled_runner = std::jthread{[&unenrolled_link](const std::stop_token& st) {
                helm::UnenrolledMailbox mb{*unenrolled_link};
                std::uint64_t told = 0;
                constexpr int tick_ms = 20;
                while (!st.stop_requested()) {
                    pollfd p{.fd = mb.fd(), .events = POLLIN, .revents = 0};
                    (void)::poll(&p, 1, tick_ms);
                    mb.step();
                    if (const auto n = mb.stats().provision_unprovisioned; n != told) {
                        if (told == 0) {
                            std::println(stderr, "{}: mailbox: told hull it is unprovisioned",
                                         log_name);
                        }
                        told = n;
                    }
                }
            }};
        }
#endif
        auto delay = std::chrono::seconds{5};
        while (true) {
            const bool was_enrolled = enrollment.enrolled();
            auto ok = helm::ensure_enrolled(enrollment, client, cfg.server_id, cfg.cert);
            if (ok) {
                if (!was_enrolled && enrollment.enrolled()) {
                    enrolled_now = true;
                    std::println(stderr, "{}: enrolled as server {}", log_name,
                                 enrollment.server_id());
                    if (cfg.server_id == 0) {
                        // Learned (Requirement 2.5): everything keyed by the
                        // server ID was set up without one, so start again,
                        // which reads the ID from the record just kept.
#if AK_CARDLESS_HOSTS
                        if (unenrolled_runner.joinable()) {
                            unenrolled_runner.request_stop();
                            unenrolled_runner.join();
                        }
#endif
                        restart_as(enrollment.server_id());
                        return exit_failed;
                    }
                }
                break;
            }
            std::println(stderr, "{}: enrollment: {}: {}; retrying in {} s", log_name,
                         helm::to_string(ok.error().failure), ok.error().detail, delay.count());
            if (stopped_before(stop.get_token(), std::chrono::system_clock::now() + delay)) {
                return 0;
            }
            delay = std::min(delay * 2, std::chrono::seconds{300});
        }
#if AK_CARDLESS_HOSTS
        if (unenrolled_runner.joinable()) {
            unenrolled_runner.request_stop();
            unenrolled_runner.join();
            unenrolled_link.reset();
            std::println(stderr, "{}: mailbox: enrolled; hull asks the daemon's mailbox again",
                         log_name);
        }
#endif
    } else if (enrollment.state() == helm::EnrollmentState::unenrolled) {
        if (!enrollment.apply(helm::EnrollmentEvent::begin) ||
            !enrollment.apply(helm::EnrollmentEvent::complete, cfg.server_id)) {
            std::println(stderr, "{}: cannot keep the configured enrollment", log_name);
            return exit_failed;
        }
        enrolled_now = true;
    }
    daemon_config.firmware_apply_open = enrolled_now || enrolled_before_restart;
    if (enrollment.enrolled() && enrollment.server_id() != cfg.server_id) {
        std::println(stderr, "{}: enrolled as server {} but configured as {}: host held", log_name,
                     enrollment.server_id(), cfg.server_id);
    }
    // Only after enrollment does helm create its master key (Requirement
    // 2.2).
    auto se = cfg.master_key ? helm::SoftwareSecureElement::open(*cfg.master_key)
                             : helm::SoftwareSecureElement::ephemeral();
    if (!se) {
        std::println(stderr, "{}: secure element: {}", log_name, helm::to_string(se.error()));
        return exit_failed;
    }
    if (!cfg.master_key) {
        std::println(stderr, "{}: ephemeral master key: wrapped keys die with this process",
                     log_name);
    }
    helm::KeyStore keys{*se};

    auto cert = read_file(cfg.cert);
    const auto key = read_file(cfg.key);
    if (!cert || !key) {
        std::println(stderr, "{}: cannot read {}", log_name, (!cert ? cfg.cert : cfg.key).string());
        return exit_usage;
    }
    daemon_config.enrollment = &enrollment;
    // The hardware identity report (server-provisioning Requirement 6):
    // the EK hash the operator registered, or the secure element's
    // transport key's when helm has no attestation element; each slot's
    // board answers for itself.
    std::optional<helm::HardwareIdentityTracker> identity;
    if (!cfg.board_serial.empty()) {
        std::optional<ak::proto::ImageDigest> ek;
        if (attestation) {
            if (const auto e = attestation->endorsement_key(); e) {
                ek = helm::endorsement_key_hash(*e);
            }
        } else if (const auto pk = se->transport_public_key(); pk) {
            ek = helm::key_hash(*pk);
        }
        if (!ek) {
            std::println(stderr, "{}: secure element key hash unavailable", log_name);
            return exit_failed;
        }
        identity.emplace(
            cfg.server_id,
            helm::HelmIdentity{.ek_hash = *ek,
                               .board_serial = ak::proto::identity_text(cfg.board_serial),
                               .firmware = ak::proto::identity_text(cfg.board_firmware),
                               .profile = cfg.profile},
            store ? &*store : nullptr);
        identity->load();
        if (card_gate) {
            // The controller sees where volume keys live (Requirement 19.7).
            const auto use = run_as == helm::CardRunAs::host_storage
                                 ? ak::proto::CardUse::host_storage
                                 : cfg.card_use;
            if (auto card = card_gate->identity(use)) {
                identity->set_cards({*card});
            }
        }
        daemon_config.identity = &*identity;
    }
    std::unique_ptr<ak::objstore::S3ObjectStore> boot_layer;
    std::string boot_layer_prefix;
    if (cfg.boot_layer) {
        auto loaded = load_boot_layer(*cfg.boot_layer);
        if (!loaded) {
            std::println(stderr, "{}: boot-layer {}", log_name, loaded.error());
            return exit_usage;
        }
        boot_layer = std::move(loaded->first);
        boot_layer_prefix = std::move(loaded->second);
    }
    // Rack boot caches, asked before the boot layer (kythira fleet-cells
    // task 9): each image's release, manifest and chunks come from the
    // first store that serves them right.
    std::vector<std::unique_ptr<ak::objstore::S3ObjectStore>> boot_caches;
    std::vector<helm::BootStore> boot_stores;
    for (const auto& path : cfg.boot_caches) {
        auto loaded = load_boot_layer(path);
        if (!loaded) {
            std::println(stderr, "{}: boot-cache {}", log_name, loaded.error());
            return exit_usage;
        }
        boot_stores.push_back({.store = loaded->first.get(), .prefix = std::move(loaded->second)});
        boot_caches.push_back(std::move(loaded->first));
    }
    if (boot_layer) {
        boot_stores.push_back({.store = boot_layer.get(), .prefix = boot_layer_prefix});
    }
    // The image stores blk roles are given (storage-vm-nvme task 6d). The
    // table holds store keys: wiped when helm exits.
    auto image_stores = helm::load_image_stores(cfg.image_stores);
    if (!image_stores) {
        std::println(stderr, "{}: {}", log_name, image_stores.error());
        return exit_usage;
    }
    struct WipeStores {
        helm::oar::ImageStores& table;
        ~WipeStores() { helm::oar::wipe(table); }
    } wipe_stores{*image_stores};
    daemon_config.image_stores = &*image_stores;
    helm::ReleaseFetchStats fetch_stats;
    // The card's own image comes from the same stores (bluefield2-control-
    // card task 6); the host booter takes its list below.
    const std::vector<helm::BootStore> card_stores = boot_stores;
    // The Ethernet mailbox (mailbox-link), created with the other mailbox
    // below; the boot callback renumbers its frames for each host boot.
    RenewSignal renew_now;                          // a renewal wanted before it is due
    std::unique_ptr<helm::FrameLink> mailbox_link;  // PacketLink, or RedialLink on kvm
    std::unique_ptr<helm::Mailbox> link_mailbox;
    std::unique_ptr<helm::EthernetMailbox> ethernet_mailbox;
#if AK_CARDLESS_HOSTS
    std::optional<helm::KvmProvisioner> kvm_provisioner;  // kvm: hull's frame
#endif
    std::optional<helm::HostBooter> host_booter;
    // HTTP Boot on the host port (dpu-profiles Requirement 4): the image
    // goes to the host's UEFI from helm instead of into a boot function.
    std::unique_ptr<helm::HttpBootRunner> http_boot;
    // Nor does it answer DHCP or HTTP on the host port (Requirement 3.1:
    // the host is parked).
    if (cfg.http_boot && card_parks) {
        std::println(stderr, "{}: http-boot: host parked, not serving on {}", log_name,
                     *cfg.http_boot);
    }
    if (cfg.http_boot && images && !card_parks) {
        helm::HttpBootConfig http{};
        http.client_mac = *cfg.http_boot_mac;
        http_boot = std::make_unique<helm::HttpBootRunner>(http);
        helm::HttpBootSocketsConfig sockets{};
        sockets.interface = *cfg.http_boot;
        sockets.assign_address = true;
        if (auto opened = http_boot->open(std::move(sockets)); !opened) {
            std::println(stderr, "{}: http-boot {}: {}", log_name, *cfg.http_boot,
                         std::strerror(opened.error()));
            return exit_failed;
        }
    }
    if ((cfg.boot_function || http_boot) && images) {
        helm::BootDiskWriter write;
        if (http_boot) {
            write = http_boot->writer();
        } else {
            write = [path = *cfg.boot_function](std::span<const std::byte> uki,
                                                const ak::proto::Provisioning& p,
                                                std::span<const std::byte> profile) {
                return helm::write_boot_disk_file(path, uki, p, helm::BootArch::x86_64, profile);
            };
        }
        host_booter.emplace(
            helm::HostBootConfig{.server_id = cfg.server_id,
                                 .mailbox = helm::mailbox_transport(cfg),
                                 .cell_id = cfg.cell_id,
                                 .record = host_boot_record(cfg)},
            *images, boot_images, *store, *anchor,
            boot_stores.empty()
                ? helm::ImageFetch{}
                : helm::release_fetch(boot_stores, image_verifier.get(), &fetch_stats),
            std::move(write), std::function<helm::HostBooter::Clock::time_point()>{},
            boot_stores.empty() ? helm::ProfileFetch{} : helm::profile_fetch(boot_stores));
        daemon_config.host_booter = &*host_booter;
#if AK_CARDLESS_HOSTS
        host_booter->set_layout(&service_layouts);
#endif
        // Without a mailbox hull's agent cannot be heard, so a start
        // timeout would always fire: off unless configured. With one, the
        // default (cold-start Requirement 2.4) applies.
        if (cfg.host_start_timeout) {
            daemon_config.host_start_timeout = *cfg.host_start_timeout;
        } else if (!cfg.mailbox && !cfg.mailbox_link) {
            daemon_config.host_start_timeout = std::chrono::milliseconds{0};
        }
        daemon_config.on_host_boot =
            [&ethernet_mailbox, &link_mailbox, &fetch_stats,
             &images](const std::expected<helm::HostBoot, helm::HostBootFailure>& b) {
                if (fetch_stats.releases + fetch_stats.whole_images + fetch_stats.bad_releases +
                        fetch_stats.bad_manifests !=
                    0) {
                    std::println(stderr,
                                 "{}: boot fetches: {} by chunk, {} whole, {} chunks, {} chunk "
                                 "retries, {} bad releases, {} bad manifests",
                                 log_name, fetch_stats.releases, fetch_stats.whole_images,
                                 fetch_stats.chunks, fetch_stats.chunk_retries,
                                 fetch_stats.bad_releases, fetch_stats.bad_manifests);
                }
                if (ethernet_mailbox) {
                    ethernet_mailbox->set_provisioning({});  // never the last boot's
                }
                if (!b) {
                    std::string why;
                    if (b.error().fetch_error) {
                        why += std::string{"; fetch: "} +
                               ak::objstore::to_string(*b.error().fetch_error);
                    }
                    if (b.error().image_error) {
                        why += std::string{"; image: "} + helm::to_string(*b.error().image_error);
                        if (*b.error().image_error == helm::ImageError::store) {
                            why += std::string{" ("} + helm::to_string(images->store_error()) + ")";
                        }
                    }
                    std::println(stderr, "{}: boot function: {}{}; the host stays held", log_name,
                                 helm::to_string(b.error().error), why);
                    return;
                }
                std::println(stderr, "{}: boot function: hull {} ({}) from {}, boot epoch {}{}{}",
                             log_name, ak::proto::digest_hex(b->digest).substr(0, 16),
                             b->image_version, helm::to_string(b->slot), b->provisioning.boot_epoch,
                             b->resumed ? ", resumed: helm restarted under it" : "",
                             b->assigned_unavailable ? "; the assigned image was unavailable" : "");
                // Frames carry the low 32 bits of the boot epoch, so
                // nothing from the previous boot's hull is taken for this
                // one's (dpu-profiles task 3).
                if (ethernet_mailbox) {
                    // An HTTP-booted hull-init asks for this boot's frame,
                    // and the profile it names, on the link before it knows
                    // the epoch (host-model-profiles task 7: in chunks).
                    if (auto content = helm::provisioning_content(b->provisioning, b->profile)) {
                        ethernet_mailbox->set_provisioning(std::move(*content));
                    }
                    const auto epoch = static_cast<std::uint32_t>(b->provisioning.boot_epoch);
                    if (b->resumed) {
                        ethernet_mailbox->resume_epoch(epoch);
                        if (link_mailbox) {
                            link_mailbox->continue_doorbell(std::random_device{}());
                        }
                    } else {
                        ethernet_mailbox->set_epoch(epoch);
                    }
                }
            };
    } else if (cfg.boot_function || cfg.http_boot) {
        std::println(stderr, "{}: {}: no image cache; the host boots as configured", log_name,
                     cfg.http_boot ? "http-boot" : "boot-function");
    }
    // The card's own state (bluefield2-control-card tasks 6, 8 and 9): its
    // UEFI variables, its image slots on the eMMC, its watchdog, its
    // status report and its placement.
    std::unique_ptr<helm::EfivarfsVariables> card_vars;
    if (cfg.card_efivars) {
        card_vars = std::make_unique<helm::EfivarfsVariables>(*cfg.card_efivars);
    }
    std::optional<helm::CardBootControl> card_boot;
    std::unique_ptr<helm::EmmcSlotStorage> card_storage;
    std::optional<helm::BootImageKeeper> card_images;
    std::optional<helm::CardUpdater> card_updater;
    if (cfg.card_slots) {
        auto layout = helm::find_card_layout();
        if (!layout) {
            // The card keeps running its image; updates are refused.
            std::println(stderr, "{}: card slots: {} {}; card images are refused", log_name,
                         helm::to_string(layout.error().error), layout.error().label);
        } else {
            card_boot.emplace(*card_vars);
            card_storage =
                std::make_unique<helm::EmmcSlotStorage>(std::move(*layout), *cfg.card_slots);
            card_images.emplace(cfg.server_id, &*store, verifier.get(), image_verifier.get(),
                                ak::proto::HostImageKind::card);
            if (const auto v = card_images->load();
                v != helm::PolicyVerdict::kept && v != helm::PolicyVerdict::none) {
                std::println(stderr, "{}: stored card image assignment: {}", log_name,
                             helm::to_string(v));
            }
            card_updater.emplace(
                &*store, *card_boot, *card_storage,
                card_stores.empty()
                    ? helm::ImageFetch{}
                    : helm::release_fetch(card_stores, image_verifier.get(), &fetch_stats));
            daemon_config.card_images = &*card_images;
            daemon_config.card_updater = &*card_updater;
        }
    }
#if AK_CARDLESS_HOSTS
    // A kvm host's helm disk (helm-kvm-guests tasks 10 and 5b): its
    // partitions are this guest's (the disk is passed through whole),
    // its boot entries the host's, set by hull. Without the disk, or a
    // store to keep the slots' descriptors in, helm guest images are
    // refused and the host keeps running what it has.
    helm::RelayedBootControl disk_boot;
    std::unique_ptr<helm::EspHelmDiskStorage> disk_storage;
    std::optional<helm::BootImageKeeper> helm_guest_images;
    std::optional<helm::BootImageKeeper> storage_vm_images;
    std::array<std::optional<helm::BootImageKeeper>, ak::proto::max_service_vms> service_vm_images;
    std::optional<helm::HelmDiskUpdater> helm_disk;
    // The planned handover (task 5b): the helm guest image hull asks for,
    // fetched from the boot stores and streamed on hull's image port on a
    // thread of its own, one at a time.
    helm::ImageFetch guest_image_fetch;
    std::atomic<bool> image_upload_busy{false};
    std::jthread image_upload;
    if (cfg.profile == ak::proto::Profile::kvm) {
        auto layout = helm::find_helm_disk_layout();
        if (!layout) {
            std::println(stderr, "{}: helm disk: {} {}; helm guest images are refused", log_name,
                         helm::to_string(layout.error().error), layout.error().label);
        } else if (!store) {
            std::println(stderr, "{}: helm disk: no store; helm guest images are refused",
                         log_name);
        } else {
            disk_storage =
                std::make_unique<helm::EspHelmDiskStorage>(layout->esp.device, "/run/ak-helm/esp");
            helm_guest_images.emplace(cfg.server_id, &*store, verifier.get(), image_verifier.get(),
                                      ak::proto::HostImageKind::helm_guest);
            if (const auto v = helm_guest_images->load();
                v != helm::PolicyVerdict::kept && v != helm::PolicyVerdict::none) {
                std::println(stderr, "{}: stored helm guest image assignment: {}", log_name,
                             helm::to_string(v));
            }
            guest_image_fetch =
                card_stores.empty()
                    ? helm::ImageFetch{}
                    : helm::release_fetch(card_stores, image_verifier.get(), &fetch_stats);
            helm_disk.emplace(&*store, disk_boot, *disk_storage, guest_image_fetch);
            if (guest_image_fetch && cfg.mailbox_vsock) {
                daemon_config.stream_helm_image = [&image_upload, &image_upload_busy,
                                                   &guest_image_fetch](
                                                      std::vector<std::byte> descriptor) {
                    if (image_upload_busy.exchange(true)) {
                        std::println(stderr, "{}: helm image stream: one is already running",
                                     log_name);
                        return;
                    }
                    image_upload = std::jthread{[&image_upload_busy, &guest_image_fetch,
                                                 descriptor = std::move(descriptor)] {
                        const auto deadline =
                            std::chrono::steady_clock::now() + std::chrono::minutes{5};
                        const auto image = ak::proto::decode_host_image(descriptor);
                        std::expected<std::vector<std::byte>, ak::objstore::FetchError> bytes =
                            std::unexpected(ak::objstore::FetchError::not_found);
                        if (image) {
                            bytes = guest_image_fetch(*image, deadline);
                        }
                        auto link = helm::VsockLink::connect_vsock(helm::vsock_host_cid,
                                                                   helm::image_stream::vsock_port);
                        const bool sent = bytes && link &&
                                          helm::image_stream::send_all(std::move(*link), descriptor,
                                                                       std::move(*bytes), deadline);
                        std::println(stderr, "{}: helm image stream: {}", log_name,
                                     sent     ? "sent"
                                     : !bytes ? "the image could not be fetched"
                                              : "hull did not take it");
                        image_upload_busy = false;
                    }};
                };
            }
            daemon_config.helm_disk = &*helm_disk;
            daemon_config.helm_guest_images = &*helm_guest_images;
            // The storage VM image the slots carry (storage-vm-nvme task 6).
            storage_vm_images.emplace(cfg.server_id, &*store, verifier.get(), image_verifier.get(),
                                      ak::proto::HostImageKind::storage_vm);
            if (const auto v = storage_vm_images->load();
                v != helm::PolicyVerdict::kept && v != helm::PolicyVerdict::none) {
                std::println(stderr, "{}: stored storage VM image assignment: {}", log_name,
                             helm::to_string(v));
            }
            daemon_config.storage_vm_images = &*storage_vm_images;
            // A storage host's service VM images, one per service
            // (hull-host-agent task 12e-2).
            for (std::size_t i = 0; i < helm::slot_services.size(); ++i) {
                const auto service = helm::slot_services.at(i);
                auto& keeper = service_vm_images.at(i);
                keeper.emplace(cfg.server_id, &*store, verifier.get(), image_verifier.get(),
                               ak::proto::HostImageKind::service_vm, service);
                if (const auto v = keeper->load();
                    v != helm::PolicyVerdict::kept && v != helm::PolicyVerdict::none) {
                    std::println(stderr, "{}: stored {} service VM image assignment: {}", log_name,
                                 ak::proto::to_string(service), helm::to_string(v));
                }
                daemon_config.service_vm_images.at(i) = &*keeper;
            }
            daemon_config.disk_boot = &disk_boot;
        }
    }
#endif  // AK_CARDLESS_HOSTS: without it helm.conf cannot say profile kvm, and the
        // daemon refuses helm guest, storage VM and service VM images (no keeper).
    std::optional<helm::CardWatchdog> card_watchdog;
    if (cfg.card_watchdog) {
        auto opened = helm::CardWatchdog::open(*cfg.card_watchdog);
        if (!opened) {
            std::println(stderr, "{}: card-watchdog {}: {}", log_name, cfg.card_watchdog->string(),
                         opened.error());
            return exit_failed;
        }
        card_watchdog.emplace(std::move(*opened));
        daemon_config.card_watchdog = &*card_watchdog;
    }
    if (cfg.card_status) {
        helm::CardStatusConfig status{};
        status.emmc_device = *cfg.card_status;
        const std::filesystem::path soc{"/sys/class/thermal/thermal_zone0/temp"};
        if (std::error_code ec; std::filesystem::exists(soc, ec)) {
            status.sensors.push_back({.sensor = ak::proto::CardSensor::soc, .temp = soc});
        }
        daemon_config.card_status = std::move(status);
    }
    std::optional<helm::CardPlacementKeeper> card_placement;
    if (card_gate && card_gate->facts) {
        card_placement.emplace(cfg.server_id, card_gate->facts->serial, store ? &*store : nullptr,
                               verifier.get(), card_vars.get());
        if (const auto v = card_placement->load();
            v != helm::PolicyVerdict::kept && v != helm::PolicyVerdict::none) {
            std::println(stderr, "{}: stored card placement: {}", log_name, helm::to_string(v));
        }
        daemon_config.card_placement = &*card_placement;
    }

    helm::PowerPolicyKeeper power_policy{cfg.server_id, store ? &*store : nullptr, verifier.get()};
    const auto loaded = power_policy.load();
    if (loaded != helm::PolicyVerdict::kept && loaded != helm::PolicyVerdict::none) {
        std::println(stderr, "{}: stored power policy: {}", log_name, helm::to_string(loaded));
    }
    daemon_config.power_policy = &power_policy;
    // The standing set (cold-start Requirement 4): the pinned instances
    // helm starts after its power returns, with no controller.
    helm::StandingSetKeeper standing_set{cfg.server_id, store ? &*store : nullptr, anchor.get(),
                                         verifier.get()};
    if (const auto v = standing_set.load();
        v != helm::StandingVerdict::kept && v != helm::StandingVerdict::none) {
        std::println(stderr, "{}: stored standing set: {}", log_name, helm::to_string(v));
    }
    daemon_config.standing_set = &standing_set;
    // The network frames of its NICs (Requirement 5.2), replayed to the
    // network roles before the standing starts.
    helm::StandingFrames standing_frames{cfg.server_id, store ? &*store : nullptr, verifier.get()};
    const auto frames_kept =
        standing_frames.load(standing_set.current() ? &*standing_set.current() : nullptr);
    if (frames_kept > 0) {
        std::println(stderr, "{}: {} stored frame(s) for standing NICs", log_name, frames_kept);
    }
    daemon_config.standing_frames = &standing_frames;
    // The time floor (cold-start Requirement 7): the newest stored, raised
    // by the stored policy's; certificates are checked against
    // max(RTC, floor).
    helm::TimeFloor time_floor{store ? &*store : nullptr};
    if (auto ok = time_floor.load(); !ok) {
        std::println(stderr, "{}: time floor: {}", log_name, helm::to_string(ok.error()));
    }
    if (power_policy.from_record()) {
        (void)time_floor.observe(power_policy.current().time_floor);
    }
    if (standing_set.current()) {
        (void)time_floor.observe(standing_set.current()->time_floor);
    }
    const auto started_at = helm::TimeFloor::rtc_now();
    const bool rtc_below_floor = !time_floor.rtc_trusted(started_at);
    if (rtc_below_floor) {
        std::println(stderr, "{}: RTC reads {} s, below the time floor {} s: not trusted", log_name,
                     helm::TimeFloor::rtc_now(), time_floor.floor());
    }
    daemon_config.time_floor = &time_floor;
    auto returned = helm::helm_power_returned(cfg.power_marker);
    if (!returned) {
        // Waiting when helm only restarted is the safe mistake.
        std::println(stderr, "{}: power marker {}: errno {}; assuming power returned", log_name,
                     cfg.power_marker.string(), returned.error());
    }
    // A helm that restarted in place takes the boot the host still runs
    // (bluefield2-control-card task 12): hull keeps that boot's epoch.
    daemon_config.resume_host_boot = returned && !*returned;
    const auto& policy = power_policy.current();
    // `power-on-policy skip` counts as a restart: no wait.
    auto plan =
        helm::plan_power_on(policy, cfg.apply_power_policy && returned.value_or(true),
                            helm::HostPowerOverride::none, helm::draw_jitter(policy.max_jitter_ms));
    // On a BlueField card helm's power returns only with the host's, so the
    // stagger is the BMC's AC recovery delay (bluefield2-control-card
    // Requirement 3.5): helm keeps it in step with the policy and waits
    // only the remainder, and only after an AC loss (LastResetCause).
    // A kvm host's BMC is only the power relay's fallback: helm's guest
    // restarts under a running host, so the stagger is not the BMC's.
    bool bmc_delay = false;
    if (bmc_power && cfg.profile != ak::proto::Profile::kvm) {
        constexpr helm::BmcDelayRange bmc_range{};
        if (host_bios != nullptr) {
            const auto synced = helm::sync_power_recovery(*host_bios, policy, bmc_range);
            if (!synced) {
                std::println(stderr, "{}: AC recovery delay: {}", log_name,
                             helm::to_string(synced.error()));
            } else if (*synced == helm::RecoverySync::staged) {
                std::println(stderr, "{}: AC recovery delay staged for the host's next boot",
                             log_name);
            }
            daemon_config.on_power_policy = [host_bios,
                                             bmc_range](const ak::proto::PowerPolicy& p) {
                if (auto ok = helm::sync_power_recovery(*host_bios, p, bmc_range); !ok) {
                    std::println(stderr, "{}: AC recovery delay: {}", log_name,
                                 helm::to_string(ok.error()));
                }
            };
        }
        if (cfg.apply_power_policy) {
            const auto reason =
                host_bios != nullptr ? host_bios->power_on_reason() : helm::PowerOnReason::unknown;
            const auto bmc_plan =
                helm::plan_bmc_power_on(policy, reason, helm::HostPowerOverride::none, bmc_range);
            plan = bmc_plan.plan;
            bmc_delay = bmc_plan.bmc_delay;
        }
    }
    if (cfg.key_epochs) {
        auto epochs = helm::KeyEpochs::open(*cfg.key_epochs);
        if (!epochs) {
            std::println(stderr, "{}: key epochs {}: {}", log_name, cfg.key_epochs->string(),
                         helm::to_string(epochs.error()));
            return exit_failed;
        }
        daemon_config.key_epochs = std::move(*epochs);
    } else {
        std::println(stderr, "{}: no key-epochs file: tunnel key rotations last until restart",
                     log_name);
    }

    // The boot cache's state behind every inventory (cold-start Requirement
    // 8.2).
    daemon_config.boot_cache = [&power_policy, &standing_set, &store, &images] {
        helm::BootImages held;
        if (images) {
            held.lkg = images->digest(helm::ImageSlot::lkg);
            held.previous = images->digest(helm::ImageSlot::previous);
        }
        return helm::make_boot_cache(held, standing_set.generation(), power_policy,
                                     store ? &*store : nullptr);
    };
    // After the power-on wait: one cold_start report per power return
    // (Requirement 8.1), queued so it goes out on the first connection.
    std::unique_ptr<helm::ControllerLink> link;
    helm::HelmDaemon* daemon_ptr = nullptr;  // set once the daemon exists
    // A decommission in progress resumes before anything else, and its
    // record lives in the sealed store (Requirement 5.5).
    daemon_config.store = store ? &*store : nullptr;
    // Requirement 5.4, once identity_cleared is queued: give the link a
    // little while to deliver the last reports, then remove the TLS keys
    // and the master key file, destroy the sealed store (which takes the
    // decommission record with it) and stop. helm's server ID is in its
    // configuration file, which the operator replaces; without TLS keys
    // this helm cannot reach a controller again until it is re-enrolled.
    // With an enrollment endpoint, helm renews its certificate on its own
    // thread (Requirement 2.3), stopped before the keys go.
    std::jthread renewer;
    daemon_config.on_decommissioned = [&link, &store, &stop, &cfg, &renewer, &attestation] {
        constexpr auto drain_limit = std::chrono::seconds{30};
        const auto give_up = std::chrono::steady_clock::now() + drain_limit;
        while (link && link->stats().pending_reports > 0 &&
               std::chrono::steady_clock::now() < give_up) {
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
        }
        if (renewer.joinable()) {
            renewer.request_stop();
            renewer.join();
        }
        if (attestation) {
            if (auto ok = attestation->forget_keys(); !ok) {
                std::println(stderr, "{}: decommission: attestation keys: {}", log_name,
                             helm::to_string(ok.error()));
            }
        }
        std::error_code ec;
        for (const auto& path : {cfg.key, cfg.cert}) {
            std::filesystem::remove(path, ec);
            if (ec) {
                std::println(stderr, "{}: decommission: remove {}: {}", log_name, path.string(),
                             ec.message());
            }
        }
        if (cfg.master_key) {
            std::filesystem::remove(*cfg.master_key, ec);
        }
        if (store) {
            if (auto ok = store->erase(); !ok) {
                std::println(stderr, "{}: decommission: sealed store erase: {}", log_name,
                             helm::to_string(ok.error()));
            }
        }
        std::println(stderr, "{}: decommissioned: keys, media and identity cleared", log_name);
        (void)stop.request_stop();
    };
    // host_power `off` on a card (Requirement 3.3): the last reports out
    // before the BMC takes helm's power with the host's.
    daemon_config.before_host_off = [&link] {
        constexpr auto flush_limit = std::chrono::seconds{5};
        const auto give_up = std::chrono::steady_clock::now() + flush_limit;
        while (link && link->stats().pending_reports > 0 &&
               std::chrono::steady_clock::now() < give_up) {
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
    };
    // A planned handover on kvm (task 5b) ends this guest the same way:
    // the reports go out first. The sealed store writes through, so it
    // holds nothing to flush.
    if (cfg.profile == ak::proto::Profile::kvm) {
        daemon_config.before_handover = daemon_config.before_host_off;
    }
    const bool power_returned = returned.value_or(true);
    daemon_config.on_boot = [&link, &daemon_ptr, &time_floor, &store, power_returned, started_at,
                             rtc_below_floor, bmc_delay,
                             waited = plan.wait](const helm::BootResult& booted) {
        std::println(stderr, "{}: boot: {} slot(s) ready, {} faulted, host {}", log_name,
                     booted.ready.size(), booted.faulted.size(),
                     booted.host_released ? "released" : "held");
        if (!power_returned || !link) {
            return;
        }
        // Where hull came from: the image helm filled the boot function
        // with when the report goes, or the boot layer when helm does not
        // fill it.
        auto send = [&link, &time_floor, &store, &daemon_ptr, started_at, rtc_below_floor,
                     bmc_delay, waited](std::vector<ak::proto::StandingStartResult> standing) {
            const auto* hull_boot = daemon_ptr != nullptr && daemon_ptr->host_boot()
                                        ? &*daemon_ptr->host_boot()
                                        : nullptr;
            (void)link->report(helm::make_cold_start(
                {.power_return_time = started_at,
                 .time_floor = time_floor.floor(),
                 .waited = waited,
                 .boot_source =
                     hull_boot != nullptr ? hull_boot->source : ak::proto::BootSource::netboot,
                 .rtc_below_floor = rtc_below_floor,
                 .assigned_image_unavailable =
                     hull_boot != nullptr && hull_boot->assigned_unavailable,
                 // The BMC held the stagger (a BlueField card).
                 .bmc_delay = bmc_delay,
                 .standing = std::move(standing)},
                store ? &*store : nullptr));
        };
        // Standing starts go before any envelope (Requirement 4.4); the
        // report waits for their first round, so it lists every one.
        const bool standing =
            daemon_ptr != nullptr &&
            daemon_ptr->expect_standing([send](const std::vector<helm::StandingAttempt>& round) {
                std::println(stderr, "{}: standing starts: {} instance(s) tried", log_name,
                             round.size());
                send(helm::standing_results(round));
            });
        if (!standing) {
            send({});
        }
    };

    // The mailbox function. Slots hull rings for go to the daemon from the
    // server's thread, which starts only once the daemon exists.
    DetachedHostPort detached;
    helm::HostPort* host = &detached;
#if AK_HAS_LIBVFIO_USER
    std::unique_ptr<helm::MailboxVfuServer> mailbox;
    if (cfg.mailbox) {
        auto created = helm::MailboxVfuServer::create(
            cfg.mailbox->string(),
            [&daemon_ptr](helm::HostSlotKind /*kind*/, const helm::mailbox::Slot& slot) {
                daemon_ptr->post_host_slot(slot);
            });
        if (!created) {
            std::println(stderr, "{}: mailbox {}: {}", log_name, cfg.mailbox->string(),
                         created.error());
            return exit_failed;
        }
        mailbox = std::move(*created);
        host = &mailbox->host_port();
    }
#endif
    // A card that failed its checks opens no mailbox (Requirement 1.1):
    // the host port stays detached.
    if (cfg.mailbox_link && !card_parks) {
        auto opened = helm::PacketLink::open(*cfg.mailbox_link);
        if (!opened) {
            std::println(stderr, "{}: mailbox-link {}: {}", log_name, *cfg.mailbox_link,
                         helm::to_string(opened.error()));
            return exit_failed;
        }
        mailbox_link = std::move(*opened);
        link_mailbox = std::make_unique<helm::Mailbox>(
            [&daemon_ptr](helm::HostSlotKind /*kind*/, const helm::mailbox::Slot& slot) {
                daemon_ptr->post_host_slot(slot);
            });
        // Epoch 0 until helm boots the host: what hull reads from a
        // provisioning file without a frame.
        // A slot from hull is this boot's (frames carry the boot epoch),
        // so hull is up and HTTP Boot stops (dpu-profiles Requirement 4.3).
        ethernet_mailbox = std::make_unique<helm::EthernetMailbox>(
            *mailbox_link, 0,
            [mb = link_mailbox.get(), hb = http_boot.get()](helm::HostSlotKind kind,
                                                            const helm::mailbox::Slot& slot) {
                if (hb != nullptr) {
                    hb->hull_up();
                }
                mb->host_slot(kind, slot);
            });
        link_mailbox->set_transport(*ethernet_mailbox);
        host = link_mailbox.get();
    }
    // kvm (helm-kvm-guests task 5b): the same frames over a vsock stream
    // to hull, redialled whenever hull hangs up. hull's hello names the
    // epoch, and helm's loop sends the heartbeat hull fences on.
#if AK_CARDLESS_HOSTS
    if (cfg.mailbox_vsock) {
        const auto port = *cfg.mailbox_vsock;
        auto redial = std::make_unique<helm::RedialLink>(
            [port] { return helm::VsockLink::connect_vsock(helm::vsock_host_cid, port); });
        if (const auto& e = redial->last_error()) {
            // Not fatal: hull listens once it has promoted this guest.
            std::println(stderr, "{}: mailbox-vsock {}: {}; dialling again", log_name, port,
                         helm::to_string(*e));
        }
        mailbox_link = std::move(redial);
        link_mailbox = std::make_unique<helm::Mailbox>(
            [&daemon_ptr](helm::HostSlotKind /*kind*/, const helm::mailbox::Slot& slot) {
                daemon_ptr->post_host_slot(slot);
            });
        ethernet_mailbox = std::make_unique<helm::EthernetMailbox>(
            *mailbox_link, 0,
            [mb = link_mailbox.get()](helm::HostSlotKind kind, const helm::mailbox::Slot& slot) {
                mb->host_slot(kind, slot);
            });
        ethernet_mailbox->follow_hello_epoch();
        ethernet_mailbox->enable_heartbeat();
        link_mailbox->set_transport(*ethernet_mailbox);
        host = link_mailbox.get();
        // hull asks this guest for its frame (hull-host-agent task 13):
        // the first ask of this helm's life begins the host boot, on the
        // daemon's loop, which owns the store. A helm that is not
        // enrolled as its configured server has no server ID to give.
        const bool enrolled_here = enrollment.enrolled() && enrollment.server_id() == cfg.server_id;
        kvm_provisioner.emplace(
            helm::KvmProvisionerConfig{.server_id = enrolled_here ? cfg.server_id : 0,
                                       .cell_id = cfg.cell_id},
            store ? &*store : nullptr, anchor.get(), &service_layouts, *ethernet_mailbox);
        daemon_config.on_loop = [&kvm_provisioner, failures = std::uint64_t{0},
                                 begun = std::uint64_t{0}]() mutable {
            kvm_provisioner->step();
            const auto& s = kvm_provisioner->stats();
            if (s.boots_begun != begun) {
                begun = s.boots_begun;
                const auto& f = *kvm_provisioner->frame();
                std::println(stderr, "{}: host boot {} begun for hull ({} layout byte(s))",
                             log_name, f.boot_epoch, f.layout.size());
            }
            if (s.boot_failures != failures) {
                failures = s.boot_failures;
                const auto& e = kvm_provisioner->last_failure();
                std::println(stderr, "{}: host boot for hull: {}; trying again on hull's next ask",
                             log_name, e ? helm::to_string(e->error) : "unknown");
            }
        };
        // PROVISIONED: PCR 15 is final, so the next quote is this boot's.
        daemon_config.router.on_provisioned = [&kvm_provisioner,
                                               &renew_now](const helm::mailbox::Provisioned& p) {
            const auto verdict = kvm_provisioner->on_provisioned(p);
            std::println(stderr, "{}: hull measured boot {} ({})", log_name, p.boot_epoch,
                         helm::to_string(verdict));
            if (verdict != helm::ProvisionedVerdict::mismatched) {
                renew_now.request();
            }
        };
    }
#endif  // AK_CARDLESS_HOSTS (mailbox-vsock needs profile kvm)
    if (host == &detached) {
        std::println(stderr, "{}: no mailbox: commands are refused", log_name);
    }

    std::map<std::string, helm::sideband_frame::PublicKey> memory_pins;  // no store
    helm::HelmDaemon daemon{
        std::move(daemon_config),
        keys,
        *audit,
        *host,
        *active_backplane,
        [&cfg, &split_key, &host_storage_key, &on_data_card, &store,
         &memory_pins](helm::SlotNumber slot)
            -> std::expected<std::unique_ptr<helm::Binding>, helm::BindingError> {
            const auto& entry = cfg.slots.at(slot);
            if (entry.host_storage_vm) {
                if (!host_storage_key) {
                    return std::unexpected(helm::BindingError::io);  // not this placement
                }
                auto e = helm::EthernetSideband::open(
                    *cfg.mailbox_link, helm::sideband_frame::Role::control, *entry.host_storage_vm,
                    *host_storage_key, [](const helm::sideband_frame::PublicKey&) { return true; });
                if (!e) {
                    return std::unexpected(helm::BindingError::io);
                }
                if (!(*e)->wait_open(split_open_wait)) {
                    return std::unexpected(helm::BindingError::timed_out);  // tried again
                }
                std::println(stderr, "{}: slot {}: sideband open on {} to host storage VM {}",
                             log_name, slot, *cfg.mailbox_link, *entry.host_storage_vm);
                return std::unique_ptr<helm::Binding>{std::move(*e)};
            }
            if (on_data_card(entry)) {
                // The data role's key is pinned when its first session
                // opens (its enrollment) and only that key is taken after,
                // until a new placement forgets it.
                auto accept = [&store, &memory_pins,
                               name =
                                   std::string{helm::sideband_pin_prefix} + std::to_string(slot)](
                                  const helm::sideband_frame::PublicKey& peer) {
                    if (!store) {
                        return memory_pins.try_emplace(name, peer).first->second == peer;
                    }
                    const auto pin = store->get(name);
                    if (!pin) {
                        return false;  // unreadable: no session until it reads
                    }
                    if (*pin) {
                        return std::ranges::equal(**pin, peer);
                    }
                    return store->put(name, peer).has_value();
                };
                auto e = helm::EthernetSideband::open(
                    *cfg.split_sideband, helm::sideband_frame::Role::control,
                    static_cast<std::uint8_t>(slot), *split_key, std::move(accept));
                if (!e) {
                    return std::unexpected(helm::BindingError::io);
                }
                if (!(*e)->wait_open(split_open_wait)) {
                    return std::unexpected(helm::BindingError::timed_out);  // tried again
                }
                std::println(stderr, "{}: slot {}: sideband open on {} to the data card", log_name,
                             slot, *cfg.split_sideband);
                return std::unique_ptr<helm::Binding>{std::move(*e)};
            }
#if AK_CARDLESS_HOSTS
            if (entry.vsock_port) {
                auto v = helm::VsockBinding::connect(*entry.vsock_port);
                if (!v) {
                    return std::unexpected(v.error());
                }
                return std::unique_ptr<helm::Binding>{std::move(*v)};
            }
#endif
            auto b = helm::SocketBinding::connect(entry.process.ready_path);
            if (!b) {
                return std::unexpected(b.error());
            }
            return std::unique_ptr<helm::Binding>{std::move(*b)};
        },
        [&link](ak::proto::ReportBody body) {
            if (link) {
                (void)link->report(std::move(body));
            }
        }};

    daemon_ptr = &daemon;

    helm::ControllerSession session{cfg.server_id, *boot_id,
                                    [&daemon] { return daemon.inventory(); }, daemon};
    session.set_boot_cache_source([&daemon] { return daemon.boot_cache(); });
    // Enrollment: the controller seals volume keys to this key.
    if (auto pk = se->transport_public_key(); pk) {
        ak::proto::Enrollment transport;
        std::ranges::copy(*pk, transport.transport_key.begin());
        session.set_enrollment(transport);
    } else {
        std::println(stderr, "{}: secure element transport key: {}", log_name,
                     helm::to_string(pk.error()));
        return exit_failed;
    }
    // An enrolled helm's certificate lifetime: the link stays closed once
    // it has expired (Requirement 2.3), and the renewer renews a third of
    // it before then.
    std::optional<helm::CertificateLifetime> lifetime;
    if (attestation) {
        auto l = helm::certificate_lifetime(*cert);
        if (!l) {
            std::println(stderr, "{}: {}: {}", log_name, cfg.cert.string(), l.error());
            return exit_failed;
        }
        lifetime = *l;
    }
    std::atomic<std::int64_t> cert_not_after{lifetime ? lifetime->not_after
                                                      : std::numeric_limits<std::int64_t>::max()};
    const auto link_tls = [&ca, &cfg, &time_floor](std::string cert_pem, std::string key_pem) {
        return ak::tls::Config{.role = ak::tls::Role::client,
                               .ca_pem = *ca,
                               .cert_pem = std::move(cert_pem),
                               .key_pem = std::move(key_pem),
                               .peer_name = cfg.controller_name,
                               .verification_time = [&time_floor] {
                                   return std::optional{time_floor.verification_time_now()};
                               }};
    };
    helm::LinkOptions link_options{
        .host = cfg.controller_host, .port = cfg.controller_port, .tls = link_tls(*cert, *key)};
    if (attestation) {
        link_options.may_connect = [&cert_not_after] {
            return helm::TimeFloor::rtc_now() < cert_not_after.load();
        };
    }
    auto created = helm::ControllerLink::create(std::move(link_options), session);
    if (!created) {
        std::println(stderr, "{}: TLS configuration: {}", log_name,
                     ak::tls::to_string(created.error()));
        return exit_usage;
    }
    link = std::move(*created);

    // Renewal over mTLS with the current certificate; the link reconnects
    // with each new one. A failure retries from a minute, doubling to an
    // hour, until the certificate expires and after.
    if (attestation && enrollment.enrolled() && enrollment.server_id() == cfg.server_id) {
        renewer = std::jthread{[&cfg, &enroll_ca, &attestation, &link, &link_tls, &cert_not_after,
                                &renew_now, key = *key, due = helm::renewal_due(*lifetime)](
                                   const std::stop_token& st) mutable {
            constexpr auto min_retry = std::chrono::minutes{1};
            constexpr auto max_retry = std::chrono::hours{1};
            auto retry = std::chrono::duration_cast<std::chrono::seconds>(min_retry);
            auto next = std::chrono::system_clock::from_time_t(static_cast<std::time_t>(due));
            while (!renew_now.wait(st, next)) {
                const auto current = read_file(cfg.cert);
                auto mtls = current ? ak::tls::Context::create({.role = ak::tls::Role::client,
                                                                .ca_pem = *enroll_ca,
                                                                .cert_pem = *current,
                                                                .key_pem = key,
                                                                .peer_name = cfg.enroll_name})
                                    : std::unexpected(ak::tls::Error::bad_config);
                std::expected<helm::CertificateLifetime, helm::EnrollError> renewed =
                    std::unexpected(helm::EnrollError{.failure = helm::EnrollFailure::transport,
                                                      .detail = "certificate does not load"});
                if (mtls) {
                    helm::EnrollmentClient client{
                        *attestation, [&cfg, &mtls](std::string_view path, std::string_view body) {
                            return helm::https_post(*mtls, cfg.enroll_host, cfg.enroll_port, path,
                                                    body, enroll_timeout);
                        }};
                    renewed = helm::renew_certificate(client, cfg.server_id, cfg.cert);
                }
                if (!renewed) {
                    std::println(stderr, "{}: renewal: {}: {}; retrying in {} s", log_name,
                                 helm::to_string(renewed.error().failure), renewed.error().detail,
                                 retry.count());
                    next = std::chrono::system_clock::now() + retry;
                    retry = std::min(retry * 2,
                                     std::chrono::duration_cast<std::chrono::seconds>(max_retry));
                    continue;
                }
                cert_not_after.store(renewed->not_after);
                const auto pem = read_file(cfg.cert);
                if (!pem || !link->reload(link_tls(*pem, key))) {
                    std::println(stderr, "{}: renewal: the link cannot load the new certificate",
                                 log_name);
                }
                std::println(stderr, "{}: certificate renewed, valid until {}", log_name,
                             renewed->not_after);
                retry = std::chrono::duration_cast<std::chrono::seconds>(min_retry);
                next = std::chrono::system_clock::from_time_t(
                    static_cast<std::time_t>(helm::renewal_due(*renewed)));
            }
        }};
    }

    // The host stays in reset for the policy's wait; the loop keeps the
    // controller link served meanwhile and boots when it has passed.
    std::println(stderr, "{}: boot {:#x}: tier {} slot {}{}, host released in {} ms", log_name,
                 *boot_id, policy.tier, policy.slot,
                 power_policy.from_record() ? "" : " (default policy)", plan.wait.count());
    if (daemon.load_decommission()) {
        std::println(stderr, "{}: resuming the decommission a power loss interrupted", log_name);
    }
    daemon.schedule_boot(std::chrono::steady_clock::now() + plan.wait);

    std::jthread link_runner{[&link](const std::stop_token& st) { link->run(st); }};
#if AK_HAS_LIBVFIO_USER
    // Serves one client after another (an L1 QEMU restart reconnects)
    // until stopped. A libvfio-user failure leaves helm without a mailbox:
    // commands then fail to post, and the host start timeout reboots the
    // host once, as for a hull that never came up.
    std::jthread mailbox_runner;
    if (mailbox) {
        std::println(stderr, "{}: mailbox: serving {}", log_name, cfg.mailbox->string());
        mailbox_runner = std::jthread{[&mailbox] {
            if (auto served = mailbox->serve(); !served) {
                std::println(stderr, "{}: mailbox: {}", log_name, served.error());
            }
        }};
    }
#endif
    // Frames from hull, and resends of an unacknowledged command, on a
    // thread of their own; slots go to the daemon as from the vfu server.
    std::jthread link_mailbox_runner;
    if (ethernet_mailbox) {
        if (cfg.mailbox_vsock) {
            std::println(stderr, "{}: mailbox: vsock port {}", log_name, *cfg.mailbox_vsock);
        } else {
            std::println(stderr, "{}: mailbox: Ethernet on {}", log_name, *cfg.mailbox_link);
        }
        link_mailbox_runner = std::jthread{[&ethernet_mailbox](const std::stop_token& st) {
            constexpr int tick_ms = 20;
            while (!st.stop_requested()) {
                pollfd p{.fd = ethernet_mailbox->fd(), .events = POLLIN, .revents = 0};
                (void)::poll(&p, 1, tick_ms);
                ethernet_mailbox->pump();
                ethernet_mailbox->tick();
            }
        }};
    }
    // DHCP and HTTP for the host's firmware, on a thread of their own.
    std::jthread http_boot_runner;
    if (http_boot && host_booter) {
        std::println(stderr, "{}: http-boot: serving on {}", log_name, *cfg.http_boot);
        http_boot_runner = std::jthread{[&http_boot](const std::stop_token& st) {
            constexpr std::chrono::milliseconds tick{20};
            while (!st.stop_requested()) {
                http_boot->step(tick);
            }
        }};
    }
    daemon.run(stop.get_token());

    std::println(stderr, "{}: stopping", log_name);
    if (http_boot_runner.joinable()) {
        http_boot_runner.request_stop();
        http_boot_runner.join();
    }
    if (link_mailbox_runner.joinable()) {
        link_mailbox_runner.request_stop();
        link_mailbox_runner.join();
    }
#if AK_HAS_LIBVFIO_USER
    if (mailbox_runner.joinable()) {
        mailbox->stop();
        mailbox_runner.join();
    }
#endif
    if (renewer.joinable()) {
        renewer.request_stop();
        renewer.join();
    }
    link_runner.request_stop();
    link_runner.join();
    daemon.shutdown();
    return 0;
}

}  // namespace

auto main(int argc, char** argv) -> int {
    helm_argv = argv;
    (void)std::signal(SIGPIPE, SIG_IGN);
    // Block the stop signals in every thread; the signal thread waits for them.
    sigset_t stop_signals;
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGTERM);
    sigaddset(&stop_signals, SIGINT);
    (void)::pthread_sigmask(SIG_BLOCK, &stop_signals, nullptr);

    const std::vector<std::string_view> args(argv + 1, argv + argc);
    if ((args.size() != 2 && (args.size() != 4 || args[2] != "--host")) ||
        (args[0] != "--config" && args[0] != "--check")) {
        std::print(stderr, "{}", usage);
        return exit_usage;
    }
    const auto text = read_file(std::filesystem::path{args[1]});
    if (!text) {
        std::println(stderr, "{}: cannot read {}", log_name, args[1]);
        return exit_usage;
    }
    // A kvm host's helm guest: hull hands it the model profile's helm
    // section beside its helm.conf (host-model-profiles task 6), and the
    // guest's slots are the image's and the model's together.
    const auto model_path =
        std::filesystem::path{args[1]}.parent_path() / helm::helm_model_section_path;
    std::error_code ec;
    const bool has_model = std::filesystem::exists(model_path, ec);
    std::optional<std::string> model;
    if (has_model) {
        model = read_file(model_path);
        if (!model) {
            std::println(stderr, "{}: cannot read {}", log_name, model_path.string());
            return exit_usage;
        }
    }
    // A card's host section (server-provisioning Requirement 2.6).
    std::optional<std::string> host;
    std::string host_note;
    if (args.size() == 4) {
        const std::filesystem::path host_path{args[3]};
        if (std::filesystem::exists(host_path, ec)) {
            host = read_file(host_path);
            if (!host) {
                std::println(stderr, "{}: cannot read {}", log_name, host_path.string());
                return exit_usage;
            }
            host_note = " with " + host_path.string();
        } else {
            std::println(stderr, "{}: no host section at {}", log_name, host_path.string());
            host_note = " (no host section at " + host_path.string() + ")";
        }
    }
    auto cfg = helm::parse_helm_config(*text, model, host);
    if (!cfg) {
        std::println(stderr, "{}: {}{}{}: {}", log_name, args[1],
                     model ? " with " + model_path.string() : std::string{}, host_note,
                     cfg.error());
        return exit_usage;
    }
    if (model && cfg->profile != ak::proto::Profile::kvm) {
        std::println(stderr, "{}: {}: a model section is only for a kvm host's helm guest",
                     log_name, model_path.string());
        return exit_usage;
    }
    if (model) {
        std::println(stderr, "{}: model section {}: {} slot(s) in all", log_name,
                     model_path.string(), cfg->slots.size());
    }
    if (args[0] == "--check") {
        const auto server = cfg->server_id != 0 ? std::to_string(cfg->server_id)
                                                : std::string{"learned at enrollment"};
        std::println("{}: ok: server {}, {} slot(s)", args[1], server, cfg->slots.size());
        return 0;
    }
    return run(*cfg);
}
