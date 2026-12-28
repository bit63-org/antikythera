// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// hull's helm supervisor (.kiro/specs/helm-kvm-guests/ task 3,
// Requirements 3.1, 3.2, 3.4, 3.5, 4.1, 4.2, 10.1, 10.2; design "hull's
// helm supervisor"). On `kvm` there is no helm card: hull starts helm
// itself, in one to three Cloud Hypervisor guests (the helm group), before
// it opens the mailbox, from what its signed UKI holds.
//
// - The image. A guest boots only from a helm guest image whose signed
//   HostImage descriptor (kind helm_guest) verifies under the helm image
//   keys compiled into hull, and whose bytes match the descriptor's size
//   and digest (verify_helm_guest_image). hull-init checks the file the
//   boot loader delivered before the supervisor starts a guest from it.
//   The file is in hull's initramfs, which only root can write, so the
//   bytes Cloud Hypervisor later reads are the bytes checked.
// - The guest. Each guest is a VMM started by the existing jailed launcher
//   (vmm_launcher.hpp: own UID, namespaces, Landlock, cgroup, no
//   capabilities), unchanged, with the image as its kernel (direct kernel
//   boot, no guest firmware), its vCPUs pinned one-to-one onto its seat's
//   CPUs, its memory 1 GiB huge pages faulted in at creation, and a vsock
//   device whose host end is a Unix socket in its run directory. The
//   VMM's ID is helm_guest_vm_id(guest), outside every tenant's: a tenant
//   command naming one is refused (Requirement 3.5).
// - The states (proto::HelmGuestState):
//     starting  its VMM runs and the guest is booting;
//     standby   the guest is up; it holds no device and no connected port;
//     active    it holds the grants: the control port and helm disk
//               (passed through by VFIO), the mailbox and the sidebands
//               (the vsock ports hull wires to it);
//     fenced    its VMM was killed or exited and has been reaped; nothing
//               it held can be touched by it any more.
// - The rule (Requirement 10.1, 10.2). At most one guest is active. The
//   grants go to a guest only once no other guest holds them, and a guest
//   gives them up only by being fenced: its VMM is dead and reaped and
//   each function's VFIO group is back with root before another guest may
//   be granted anything. hull is the hypervisor, so this fence is certain.
// - The group. It starts with one guest (the default size, Requirement
//   3.4), in seat 1, which is promoted as soon as it is up. Whenever the
//   group is short of its size, the lowest free seat gets a new guest; a
//   guest whose seat had one before counts a restart there. A standby is
//   promoted when no guest is active. Growing the group, failover on
//   missed heartbeats and the planned handover come with the helm_group
//   command (task 5); fence() is already the one way a guest loses its
//   grants.
// - Tenants (Requirement 3.1). No tenant guest starts before the active
//   guest has relayed controller-signed material: tenants_allowed() is
//   false until a guest is active and note_controller_signed() has been
//   called this boot, which the agent does when the mailbox client accepts
//   a signed command or a standing set verifies. VmSupervisor's start gate
//   asks it.
//
// Single-threaded, like VmSupervisor: the agent's loop calls poll()
// whenever a helm guest's pidfd is readable or its timer fires.

#include <chrono>
#include <cstdint>
#include <deque>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

#include "hull/ch_config.hpp"
#include "hull/kvm_config.hpp"
#include "hull/mailbox_client.hpp"
#include "hull/signature_verifier.hpp"
#include "hull/tpm_proxy.hpp"
#include "hull/vmm_launcher.hpp"
#include "proto/host_image.hpp"
#include "proto/report.hpp"

namespace ak::hull {

// --- The image ------------------------------------------------------------------

enum class HelmImageError : std::uint8_t {
    unreadable,     // the image or its descriptor could not be read
    undecodable,    // the descriptor does not decode
    wrong_kind,     // a valid descriptor, but not of a helm guest image
    unknown_key,    // no helm image key has its key ID
    bad_signature,  // the signature does not verify
    wrong_size,     // the image's length is not the descriptor's
    wrong_digest,   // the image's SHA-256 is not the descriptor's
    wrong_service,  // a service VM image signed for another service
};

[[nodiscard]] auto to_string(HelmImageError e) noexcept -> const char*;

// Checks that `image` is the one `descriptor` describes: a descriptor of
// `kind`, its size and its digest. Not its signature, so not enough to
// start a guest from; hull-init reports it at boot (task 10c).
[[nodiscard]] auto match_host_image(proto::HostImageKind kind,
                                    std::span<const std::byte> descriptor,
                                    std::span<const std::byte> image)
    -> std::expected<proto::HostImage, HelmImageError>;
[[nodiscard]] auto match_helm_guest_image(std::span<const std::byte> descriptor,
                                          std::span<const std::byte> image)
    -> std::expected<proto::HostImage, HelmImageError>;

// Reads `image` and its descriptor beside it (as load_helm_guest_image
// below) and matches them, without the signature.
[[nodiscard]] auto inspect_host_image(proto::HostImageKind kind, const std::filesystem::path& image)
    -> std::expected<proto::HostImage, HelmImageError>;
[[nodiscard]] auto inspect_helm_guest_image(const std::filesystem::path& image)
    -> std::expected<proto::HostImage, HelmImageError>;

// Checks a host image of `kind` (a helm guest's, a storage VM's) against
// its descriptor and the image keys; the descriptor when both hold.
[[nodiscard]] auto verify_host_image(proto::HostImageKind kind,
                                     std::span<const std::byte> descriptor,
                                     std::span<const std::byte> image,
                                     const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;
// Reads `image` and its descriptor (`image` with ".akhi" appended) and
// checks them as verify_host_image does.
[[nodiscard]] auto load_host_image(proto::HostImageKind kind, const std::filesystem::path& image,
                                   const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;

// Checks a helm guest image against its descriptor and the helm image
// keys; the descriptor when both hold.
[[nodiscard]] auto verify_helm_guest_image(std::span<const std::byte> descriptor,
                                           std::span<const std::byte> image,
                                           const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;

// Reads `image` and its descriptor (`image` with ".akhi.raw" appended) and
// checks them. Reads at most proto::max_host_image_size bytes of image.
[[nodiscard]] auto load_helm_guest_image(const std::filesystem::path& image,
                                         const SignatureVerifier& image_keys)
    -> std::expected<proto::HostImage, HelmImageError>;

// --- Guests -----------------------------------------------------------------------

// Guest IDs are 1 to max_helm_guests, the seat each runs in; their VMMs
// take helm_guest_vm_id(guest) (resource_allocator.hpp).

// The vsock ports hull wires to the active guest: the mailbox, then one
// sideband per software board from helm_sideband_vsock_port up.
inline constexpr std::uint32_t helm_mailbox_vsock_port = 1024;
inline constexpr std::uint32_t helm_sideband_vsock_port = 1025;
// Every helm guest has the same CID: each VMM's vsock is its own.
inline constexpr std::uint32_t helm_guest_cid = 3;

// A function the active guest is given: the control port or the helm
// disk. A PCI function (bdf, iommu_group), or, when `socket` is set,
// oar-net's vfio-user control function (task 9).
struct HelmFunction {
    std::string device_id;  // the VMM's name for it, e.g. "ak-helm-disk"
    std::string bdf;
    std::uint32_t iommu_group{0};
    std::filesystem::path socket{};
    friend auto operator==(const HelmFunction&, const HelmFunction&) -> bool = default;
};

inline constexpr std::string_view helm_disk_device = "ak-helm-disk";
inline constexpr std::string_view helm_control_device = "ak-helm-control";

// What the active guest is given on a kvm host (Requirement 6.4-6.5,
// task 9): the helm disk, and the control port, either a PCI function or
// oar-net's control function (its socket under `board_dir`). A PCI one
// must be alone in its IOMMU group, so the guest reaches nothing else.
// They move with promotion: the supervisor attaches them to each new
// active guest only once the last one is reaped.
[[nodiscard]] auto helm_functions(const KvmConfig& config, const std::filesystem::path& sysfs,
                                  const std::filesystem::path& board_dir)
    -> std::expected<std::vector<HelmFunction>, std::string>;

// One running helm guest. Destroying it kills and reaps its VMM and
// releases what its launch took.
class HelmGuestVm {
public:
    HelmGuestVm() = default;
    HelmGuestVm(const HelmGuestVm&) = delete;
    auto operator=(const HelmGuestVm&) -> HelmGuestVm& = delete;
    HelmGuestVm(HelmGuestVm&&) = delete;
    auto operator=(HelmGuestVm&&) -> HelmGuestVm& = delete;
    virtual ~HelmGuestVm() = default;

    // Readable once the VMM has exited.
    [[nodiscard]] virtual auto pidfd() const noexcept -> int = 0;
    // Whether the guest has booted: its VMM reports the VM running.
    [[nodiscard]] virtual auto booted() -> bool = 0;
    // Hands `f`'s VFIO group to the VMM and hot-plugs it.
    [[nodiscard]] virtual auto attach(const HelmFunction& f) -> bool = 0;
    // Gives `f`'s VFIO group back to root. Only after the VMM is reaped.
    virtual auto revoke(const HelmFunction& f) -> void = 0;
    // The host end of its vsock: the guest's port P is `<socket>_<P>`.
    [[nodiscard]] virtual auto vsock_socket() const -> std::filesystem::path = 0;
    // SIGKILL; harmless if it already exited.
    virtual auto kill() -> void = 0;
    // Blocks until the VMM exits and reaps it. Call once.
    [[nodiscard]] virtual auto wait() -> std::expected<int, int> = 0;
    // Its virtual TPM's proxy (task 6), when the host has a TPM.
    [[nodiscard]] virtual auto tpm() noexcept -> TpmProxy* { return nullptr; }
    [[nodiscard]] virtual auto tpm() const noexcept -> const TpmProxy* { return nullptr; }
};

class HelmGuestLauncher {
public:
    HelmGuestLauncher() = default;
    HelmGuestLauncher(const HelmGuestLauncher&) = delete;
    auto operator=(const HelmGuestLauncher&) -> HelmGuestLauncher& = delete;
    HelmGuestLauncher(HelmGuestLauncher&&) = delete;
    auto operator=(HelmGuestLauncher&&) -> HelmGuestLauncher& = delete;
    virtual ~HelmGuestLauncher() = default;

    // A booting guest `guest` in `seat`.
    [[nodiscard]] virtual auto launch(std::uint8_t guest, const HelmSeat& seat)
        -> std::expected<std::unique_ptr<HelmGuestVm>, LaunchFailure> = 0;
};

// The real launcher: a VMM from `vmm` (a JailedVmmLauncher whose payload is
// the verified helm guest image as a kernel), given the guest's
// configuration and booted. `run_dir` is that launcher's run directory, in
// whose vm-<id> subdirectory the vsock socket goes.
// hull.conf's `tpm-proxy` line: every helm guest gets a virtual TPM whose
// backend is `device` through the filter, with `policy`'s NV range. Every
// guest, not only the active one: a vTPM cannot be hot-plugged, and a
// standby must unseal the moment it is promoted.
struct HelmTpm {
    std::filesystem::path device{"/dev/tpmrm0"};
    TpmPolicy policy;
};

// The kvm config's tpm-proxy line, if it has one.
[[nodiscard]] auto helm_tpm(const KvmConfig& config) -> std::optional<HelmTpm>;

class JailedHelmGuestLauncher final : public HelmGuestLauncher {
public:
    JailedHelmGuestLauncher(VmmLauncher& vmm, BootPayload payload, std::filesystem::path run_dir,
                            std::optional<HelmTpm> tpm = std::nullopt, bool serial_tty = false)
        : _vmm{&vmm},
          _payload{std::move(payload)},
          _run_dir{std::move(run_dir)},
          _tpm{std::move(tpm)},
          _serial_tty{serial_tty} {}

    [[nodiscard]] auto launch(std::uint8_t guest, const HelmSeat& seat)
        -> std::expected<std::unique_ptr<HelmGuestVm>, LaunchFailure> override;

private:
    VmmLauncher* _vmm;
    BootPayload _payload;
    std::filesystem::path _run_dir;
    std::optional<HelmTpm> _tpm;
    bool _serial_tty;  // the guest's serial on the VMM's stdout (debug)
};

// What a seat's guest is given: its allocation, in the form the jailed
// launcher takes (whole seat CPUs, memory in 1 GiB pages).
[[nodiscard]] auto helm_seat_allocation(std::uint8_t guest, const HelmSeat& seat) -> Allocation;

// --- The supervisor ---------------------------------------------------------------

struct HelmSupervisorConfig {
    std::vector<HelmSeat> seats;          // kvm_seats(): seat i is guest i + 1
    std::vector<HelmFunction> functions;  // the grants that are PCI functions
    proto::ImageDigest measured_image{};  // the boot image's digest, for reports
    std::chrono::milliseconds retry{std::chrono::seconds{1}};  // between failed launches
    // Heartbeats (Requirement 10.3, task 5): the active guest sends one
    // every `heartbeat`; `misses` in a row without one fence it. A guest
    // just promoted has `heartbeat_grace` to open its disk, unseal and send
    // its first.
    std::chrono::milliseconds heartbeat{std::chrono::seconds{5}};
    std::uint32_t misses{3};
    std::chrono::milliseconds heartbeat_grace{std::chrono::seconds{60}};
};

// What the agent acts on, in order.
struct HelmPromoted {
    std::uint8_t guest{0};
    std::uint32_t epoch{0};  // the mailbox epoch the new active starts
    std::filesystem::path vsock_socket;
};
struct HelmFenced {
    std::uint8_t guest{0};
    bool was_active{false};
};
using HelmEvent = std::variant<HelmPromoted, HelmFenced>;

struct HelmSupervisorStats {
    std::uint64_t launched{0};
    std::uint64_t launch_failures{0};
    std::uint64_t promotions{0};
    std::uint64_t grant_failures{0};  // a function would not attach: the guest is fenced
    std::uint64_t fenced{0};
    std::uint64_t heartbeat_fences{0};  // fenced for missed heartbeats
    std::uint64_t groups_applied{0};
};

class HelmSupervisor final : public HelmGroupHandler {
public:
    using Clock = std::chrono::steady_clock;

    HelmSupervisor(HelmSupervisorConfig config, HelmGuestLauncher& launcher);
    HelmSupervisor(const HelmSupervisor&) = delete;
    auto operator=(const HelmSupervisor&) -> HelmSupervisor& = delete;
    HelmSupervisor(HelmSupervisor&&) = delete;
    auto operator=(HelmSupervisor&&) -> HelmSupervisor& = delete;
    ~HelmSupervisor() override = default;

    // One step: reaps every guest whose VMM exited (fenced), moves booted
    // guests to standby, promotes a standby when none is active, and starts
    // guests in free seats while the group is short. Returns whether
    // anything changed.
    auto poll() -> bool;

    // Fences `guest`: kills its VMM, reaps it and takes back what it held.
    // False if it is not running.
    auto fence(std::uint8_t guest) -> bool;

    [[nodiscard]] auto active() const noexcept -> std::optional<std::uint8_t>;
    [[nodiscard]] auto state(std::uint8_t guest) const noexcept
        -> std::optional<proto::HelmGuestState>;
    // How many guests the group should have: 1 at boot.
    [[nodiscard]] auto size() const noexcept -> std::uint8_t { return _size; }
    // Sets it (1 to the number of seats; false otherwise), for the
    // helm_group command (task 5). Shrinking fences the highest-seat
    // guests that are not active; growing starts guests at the next poll.
    auto resize(std::uint8_t size) -> bool;

    // Fences every guest and starts or promotes none again: the host is
    // about to power off or reboot (helm-kvm-guests Requirement 9.2, task
    // 11). Returns how many guests it stopped.
    auto stop() -> std::size_t;
    [[nodiscard]] auto stopped() const noexcept -> bool { return _stopped; }

    // The running guests' pidfds, for the agent's poll set.
    [[nodiscard]] auto exit_fds() const -> std::vector<int>;
    // Their TPM proxies' descriptors, and serving what is waiting on them.
    [[nodiscard]] auto tpm_fds() const -> std::vector<int>;
    auto pump_tpm() -> void;
    [[nodiscard]] auto take_events() -> std::vector<HelmEvent>;

    // The group as a helm_group_status report gives it, with the software
    // boards' restarts (BoardSupervisor::status()).
    [[nodiscard]] auto status(std::vector<proto::SoftwareBoardStatus> boards = {}) const
        -> proto::HelmGroupStatus;

    // A heartbeat frame arrived on the active guest's mailbox.
    auto note_heartbeat() -> void;
    // Fences the active guest if it has missed `misses` heartbeats (past
    // its grace). True if it did; the next poll() promotes a standby or
    // restarts the seat.
    auto check_heartbeats() -> bool;
    // When the active guest must next be heard from, for the agent's timer.
    [[nodiscard]] auto heartbeat_deadline() const -> std::optional<Clock::time_point>;

    // HELM_GROUP (Requirement 10.4, 10.6; MailboxClient has verified the
    // record): `stale_sequence` for a version not above the last applied,
    // `insufficient_resources` for more guests than hull.conf has seats,
    // `unsupported` for a standby image other than the boot image or a
    // handover, which need the image streamed from the active guest
    // (planned handover, not built yet); otherwise the group is resized
    // and `ok`.
    [[nodiscard]] auto apply_group(const proto::HelmGroup& group) -> helm::mailbox::Status override;

    // The active guest relayed something the controller signed.
    auto note_controller_signed() noexcept -> void { _signed = true; }
    [[nodiscard]] auto tenants_allowed() const noexcept -> bool {
        return _signed && active().has_value();
    }

    [[nodiscard]] auto stats() const noexcept -> const HelmSupervisorStats& { return _stats; }
    // Why the latest launch failed, for the host's log; none before one has.
    [[nodiscard]] auto last_launch_failure() const noexcept -> const std::optional<LaunchFailure>& {
        return _last_failure;
    }

    // For tests: the clock launch retries are timed on.
    auto set_clock(std::function<Clock::time_point()> now) -> void { _now = std::move(now); }

private:
    struct Guest {
        std::unique_ptr<HelmGuestVm> vm;  // null once fenced
        proto::HelmGuestState state{proto::HelmGuestState::starting};
        std::vector<const HelmFunction*> held;  // attached functions
        std::uint32_t restarts{0};              // earlier guests in this seat
        bool used{false};                       // the seat has had a guest
    };

    auto reap(std::uint8_t guest, Guest& g) -> void;
    auto promote(std::uint8_t guest, Guest& g) -> bool;
    auto fill() -> bool;
    [[nodiscard]] auto running() const noexcept -> std::size_t;

    HelmSupervisorConfig _config;
    HelmGuestLauncher* _launcher;
    std::vector<Guest> _guests;  // one per seat
    std::uint8_t _size{1};
    std::uint32_t _epoch{0};
    std::uint32_t _failovers{0};
    proto::HelmGroupChange _change{proto::HelmGroupChange::boot};
    proto::HelmGroupChange _next_change{proto::HelmGroupChange::failover};
    bool _signed{false};
    bool _stopped{false};
    std::uint64_t _group_version{0};
    Clock::time_point _heard{};  // the last heartbeat, or the promotion plus grace
    std::optional<Clock::time_point> _retry_at;
    std::optional<LaunchFailure> _last_failure;
    std::deque<HelmEvent> _events;
    HelmSupervisorStats _stats;
    std::function<Clock::time_point()> _now{[] { return Clock::now(); }};
};

}  // namespace ak::hull
