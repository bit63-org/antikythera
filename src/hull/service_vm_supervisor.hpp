// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// hull's service VM supervisor (.kiro/specs/hull-host-agent/ task 12b,
// Requirement 11.1, 11.3-11.5, 11.7; design "Service VMs"). A storage
// host's measured provisioning frame may carry a service layout
// (hull/service_vm_config.hpp): a khold and an S3 storage node, each in a
// VM of its own that owns whole drives and one storage network function.
// hull runs them as it runs the storage VMs (hull/storage_vm_supervisor.hpp),
// with less: a service VM serves no tenant, so it has no relay, no memory
// windows and no doorbells.
//
// - The plan. Each `service-vm` line is matched against hull.conf's
//   allow-list (plan_service_vms): its drives by serial, against the
//   serials hull read itself from the allow-listed drives over VFIO
//   (hull/nvme_admin.hpp); its network function a listed whole port, or
//   VF n of a listed physical function (sysfs `virtfn<n>`, the kernel's
//   numbering from 0); its CPUs free for service VMs. Every PCI function
//   must be alone in its IOMMU group. An S3 VM needs the allow-list's TPM
//   range. Any mismatch refuses the whole layout, naming the line.
// - The image. One per service (ServiceVmAllowList::image), a kernel with
//   its root built in, verified against hull's image keys (HostImageKind
//   service_vm). Its initrd is the host's provisioning frame at
//   /kythira/host-provisioning (hull/initrd_cpio.hpp), the bytes PCR 15
//   measured, which is where kythira's service VM init reads its line and
//   the host's ID.
// - The VM. A VMM from the jailed launcher, vCPU i pinned to the line's
//   CPU i, its memory in 1 GiB pages faulted in at creation, its drives
//   and network function cold-plugged by their VFIO groups before boot,
//   and a vsock device (CID service_vm_cid): helm reaches khold's sideband
//   (port service_vm_sideband_port) through hull, and either VM connects
//   out to the heartbeat port. An S3 VM also gets a virtual TPM on the
//   host TPM proxy (hull/tpm_proxy.hpp) limited to the allow-list's NV
//   range, for its own enrollment with kythira metal. Its VMM ID is
//   service_vm_vm_id(service), inside the range tenants are refused.
// - Restart (Requirement 11.5). A VM whose VMM exits, or that misses
//   heartbeat_misses beats after heartbeat_grace, is reaped (its groups
//   back with root, so the next VMM's VFIO open resets the functions) and
//   started again with the same devices after a backoff that doubles
//   from `retry` to `max_retry` and drops back once a VM has stayed up
//   `stable`. Each loss is an event the agent reports as a host fault.
// - Stop and start (the SERVICE_VM command, task 12c). stop() reaps a VM
//   and keeps it down; start() lets it launch on the next poll().
//
// Single-threaded: the agent's loop calls poll() whenever a VM's pidfd or
// its TPM proxy is readable, or its retry deadline has come.

#include <sys/types.h>

#include <chrono>
#include <cstdint>
#include <deque>
#include <expected>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

#include "helm/mailbox.hpp"
#include "hull/helm_supervisor.hpp"
#include "hull/kvm_config.hpp"
#include "hull/resource_allocator.hpp"
#include "hull/service_vm_config.hpp"
#include "hull/tpm_proxy.hpp"
#include "hull/vmm_launcher.hpp"
#include "proto/host_image.hpp"
#include "proto/service_vm.hpp"

namespace ak::hull {

// --- Numbers ----------------------------------------------------------------------

// Service VM `s`'s VMM: in the helm range (is_helm_guest_vm_id), past the
// helm guests' 1-3, the storage VMs' 0x11-0x18 and their relays' 0x21-0x28.
[[nodiscard]] constexpr auto service_vm_vm_id(proto::ServiceKind s) noexcept -> VmId {
    return helm_guest_vm_id_base | (0x30U + static_cast<std::uint8_t>(s));
}

struct ServiceVmPlan;

// --- The image --------------------------------------------------------------------

// A service VM image verifies under hull's image keys with HostImageKind
// service_vm (the helm guest check with the other kind), and its
// descriptor must name `service` (task 12e-2): an image signed for one
// service never runs as the other.
[[nodiscard]] auto verify_service_vm_image(std::span<const std::byte> descriptor,
                                           std::span<const std::byte> image,
                                           const SignatureVerifier& image_keys,
                                           proto::ServiceKind service)
    -> std::expected<proto::HostImage, HelmImageError>;
[[nodiscard]] auto load_service_vm_image(const std::filesystem::path& image,
                                         const SignatureVerifier& image_keys,
                                         proto::ServiceKind service)
    -> std::expected<proto::HostImage, HelmImageError>;

// How service VM `plan` boots: its image as the kernel and `initrd` (the
// file holding service_vm_initrd of the host's frame). The command line
// is the image's own.
[[nodiscard]] auto service_vm_payload(const ServiceVmPlan& plan,
                                      const std::filesystem::path& initrd) -> BootPayload;

// --- The plan ---------------------------------------------------------------------

// An allow-listed drive and the serial hull read from it.
struct ServiceDrive {
    std::string bdf;
    std::string serial;
    friend auto operator==(const ServiceDrive&, const ServiceDrive&) -> bool = default;
};

struct ServiceVmPlan {
    ServiceVmLine line;
    // Its drives in the line's order ("ak-<service>-drive-<i>"), then its
    // network function ("ak-<service>-net").
    std::vector<HelmFunction> functions;
    std::optional<TpmPolicy> tpm;  // s3_storage: the allow-list's NV range
    std::filesystem::path image;
    [[nodiscard]] auto service() const noexcept -> proto::ServiceKind { return line.service; }
};

// VF `index` of physical function `pf`: the target of
// <sysfs>/bus/pci/devices/<pf>/virtfn<index>.
[[nodiscard]] auto vf_function(const std::string& pf, std::uint16_t index,
                               const std::filesystem::path& sysfs)
    -> std::expected<std::string, std::string>;

// Every service VM's plan, or the first line that does not fit (see
// above). `cpus` is what service VMs may be pinned to: the host's
// isolated CPUs less every helm seat's, board's and storage VM's.
[[nodiscard]] auto plan_service_vms(const ServiceLayout& layout, const ServiceVmAllowList& allow,
                                    std::span<const ServiceDrive> drives,
                                    std::span<const CpuId> cpus, const std::filesystem::path& sysfs)
    -> std::expected<std::vector<ServiceVmPlan>, LayoutFailure>;

// The PCI functions the plans hold, for refusing them to tenants
// (Requirement 11.4).
[[nodiscard]] auto held_functions(std::span<const ServiceVmPlan> plans) -> std::vector<std::string>;

// What service VM `plan` is given: its CPUs and its memory in 1 GiB pages.
[[nodiscard]] auto service_vm_allocation(const ServiceVmPlan& plan) -> Allocation;

// --- The VM -----------------------------------------------------------------------

// One running service VM. Destroying it kills and reaps its VMM.
class ServiceVm {
public:
    ServiceVm() = default;
    ServiceVm(const ServiceVm&) = delete;
    auto operator=(const ServiceVm&) -> ServiceVm& = delete;
    ServiceVm(ServiceVm&&) = delete;
    auto operator=(ServiceVm&&) -> ServiceVm& = delete;
    virtual ~ServiceVm() = default;

    [[nodiscard]] virtual auto pidfd() const noexcept -> int = 0;
    [[nodiscard]] virtual auto booted() -> bool = 0;
    // The host end of its vsock: the VM's port P is `<socket>_<P>`.
    [[nodiscard]] virtual auto vsock_socket() const -> std::filesystem::path = 0;
    // The VMM's GID: what the agent's listeners on its vsock are shared with.
    [[nodiscard]] virtual auto gid() const noexcept -> gid_t = 0;
    // Its virtual TPM's proxy (s3_storage).
    [[nodiscard]] virtual auto tpm() noexcept -> TpmProxy* { return nullptr; }
    [[nodiscard]] virtual auto tpm() const noexcept -> const TpmProxy* { return nullptr; }
    // Gives every cold-plugged function's group back to root. Only after
    // the VMM is reaped.
    virtual auto revoke_all() -> void = 0;
    virtual auto kill() -> void = 0;
    [[nodiscard]] virtual auto wait() -> std::expected<int, int> = 0;
};

class ServiceVmLauncher {
public:
    ServiceVmLauncher() = default;
    ServiceVmLauncher(const ServiceVmLauncher&) = delete;
    auto operator=(const ServiceVmLauncher&) -> ServiceVmLauncher& = delete;
    ServiceVmLauncher(ServiceVmLauncher&&) = delete;
    auto operator=(ServiceVmLauncher&&) -> ServiceVmLauncher& = delete;
    virtual ~ServiceVmLauncher() = default;

    // A booting service VM with the plan's functions cold-plugged.
    [[nodiscard]] virtual auto launch(const ServiceVmPlan& plan)
        -> std::expected<std::unique_ptr<ServiceVm>, LaunchFailure> = 0;
};

// The real launcher. `payloads` holds each service's verified image as
// the kernel and its initrd (service_vm_initrd, written to a file the
// VMM may read); `tpm_device` backs an S3 VM's TPM.
class JailedServiceVmLauncher final : public ServiceVmLauncher {
public:
    JailedServiceVmLauncher(VmmLauncher& vmm, std::map<proto::ServiceKind, BootPayload> payloads,
                            std::filesystem::path run_dir,
                            std::filesystem::path tpm_device = "/dev/tpmrm0",
                            bool serial_tty = false)
        : _vmm{&vmm},
          _payloads{std::move(payloads)},
          _run_dir{std::move(run_dir)},
          _tpm_device{std::move(tpm_device)},
          _serial_tty{serial_tty} {}

    [[nodiscard]] auto launch(const ServiceVmPlan& plan)
        -> std::expected<std::unique_ptr<ServiceVm>, LaunchFailure> override;

private:
    VmmLauncher* _vmm;
    std::map<proto::ServiceKind, BootPayload> _payloads;
    std::filesystem::path _run_dir;
    std::filesystem::path _tpm_device;
    bool _serial_tty;
};

// --- The supervisor ---------------------------------------------------------------

struct ServiceVmSupervisorConfig {
    std::vector<ServiceVmPlan> vms;
    // Backoff after a loss or a failed launch: retry, doubling up to
    // max_retry; back to retry once a VM has been up `stable`.
    std::chrono::milliseconds retry{std::chrono::seconds{1}};
    std::chrono::milliseconds max_retry{std::chrono::minutes{1}};
    std::chrono::milliseconds stable{std::chrono::minutes{5}};
    std::chrono::milliseconds heartbeat_interval{proto::service_vm_heartbeat_interval_ms};
    std::uint32_t heartbeat_misses{3};
    std::chrono::milliseconds heartbeat_grace{std::chrono::seconds{60}};
};

struct ServiceVmUp {
    proto::ServiceKind service{proto::ServiceKind::khold};
    bool restarted{false};  // false the first time this agent saw it up
    std::filesystem::path vsock_socket;
};
enum class ServiceVmLostReason : std::uint8_t {
    exited = 1,   // its VMM exited
    fenced = 2,   // it missed its heartbeats
    stopped = 3,  // stop(): SERVICE_VM stop or a sanitize
};
[[nodiscard]] auto to_string(ServiceVmLostReason r) noexcept -> const char*;
struct ServiceVmLost {
    proto::ServiceKind service{proto::ServiceKind::khold};
    ServiceVmLostReason reason{ServiceVmLostReason::exited};
    int wait_status{0};                // the VMM's, or -errno if it could not be reaped
    std::optional<TpmProxyStats> tpm;  // its TPM proxy's, if it had one
};
using ServiceVmEvent = std::variant<ServiceVmUp, ServiceVmLost>;

struct ServiceVmStats {
    std::uint64_t launched{0};
    std::uint64_t launch_failures{0};
    std::uint64_t exits{0};  // every reap
    std::uint64_t fences{0};
    std::uint64_t heartbeats{0};
};

class ServiceVmSupervisor {
public:
    using Clock = std::chrono::steady_clock;

    ServiceVmSupervisor(ServiceVmSupervisorConfig config, ServiceVmLauncher& launcher);

    // Reaps exited and fenced VMs, notes booted ones, launches those that
    // are down and not stopped once their retry time has come. Pumps the
    // TPM proxies. Whether anything changed.
    auto poll() -> bool;

    // SERVICE_VM's view: running (booted), restarting (down or booting on
    // its own), stopped (stop()), or nullopt for a service the layout has
    // no VM for. sanitizing is the handler's, not the supervisor's.
    [[nodiscard]] auto state(proto::ServiceKind s) const
        -> std::optional<helm::mailbox::ServiceVmRunState>;
    // How many times it has been restarted (saturating).
    [[nodiscard]] auto restarts(proto::ServiceKind s) const -> std::uint16_t;
    [[nodiscard]] auto plan(proto::ServiceKind s) const -> const ServiceVmPlan*;
    // Its VMM's GID while it runs.
    [[nodiscard]] auto vmm_gid(proto::ServiceKind s) const -> std::optional<gid_t>;
    [[nodiscard]] auto plans() const -> std::vector<const ServiceVmPlan*>;

    // Stops the VM now and keeps it down until start(). Once it returns,
    // the VMM is reaped and the drives' groups are root's again. False
    // for a service with no VM.
    auto stop(proto::ServiceKind s) -> bool;
    // Lets a stopped VM launch on the next poll(). False for a service
    // with no VM.
    auto start(proto::ServiceKind s) -> bool;
    // Service VM `s` beat. Ignored unless it is booted.
    auto note_heartbeat(proto::ServiceKind s) -> void;

    [[nodiscard]] auto fds() const -> std::vector<int>;  // pidfds and TPM proxies
    [[nodiscard]] auto deadline() const -> std::optional<Clock::time_point>;
    [[nodiscard]] auto take_events() -> std::vector<ServiceVmEvent>;
    struct LaunchAttempt {
        proto::ServiceKind service{proto::ServiceKind::khold};
        std::optional<LaunchFailure> failure;
    };
    [[nodiscard]] auto take_launches() -> std::vector<LaunchAttempt>;
    [[nodiscard]] auto stats() const noexcept -> const ServiceVmStats& { return _stats; }

    auto set_clock(std::function<Clock::time_point()> now) -> void { _now = std::move(now); }

private:
    struct Vm {
        ServiceVmPlan plan;
        std::unique_ptr<ServiceVm> vm;
        bool booted{false};
        bool ever_up{false};
        bool stopped{false};
        std::uint16_t restarts{0};
        std::chrono::milliseconds backoff{0};
        std::optional<Clock::time_point> retry_at;  // when down
        Clock::time_point up_since{};               // when booted
        Clock::time_point beat_due{};               // when booted
    };

    auto find(proto::ServiceKind s) -> Vm*;
    [[nodiscard]] auto find(proto::ServiceKind s) const -> const Vm*;
    auto reap(Vm& v, ServiceVmLostReason reason) -> void;
    auto back_off(Vm& v, Clock::time_point now) -> void;

    std::vector<Vm> _vms;
    ServiceVmLauncher* _launcher;
    ServiceVmSupervisorConfig _config;
    std::deque<ServiceVmEvent> _events;
    std::vector<LaunchAttempt> _launches;
    ServiceVmStats _stats;
    std::function<Clock::time_point()> _now{[] { return Clock::now(); }};
};

}  // namespace ak::hull
