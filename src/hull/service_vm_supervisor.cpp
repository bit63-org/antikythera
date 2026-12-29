// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/service_vm_supervisor.hpp"

#include <poll.h>

#include <algorithm>
#include <set>
#include <system_error>
#include <utility>

#include "hull/ch_config.hpp"
#include "hull/device_inventory.hpp"
#include "hull/host_setup.hpp"

namespace ak::hull {

namespace {

namespace fs = std::filesystem;
namespace mb = helm::mailbox;

class JailedServiceVm final : public ServiceVm {
public:
    JailedServiceVm(std::unique_ptr<VmmHandle> vmm, fs::path socket,
                    std::vector<HelmFunction> functions, std::unique_ptr<TpmProxy> tpm)
        : _vmm{std::move(vmm)},
          _socket{std::move(socket)},
          _functions{std::move(functions)},
          _tpm{std::move(tpm)} {}

    [[nodiscard]] auto pidfd() const noexcept -> int override { return _vmm->pidfd(); }

    [[nodiscard]] auto booted() -> bool override {
        const auto info = _vmm->api().info();
        return info && info->state == VmmState::running;
    }

    [[nodiscard]] auto vsock_socket() const -> fs::path override { return _socket; }
    [[nodiscard]] auto gid() const noexcept -> gid_t override { return _vmm->gid(); }
    [[nodiscard]] auto tpm() noexcept -> TpmProxy* override { return _tpm.get(); }
    [[nodiscard]] auto tpm() const noexcept -> const TpmProxy* override { return _tpm.get(); }

    auto revoke_all() -> void override {
        for (const auto& f : _functions) {
            (void)_vmm->revoke_group(f.iommu_group);
        }
    }

    auto kill() -> void override { _vmm->kill(); }
    [[nodiscard]] auto wait() -> std::expected<int, int> override { return _vmm->wait(); }

private:
    std::unique_ptr<VmmHandle> _vmm;
    fs::path _socket;
    std::vector<HelmFunction> _functions;
    std::unique_ptr<TpmProxy> _tpm;
};

auto exited(std::string detail, int sys_errno = 0) -> std::unexpected<LaunchFailure> {
    return std::unexpected(LaunchFailure{
        .error = LaunchError::exited, .detail = std::move(detail), .sys_errno = sys_errno});
}

auto fail(std::size_t line, std::string reason) -> std::unexpected<LayoutFailure> {
    return std::unexpected(LayoutFailure{.line = line, .reason = std::move(reason)});
}

auto listed(const std::vector<std::string>& list, const std::string& bdf) -> bool {
    return std::ranges::find(list, bdf) != list.end();
}

}  // namespace

auto to_string(ServiceVmLostReason r) noexcept -> const char* {
    switch (r) {
        case ServiceVmLostReason::exited:
            return "exited";
        case ServiceVmLostReason::fenced:
            return "fenced";
        case ServiceVmLostReason::stopped:
            return "stopped";
    }
    return "unknown";
}

namespace {

auto of_service(std::expected<proto::HostImage, HelmImageError> r, proto::ServiceKind service)
    -> std::expected<proto::HostImage, HelmImageError> {
    if (r && r->service != service) {
        return std::unexpected(HelmImageError::wrong_service);
    }
    return r;
}

}  // namespace

auto verify_service_vm_image(std::span<const std::byte> descriptor,
                             std::span<const std::byte> image, const SignatureVerifier& image_keys,
                             proto::ServiceKind service)
    -> std::expected<proto::HostImage, HelmImageError> {
    return of_service(
        verify_host_image(proto::HostImageKind::service_vm, descriptor, image, image_keys),
        service);
}

auto load_service_vm_image(const fs::path& image, const SignatureVerifier& image_keys,
                           proto::ServiceKind service)
    -> std::expected<proto::HostImage, HelmImageError> {
    return of_service(load_host_image(proto::HostImageKind::service_vm, image, image_keys),
                      service);
}

auto service_vm_payload(const ServiceVmPlan& plan, const fs::path& initrd) -> BootPayload {
    return BootPayload{.firmware = {}, .kernel = plan.image, .cmdline = {}, .initramfs = initrd};
}

auto vf_function(const std::string& pf, std::uint16_t index, const fs::path& sysfs)
    -> std::expected<std::string, std::string> {
    const auto link = pci_device_path(sysfs, pf) / ("virtfn" + std::to_string(index));
    std::error_code ec;
    const auto target = fs::read_symlink(link, ec);
    if (ec) {
        return std::unexpected("no VF " + std::to_string(index) + " of " + pf + " (" +
                               ec.message() + ")");
    }
    auto bdf = target.filename().string();
    if (!valid_bdf(bdf)) {
        return std::unexpected("VF " + std::to_string(index) + " of " + pf + " is not a function");
    }
    return bdf;
}

auto plan_service_vms(const ServiceLayout& layout, const ServiceVmAllowList& allow,
                      std::span<const ServiceDrive> drives, std::span<const CpuId> cpus,
                      const fs::path& sysfs)
    -> std::expected<std::vector<ServiceVmPlan>, LayoutFailure> {
    // Two allow-listed drives reporting one serial could not be told apart.
    std::map<std::string, std::string> by_serial;
    for (const auto& d : drives) {
        if (!listed(allow.drives, d.bdf)) {
            return fail(0, "drive " + d.bdf + " is not in hull.conf's allow-list");
        }
        if (!by_serial.emplace(d.serial, d.bdf).second) {
            return fail(0, "drives " + by_serial[d.serial] + " and " + d.bdf + " report serial " +
                               d.serial);
        }
    }
    const std::set<CpuId> free{cpus.begin(), cpus.end()};
    std::vector<ServiceVmPlan> out;
    for (std::size_t i = 0; i < layout.vms.size(); ++i) {
        const auto& line = layout.vms[i];
        const auto n = i + 1;
        const std::string name{proto::to_string(line.service)};
        for (const auto c : line.cpus) {
            if (!free.contains(c)) {
                return fail(
                    n, "CPU " + std::to_string(c) + " is not an isolated CPU free for service VMs");
            }
        }
        ServiceVmPlan plan{
            .line = line, .functions = {}, .tpm = std::nullopt, .image = allow.image(line.service)};
        const auto pci = [&](std::string id,
                             const std::string& bdf) -> std::expected<void, LayoutFailure> {
            const auto group = isolated_group(bdf, sysfs);
            if (!group) {
                return fail(n, bdf + ": " + group.error().detail);
            }
            plan.functions.push_back(
                HelmFunction{.device_id = std::move(id), .bdf = bdf, .iommu_group = *group});
            return {};
        };
        for (std::size_t d = 0; d < line.drives.size(); ++d) {
            const auto it = by_serial.find(line.drives[d]);
            if (it == by_serial.end()) {
                return fail(n, "no allow-listed drive has serial " + line.drives[d]);
            }
            if (auto r = pci("ak-" + name + "-drive-" + std::to_string(d), it->second); !r) {
                return std::unexpected(r.error());
            }
        }
        std::string net;
        if (line.net.kind == ServiceNetKind::port) {
            if (!listed(allow.ports, line.net.bdf)) {
                return fail(n,
                            "port " + line.net.bdf + " is not an allow-listed service-vm-net port");
            }
            net = line.net.bdf;
        } else {
            if (!listed(allow.vf_parents, line.net.bdf)) {
                return fail(n, line.net.bdf + " is not an allow-listed service-vm-net vf parent");
            }
            auto vf = vf_function(line.net.bdf, line.net.vf_index, sysfs);
            if (!vf) {
                return fail(n, vf.error());
            }
            net = std::move(*vf);
        }
        if (auto r = pci("ak-" + name + "-net", net); !r) {
            return std::unexpected(r.error());
        }
        if (line.service == proto::ServiceKind::s3_storage) {
            if (!allow.tpm_nv) {
                return fail(n, "an s3_storage service VM needs hull.conf's service-vm-tpm line");
            }
            plan.tpm = TpmPolicy{.nv_first = allow.tpm_nv->first, .nv_last = allow.tpm_nv->second};
        }
        out.push_back(std::move(plan));
    }
    // A VF parent's VF is a function of its own, so only now can two
    // lines be seen to name one function.
    std::set<std::string> seen;
    for (std::size_t i = 0; i < out.size(); ++i) {
        for (const auto& f : out[i].functions) {
            if (!seen.insert(f.bdf).second) {
                return fail(i + 1, f.bdf + " is another service VM's");
            }
        }
    }
    return out;
}

auto held_functions(std::span<const ServiceVmPlan> plans) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto& p : plans) {
        for (const auto& f : p.functions) {
            out.push_back(f.bdf);
        }
    }
    return out;
}

auto service_vm_allocation(const ServiceVmPlan& plan) -> Allocation {
    return Allocation{.vm_id = service_vm_vm_id(plan.service()),
                      .vcpus = static_cast<std::uint16_t>(plan.line.cpus.size()),
                      .cpus = plan.line.cpus,
                      .hugepages = static_cast<std::uint32_t>(
                          (plan.line.memory_mib + mib_per_hugepage - 1) / mib_per_hugepage)};
}

auto JailedServiceVmLauncher::launch(const ServiceVmPlan& plan)
    -> std::expected<std::unique_ptr<ServiceVm>, LaunchFailure> {
    const auto payload = _payloads.find(plan.service());
    if (payload == _payloads.end()) {
        return exited("no verified image");
    }
    const auto allocation = service_vm_allocation(plan);
    auto vmm = _vmm->launch(allocation);
    if (!vmm) {
        return std::unexpected(vmm.error());
    }
    // Beside the API socket, in the one directory the jail lets the VMM
    // create sockets in.
    const auto dir = _run_dir / ("vm-" + std::to_string(allocation.vm_id));
    auto socket = dir / "vsock";
    VmExtras extras{.vsock = VsockDevice{.cid = proto::service_vm_cid, .socket = socket},
                    .prefault = true,
                    .serial_tty = _serial_tty};
    // The TPM proxy listens before the VM is created: the VMM connects to
    // it while it builds the device.
    std::unique_ptr<TpmProxy> tpm;
    if (plan.tpm) {
        auto proxy = TpmProxy::listen(dir / "tpm", *plan.tpm,
                                      [device = _tpm_device] { return open_tpm_backend(device); });
        if (!proxy || !(*vmm)->grant_socket((*proxy)->socket())) {
            return exited("tpm proxy", proxy ? 0 : proxy.error());
        }
        tpm = std::move(*proxy);
        extras.tpm = tpm->socket();
    }
    auto& api = (*vmm)->api();
    if (!api.create(vm_config_json(allocation, payload->second, extras))) {
        return exited("vm.create");
    }
    // Drives and the network function before boot, so the guest finds
    // them at enumeration.
    std::vector<HelmFunction> granted;
    const auto give_back = [&] {
        for (const auto& g : granted) {
            (void)(*vmm)->revoke_group(g.iommu_group);
        }
    };
    for (const auto& f : plan.functions) {
        if (!(*vmm)->grant_group(f.iommu_group)) {
            give_back();
            return exited("grant " + f.device_id);
        }
        granted.push_back(f);
        if (!api.add_device(f.device_id, pci_device_path("/sys", f.bdf))) {
            // Only once the VMM is gone may the functions go back.
            (*vmm)->kill();
            (void)(*vmm)->wait();
            give_back();
            return exited("add " + f.device_id);
        }
    }
    // The VMM builds the TPM device inside vm.boot and waits on the proxy
    // for it (TpmProxyServer).
    const bool booted = [&] {
        const TpmProxyServer serving{tpm.get()};
        return api.boot().has_value();
    }();
    if (!booted) {
        (*vmm)->kill();
        (void)(*vmm)->wait();
        give_back();
        return exited("vm.boot");
    }
    return std::make_unique<JailedServiceVm>(std::move(*vmm), std::move(socket), std::move(granted),
                                             std::move(tpm));
}

ServiceVmSupervisor::ServiceVmSupervisor(ServiceVmSupervisorConfig config,
                                         ServiceVmLauncher& launcher)
    : _launcher{&launcher}, _config{std::move(config)} {
    _config.heartbeat_misses = std::max<std::uint32_t>(_config.heartbeat_misses, 1);
    _config.max_retry = std::max(_config.max_retry, _config.retry);
    for (auto& p : _config.vms) {
        Vm v;
        v.plan = std::move(p);
        v.backoff = _config.retry;
        _vms.push_back(std::move(v));
    }
    _config.vms.clear();
}

auto ServiceVmSupervisor::find(proto::ServiceKind s) -> Vm* {
    const auto it = std::ranges::find_if(_vms, [s](const Vm& v) { return v.plan.service() == s; });
    return it == _vms.end() ? nullptr : &*it;
}

auto ServiceVmSupervisor::find(proto::ServiceKind s) const -> const Vm* {
    const auto it = std::ranges::find_if(_vms, [s](const Vm& v) { return v.plan.service() == s; });
    return it == _vms.end() ? nullptr : &*it;
}

auto ServiceVmSupervisor::back_off(Vm& v, Clock::time_point now) -> void {
    v.retry_at = now + v.backoff;
    v.backoff = std::min(v.backoff * 2, _config.max_retry);
}

auto ServiceVmSupervisor::reap(Vm& v, ServiceVmLostReason reason) -> void {
    const auto now = _now();
    // A VM that stayed up long enough starts its backoff over.
    if (v.booted && now - v.up_since >= _config.stable) {
        v.backoff = _config.retry;
    }
    v.vm->kill();
    const auto waited = v.vm->wait();
    std::optional<TpmProxyStats> tpm;
    if (const auto* t = std::as_const(*v.vm).tpm(); t != nullptr) {
        tpm = t->stats();
    }
    // Only now, with the VMM gone, may the functions' groups go back.
    v.vm->revoke_all();
    v.vm.reset();
    v.booted = false;
    ++_stats.exits;
    if (reason == ServiceVmLostReason::stopped) {
        v.retry_at.reset();
    } else {
        if (v.restarts < UINT16_MAX) {
            ++v.restarts;
        }
        back_off(v, now);
    }
    _events.emplace_back(ServiceVmLost{.service = v.plan.service(),
                                       .reason = reason,
                                       .wait_status = waited ? *waited : -waited.error(),
                                       .tpm = tpm});
}

auto ServiceVmSupervisor::poll() -> bool {
    bool changed = false;
    const auto now = _now();
    for (auto& v : _vms) {
        if (v.vm) {
            if (auto* t = v.vm->tpm(); t != nullptr) {
                t->pump();
            }
            if (!v.booted && v.vm->booted()) {
                v.booted = true;
                v.up_since = now;
                v.beat_due = now + _config.heartbeat_grace;
                _events.emplace_back(ServiceVmUp{.service = v.plan.service(),
                                                 .restarted = v.ever_up,
                                                 .vsock_socket = v.vm->vsock_socket()});
                v.ever_up = true;
                changed = true;
            }
            pollfd p{.fd = v.vm->pidfd(), .events = POLLIN, .revents = 0};
            if (::poll(&p, 1, 0) == 1 && (p.revents & POLLIN) != 0) {
                reap(v, ServiceVmLostReason::exited);
                changed = true;
            } else if (v.booted && now > v.beat_due) {
                ++_stats.fences;
                reap(v, ServiceVmLostReason::fenced);
                changed = true;
            }
            continue;
        }
        if (v.stopped || (v.retry_at && now < *v.retry_at)) {
            continue;
        }
        auto vm = _launcher->launch(v.plan);
        ++_stats.launched;
        if (!vm) {
            ++_stats.launch_failures;
            _launches.push_back({.service = v.plan.service(), .failure = vm.error()});
            back_off(v, now);
            continue;
        }
        _launches.push_back({.service = v.plan.service(), .failure = std::nullopt});
        v.vm = std::move(*vm);
        v.retry_at.reset();
        changed = true;
    }
    return changed;
}

auto ServiceVmSupervisor::state(proto::ServiceKind s) const
    -> std::optional<mb::ServiceVmRunState> {
    const auto* v = find(s);
    if (v == nullptr) {
        return std::nullopt;
    }
    if (v->stopped) {
        return mb::ServiceVmRunState::stopped;
    }
    return v->booted ? mb::ServiceVmRunState::running : mb::ServiceVmRunState::restarting;
}

auto ServiceVmSupervisor::restarts(proto::ServiceKind s) const -> std::uint16_t {
    const auto* v = find(s);
    return v == nullptr ? 0 : v->restarts;
}

auto ServiceVmSupervisor::plan(proto::ServiceKind s) const -> const ServiceVmPlan* {
    const auto* v = find(s);
    return v == nullptr ? nullptr : &v->plan;
}

auto ServiceVmSupervisor::vmm_gid(proto::ServiceKind s) const -> std::optional<gid_t> {
    const auto* v = find(s);
    if (v == nullptr || !v->vm) {
        return std::nullopt;
    }
    return v->vm->gid();
}

auto ServiceVmSupervisor::plans() const -> std::vector<const ServiceVmPlan*> {
    std::vector<const ServiceVmPlan*> out;
    for (const auto& v : _vms) {
        out.push_back(&v.plan);
    }
    return out;
}

auto ServiceVmSupervisor::stop(proto::ServiceKind s) -> bool {
    auto* v = find(s);
    if (v == nullptr) {
        return false;
    }
    v->stopped = true;
    if (v->vm) {
        reap(*v, ServiceVmLostReason::stopped);
    }
    v->retry_at.reset();
    return true;
}

auto ServiceVmSupervisor::start(proto::ServiceKind s) -> bool {
    auto* v = find(s);
    if (v == nullptr) {
        return false;
    }
    if (v->stopped) {
        v->stopped = false;
        v->backoff = _config.retry;
        v->retry_at.reset();
    }
    return true;
}

auto ServiceVmSupervisor::note_heartbeat(proto::ServiceKind s) -> void {
    auto* v = find(s);
    if (v == nullptr || !v->booted) {
        return;
    }
    ++_stats.heartbeats;
    v->beat_due = _now() + _config.heartbeat_interval * _config.heartbeat_misses;
}

auto ServiceVmSupervisor::fds() const -> std::vector<int> {
    std::vector<int> out;
    for (const auto& v : _vms) {
        if (!v.vm) {
            continue;
        }
        out.push_back(v.vm->pidfd());
        if (const auto* t = std::as_const(*v.vm).tpm(); t != nullptr) {
            const auto more = t->fds();
            out.insert(out.end(), more.begin(), more.end());
        }
    }
    return out;
}

auto ServiceVmSupervisor::deadline() const -> std::optional<Clock::time_point> {
    std::optional<Clock::time_point> soonest;
    const auto take = [&](Clock::time_point t) {
        if (!soonest || t < *soonest) {
            soonest = t;
        }
    };
    for (const auto& v : _vms) {
        if (v.vm) {
            if (v.booted) {
                take(v.beat_due);
            }
        } else if (!v.stopped) {
            take(v.retry_at.value_or(_now()));
        }
    }
    return soonest;
}

auto ServiceVmSupervisor::take_events() -> std::vector<ServiceVmEvent> {
    std::vector<ServiceVmEvent> out{std::make_move_iterator(_events.begin()),
                                    std::make_move_iterator(_events.end())};
    _events.clear();
    return out;
}

auto ServiceVmSupervisor::take_launches() -> std::vector<LaunchAttempt> {
    return std::exchange(_launches, {});
}

}  // namespace ak::hull
