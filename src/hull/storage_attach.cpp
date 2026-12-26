// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_attach.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <system_error>
#include <utility>

#include "hull/storage_relay/relay_jail.hpp"

namespace ak::hull {

namespace fs = std::filesystem;
namespace mb = helm::mailbox;
namespace sr = storage_relay;

namespace {

class JailedRelay final : public RelayProcess {
public:
    JailedRelay(JailedProcess process, UidPool& uids, VmId id)
        : _process{std::move(process)}, _uids{&uids}, _id{id} {}
    JailedRelay(const JailedRelay&) = delete;
    auto operator=(const JailedRelay&) -> JailedRelay& = delete;
    JailedRelay(JailedRelay&&) = delete;
    auto operator=(JailedRelay&&) -> JailedRelay& = delete;
    ~JailedRelay() override {
        _process.reset();  // SIGKILL and reap
        _uids->release(_id);
    }
    [[nodiscard]] auto pidfd() const noexcept -> int override {
        return _process ? _process->pidfd() : -1;
    }

private:
    std::optional<JailedProcess> _process;
    UidPool* _uids;
    VmId _id;
};

}  // namespace

auto write_window_record(int records, std::uint16_t function,
                         std::span<const std::uint32_t> windows) -> bool {
    std::vector<std::byte> record = windows.empty()
                                        ? std::vector<std::byte>(proto::window_record_size)
                                        : proto::encode_window_record(windows);
    if (record.empty()) {
        return false;
    }
    if (function >= proto::max_storage_vm_functions) {
        return false;
    }
    // One write at the function's slot. The storage VM reads it only when the relay
    // connects, which comes after this; zeroing it on detach comes after
    // the relay has dropped the controller.
    ssize_t n = -1;
    do {
        n = ::pwrite(records, record.data(), record.size(),
                     static_cast<off_t>(proto::storage_vm_record_offset(function)));
    } while (n < 0 && errno == EINTR);
    return n == static_cast<ssize_t>(record.size());
}

auto JailedRelayLauncher::launch(std::uint8_t number, const fs::path& control_socket)
    -> std::expected<std::unique_ptr<RelayProcess>, int> {
    const auto id = storage_relay_vm_id(number);
    const auto ids = _uids->acquire(id);
    if (!ids) {
        return std::unexpected(EAGAIN);
    }
    // The relay connects to the control socket as its own UID, and the
    // agent keeps no CAP_DAC_OVERRIDE to have made it for anyone else: the
    // socket becomes the relay's (0600) before it starts.
    if (::chown(control_socket.c_str(), ids->uid, ids->gid) != 0) {
        const int err = errno;
        _uids->release(id);
        return std::unexpected(err);
    }
    auto process = spawn_jailed(sr::relay_jail_spec({.ids = *ids,
                                                     .executable = _executable,
                                                     .control_socket = control_socket,
                                                     .cgroup_fd = -1,
                                                     .stderr_fd = _stderr_fd}));
    if (!process) {
        _uids->release(id);
        return std::unexpected(process.error().sys_errno == 0 ? EINVAL : process.error().sys_errno);
    }
    return std::make_unique<JailedRelay>(std::move(*process), *_uids, id);
}

StorageAttach::StorageAttach(StorageAttachConfig config, StorageVmSupervisor& storage_vms,
                             RelayLauncher& launcher, std::span<const std::uint8_t> numbers)
    : _config{std::move(config)}, _storage_vms{&storage_vms}, _launcher{&launcher} {
    for (const auto n : numbers) {
        Relay r;
        r.number = n;
        r.dir = _config.run_dir / ("relay-" + std::to_string(n));
        _relays.push_back(std::move(r));
    }
}

auto StorageAttach::find(std::uint8_t number) -> Relay* {
    for (auto& r : _relays) {
        if (r.number == number) {
            return &r;
        }
    }
    return nullptr;
}

auto StorageAttach::find(std::uint8_t number) const -> const Relay* {
    for (const auto& r : _relays) {
        if (r.number == number) {
            return &r;
        }
    }
    return nullptr;
}

auto StorageAttach::socket_path(std::uint8_t number, std::uint16_t function) const -> fs::path {
    return _config.run_dir / ("relay-" + std::to_string(number)) /
           ("fn-" + std::to_string(function) + ".sock");
}

auto StorageAttach::socket(const InventoryEntry& entry) const -> fs::path {
    return socket_path(entry.storage_vm, entry.ref.function);
}

auto StorageAttach::controllers(std::uint8_t number) const -> std::size_t {
    const Relay* r = find(number);
    return r == nullptr ? 0 : r->controllers.size();
}

auto StorageAttach::start(Relay& r) -> bool {
    std::error_code ec;
    fs::create_directories(r.dir, ec);
    // The relay's jail sees this directory (relay_jail_spec): only the
    // control socket and the tenant sockets hull made are in it.
    if (ec || ::chmod(r.dir.c_str(), 0711) != 0) {
        ++_stats.relay_failures;
        return false;
    }
    const auto control_path = r.dir / "control";
    auto listener = listen_unix(control_path, SOCK_SEQPACKET);
    if (!listener) {
        ++_stats.relay_failures;
        return false;
    }
    auto process = _launcher->launch(r.number, control_path);
    if (!process) {
        ++_stats.relay_failures;
        return false;
    }
    auto host = StorageRelayHost::accept_relay(listener->get(), _config.connect_timeout);
    // Nothing else may connect: the listener goes now.
    static_cast<void>(::unlink(control_path.c_str()));
    if (!host) {
        ++_stats.relay_failures;
        return false;
    }
    r.process = std::move(*process);
    r.host.emplace(std::move(*host));
    ++_stats.relay_starts;
    // A restarted relay knows nothing: every controller again, and the
    // storage VM's streams if it is up.
    for (const auto& [f, c] : r.controllers) {
        if (!add(r, f, c)) {
            stop(r);
            return false;
        }
    }
    if (r.vsock) {
        const auto vsock = *r.vsock;
        storage_up(r, vsock);
    }
    return true;
}

auto StorageAttach::stop(Relay& r) -> void {
    r.host.reset();
    r.process.reset();
    r.notify = Fd{};
}

auto StorageAttach::records(Relay& r) -> int {
    if (r.records.get() < 0) {
        const auto file = record_file(_config.doorbell_dir, r.number);
        r.records = Fd{::open(file.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW)};
    }
    return r.records.get();
}

auto StorageAttach::add(Relay& r, std::uint16_t function, const Controller& c) -> bool {
    if (!r.host->add_controller(function, socket_path(r.number, function), c.doorbell.get(),
                                storage_vm_doorbell_size, c.windows)) {
        ++_stats.relay_failures;
        return false;
    }
    return true;
}

auto StorageAttach::connect(Relay& r, std::uint16_t function) -> void {
    if (!r.vsock || !r.host) {
        return;
    }
    auto stream = hybrid_vsock_connect(*r.vsock, storage_vm_controller_port(function),
                                       _config.connect_timeout);
    if (!stream) {
        // The storage VM has no controller there yet (helm prepares it):
        // the relay holds the tenant until a later storage_up.
        ++_stats.connect_failures;
        return;
    }
    if (!r.host->storage_up(function, stream->get())) {
        ++_stats.relay_failures;
        return;
    }
    ++_stats.connects;
}

auto StorageAttach::storage_up(Relay& r, const fs::path& vsock) -> void {
    r.vsock = vsock;
    if (!r.host) {
        return;
    }
    auto notify = hybrid_vsock_listen(vsock, storage_vm_notify_port);
    // The storage VM's VMM connects to it as its own UID: the socket is
    // shared with the VMM's group (0660), the run directory keeps others out.
    const auto gid = _storage_vms->memory_gid(r.number);
    const auto path = hybrid_vsock_port_path(vsock, storage_vm_notify_port);
    if (notify && (!gid || ::chown(path.c_str(), static_cast<uid_t>(-1), *gid) != 0 ||
                   ::chmod(path.c_str(), 0660) != 0)) {
        notify = std::unexpected(gid ? errno : ESRCH);
    }
    if (!notify || !r.host->notify_listener(notify->get())) {
        ++_stats.relay_failures;
    } else {
        r.notify = std::move(*notify);
    }
    for (const auto& [f, _] : r.controllers) {
        connect(r, f);
    }
}

auto StorageAttach::open(const InventoryEntry& entry, VmId vm_id, std::span<const MemoryZone> zones)
    -> std::expected<void, mb::Status> {
    Relay* r = find(entry.storage_vm);
    if (r == nullptr) {
        return std::unexpected(mb::Status::unknown_device);
    }
    if (const auto it = _tenant_vm.find(vm_id); it != _tenant_vm.end() && it->second != r->number) {
        return std::unexpected(mb::Status::conflict);
    }
    const auto function = entry.ref.function;
    if (r->controllers.contains(function)) {
        return std::unexpected(mb::Status::conflict);
    }
    if (!r->host) {
        return std::unexpected(mb::Status::internal_error);
    }
    const auto gid = _storage_vms->memory_gid(r->number);
    if (!gid || !share_tenant_memory(zones, *gid)) {
        return std::unexpected(mb::Status::internal_error);
    }
    auto ids = _storage_vms->open_window(r->number, vm_id, zones);
    if (!ids) {
        return std::unexpected(ids.error() == WindowError::full ? mb::Status::insufficient_resources
                                                                : mb::Status::internal_error);
    }
    const auto undo = [&] { static_cast<void>(_storage_vms->close_window(r->number, vm_id)); };
    auto table = relay_window_table(zones, *ids);
    const auto db = doorbell_file(_config.doorbell_dir, r->number, function);
    Fd doorbell{::open(db.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW)};
    const int rec = records(*r);
    if (!table || doorbell.get() < 0 || rec < 0 || !write_window_record(rec, function, *ids)) {
        undo();
        return std::unexpected(mb::Status::internal_error);
    }
    Controller c{.tenant = vm_id, .windows = std::move(*table), .doorbell = std::move(doorbell)};
    if (!add(*r, function, c)) {
        undo();
        return std::unexpected(mb::Status::internal_error);
    }
    r->controllers.emplace(function, std::move(c));
    _tenant_vm[vm_id] = r->number;
    connect(*r, function);
    return {};
}

auto StorageAttach::close(const InventoryEntry& entry, VmId vm_id) -> void {
    Relay* r = find(entry.storage_vm);
    if (r == nullptr) {
        return;
    }
    const auto it = r->controllers.find(entry.ref.function);
    if (it == r->controllers.end() || it->second.tenant != vm_id) {
        return;
    }
    if (r->host) {
        static_cast<void>(r->host->remove_controller(entry.ref.function));
    }
    static_cast<void>(::unlink(socket(entry).c_str()));
    static_cast<void>(write_window_record(r->records.get(), entry.ref.function, {}));
    r->controllers.erase(it);
    static_cast<void>(_storage_vms->close_window(r->number, vm_id));
    if (_storage_vms->window_holders(r->number, vm_id) == 0) {
        _tenant_vm.erase(vm_id);
    }
}

auto StorageAttach::on_event(const StorageVmEvent& event) -> void {
    if (const auto* up = std::get_if<StorageVmUp>(&event)) {
        if (Relay* r = find(up->number); r != nullptr) {
            storage_up(*r, up->vsock_socket);
        }
        return;
    }
    const auto& lost = std::get<StorageVmLost>(event);
    Relay* r = find(lost.number);
    if (r == nullptr) {
        return;
    }
    r->vsock.reset();
    r->notify = Fd{};
    if (r->host) {
        for (const auto& [f, _] : r->controllers) {
            static_cast<void>(r->host->storage_down(f));
        }
    }
}

auto StorageAttach::poll() -> void {
    for (auto& r : _relays) {
        if (r.process) {
            pollfd p{.fd = r.process->pidfd(), .events = POLLIN, .revents = 0};
            if (p.fd >= 0 && ::poll(&p, 1, 0) == 1) {
                stop(r);  // exited: reaped by its handle
            }
        }
        if (!r.host) {
            static_cast<void>(start(r));
            continue;
        }
        std::vector<RelayReport> reports;
        const bool alive = r.host->poll(reports);
        for (const auto& report : reports) {
            switch (report.type) {
                case sr::ControlType::fault:
                    ++_stats.faults;
                    break;
                case sr::ControlType::tenant_closed:
                    ++_stats.tenant_closes;
                    break;
                case sr::ControlType::storage_lost:
                    if (r.controllers.contains(static_cast<std::uint16_t>(report.controller))) {
                        connect(r, static_cast<std::uint16_t>(report.controller));
                    }
                    break;
                default:
                    break;
            }
        }
        if (!alive) {
            stop(r);
        }
    }
}

auto StorageAttach::fds() const -> std::vector<int> {
    std::vector<int> out;
    for (const auto& r : _relays) {
        if (r.host) {
            out.push_back(r.host->fd());
        }
        if (r.process && r.process->pidfd() >= 0) {
            out.push_back(r.process->pidfd());
        }
    }
    return out;
}

}  // namespace ak::hull
