// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "hull/storage_attach.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <optional>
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
                                                     .stderr_fd = _stderr_fd,
                                                     .library_paths = _library_paths}));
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

auto StorageAttach::serving(const InventoryEntry& entry) const -> bool {
    const Relay* r = find(entry.storage_vm);
    if (r == nullptr) {
        return false;
    }
    const auto c = r->controllers.find(entry.ref.function);
    return c != r->controllers.end() && c->second.connected;
}

auto StorageAttach::controllers(std::uint8_t number) const -> std::size_t {
    const Relay* r = find(number);
    return r == nullptr ? 0 : r->controllers.size();
}

auto StorageAttach::fail(Relay& r, const std::string& what, int err) -> void {
    ++_stats.relay_failures;
    auto line = "storage VM " + std::to_string(r.number) + " relay: " + what;
    if (err != 0) {
        line += std::string{": "} + std::strerror(err);
    }
    if (_config.log && line != r.last_failure) {
        _config.log(line);
    }
    r.last_failure = std::move(line);
}

auto StorageAttach::say(const std::string& line) const -> void {
    if (_config.log) {
        _config.log(line);
    }
}

auto StorageAttach::direct(const Relay& r) const -> bool {
    return _config.direct_interrupts && !_config.relay_interrupts.contains(r.number);
}

auto StorageAttach::start(Relay& r) -> bool {
    std::error_code ec;
    fs::create_directories(r.dir, ec);
    // The relay's jail sees this directory (relay_jail_spec): only the
    // control socket and the tenant sockets hull made are in it.
    if (ec) {
        fail(r, "create " + r.dir.string(), ec.value());
        return false;
    }
    if (::chmod(r.dir.c_str(), 0711) != 0) {
        fail(r, "chmod " + r.dir.string(), errno);
        return false;
    }
    const auto control_path = r.dir / "control";
    auto listener = listen_unix(control_path, SOCK_SEQPACKET);
    if (!listener) {
        fail(r, "listen " + control_path.string(), listener.error());
        return false;
    }
    auto process = _launcher->launch(r.number, control_path);
    if (!process) {
        fail(r, "launch", process.error());
        return false;
    }
    auto host = StorageRelayHost::accept_relay(listener->get(), _config.connect_timeout);
    // Nothing else may connect: the listener goes now.
    static_cast<void>(::unlink(control_path.c_str()));
    if (!host) {
        fail(r, "accept its control connection", host.error());
        return false;
    }
    r.process = std::move(*process);
    r.host.emplace(std::move(*host));
    ++_stats.relay_starts;
    if (_config.log) {
        _config.log("storage VM " + std::to_string(r.number) + " relay started");
    }
    r.last_failure.clear();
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
    for (auto& [_, c] : r.controllers) {
        c.connected = false;
        c.backoff = std::chrono::milliseconds{0};
    }
    r.host.reset();
    r.process.reset();
    r.notify = Fd{};
}

namespace {

auto pwrite_all(int fd, const void* data, std::size_t size, std::uint64_t offset) -> bool {
    ssize_t n = -1;
    do {
        n = ::pwrite(fd, data, size, static_cast<off_t>(offset));
    } while (n < 0 && errno == EINTR);
    return n == static_cast<ssize_t>(size);
}

}  // namespace

auto write_window_held(int records, std::uint16_t function) -> bool {
    if (function >= proto::max_storage_vm_functions) {
        return false;
    }
    const std::uint32_t m = proto::window_held_magic;
    const std::array<std::byte, 4> word{std::byte{static_cast<std::uint8_t>(m)},
                                        std::byte{static_cast<std::uint8_t>(m >> 8U)},
                                        std::byte{static_cast<std::uint8_t>(m >> 16U)},
                                        std::byte{static_cast<std::uint8_t>(m >> 24U)}};
    return pwrite_all(records, word.data(), word.size(), proto::storage_vm_held_offset(function));
}

auto window_held(int records, std::uint16_t function) -> std::optional<bool> {
    if (function >= proto::max_storage_vm_functions) {
        return std::nullopt;
    }
    std::array<std::byte, 4> word{};
    ssize_t n = -1;
    do {
        n = ::pread(records, word.data(), word.size(),
                    static_cast<off_t>(proto::storage_vm_held_offset(function)));
    } while (n < 0 && errno == EINTR);
    if (n != static_cast<ssize_t>(word.size())) {
        return std::nullopt;
    }
    // Anything but zero is held: a storage VM lets go by zeroing it.
    return std::ranges::any_of(word, [](std::byte b) { return b != std::byte{0}; });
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
                                storage_vm_doorbell_size, c.windows, direct(r))) {
        ++_stats.relay_failures;
        return false;
    }
    return true;
}

auto StorageAttach::connect(Relay& r, std::uint16_t function) -> void {
    const auto it = r.controllers.find(function);
    if (!r.vsock || !r.host || it == r.controllers.end()) {
        return;
    }
    Controller& c = it->second;
    c.connected = false;
    // Until it works: from connect_retry, doubling to connect_retry_max.
    const auto failed = [&] {
        c.backoff = c.backoff.count() == 0 ? _config.connect_retry
                                           : std::min(c.backoff * 2, _config.connect_retry_max);
        c.next_try = _now() + c.backoff;
    };
    auto stream = hybrid_vsock_connect(*r.vsock, storage_vm_controller_port(function),
                                       _config.connect_timeout);
    if (!stream) {
        // The storage VM has no controller there yet (helm prepares it,
        // or prepares it again after a restart, and delivers the key):
        // the relay holds the tenant, and poll() tries again.
        ++_stats.connect_failures;
        failed();
        return;
    }
    if (!r.host->storage_up(function, stream->get())) {
        ++_stats.relay_failures;
        failed();
        return;
    }
    c.connected = true;
    c.backoff = std::chrono::milliseconds{0};
    ++_stats.connects;
    say("storage VM " + std::to_string(r.number) + " function " + std::to_string(function) +
        ": controller serving");
}

auto StorageAttach::disconnected(std::uint8_t number) const -> std::size_t {
    const Relay* r = find(number);
    if (r == nullptr) {
        return 0;
    }
    return static_cast<std::size_t>(
        std::ranges::count_if(r->controllers, [](const auto& kv) { return !kv.second.connected; }));
}

auto StorageAttach::next_connect() const -> std::optional<std::chrono::steady_clock::time_point> {
    std::optional<std::chrono::steady_clock::time_point> soonest;
    for (const auto& r : _relays) {
        if (!r.vsock || !r.host) {
            continue;
        }
        for (const auto& [_, c] : r.controllers) {
            if (!c.connected && (!soonest || c.next_try < *soonest)) {
                soonest = c.next_try;
            }
        }
    }
    return soonest;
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
    if (!notify) {
        fail(r, "notify listener " + path.string(), notify.error());
    } else if (!r.host->notify_listener(notify->get())) {
        fail(r, "send the notify listener", 0);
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
    // A function still releasing is not free yet: its last tenant's
    // windows may still be in use in the storage VM.
    if (r->controllers.contains(function) || r->releasing.contains(function)) {
        return std::unexpected(mb::Status::conflict);
    }
    if (!r->host) {
        return std::unexpected(mb::Status::internal_error);
    }
    const auto what = "storage VM " + std::to_string(r->number) + " function " +
                      std::to_string(function) + ", VM " + std::to_string(vm_id);
    const auto gid = _storage_vms->memory_gid(r->number);
    if (!gid || !share_tenant_memory(zones, *gid)) {
        say(what + ": sharing the tenant's memory failed");
        return std::unexpected(mb::Status::internal_error);
    }
    auto ids = _storage_vms->open_window(r->number, vm_id, zones);
    if (!ids) {
        say(what + ": its memory windows could not be opened: " + to_string(ids.error()) +
            (ids.error() == WindowError::vmm ? ", " + _storage_vms->last_window_failure()
                                             : std::string{}));
        return std::unexpected(ids.error() == WindowError::full ? mb::Status::insufficient_resources
                                                                : mb::Status::internal_error);
    }
    const auto undo = [&] { static_cast<void>(_storage_vms->close_window(r->number, vm_id)); };
    auto table = relay_window_table(zones, *ids);
    const auto db = doorbell_file(_config.doorbell_dir, r->number, function);
    Fd doorbell{::open(db.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW)};
    const int rec = records(*r);
    if (!table || doorbell.get() < 0 || rec < 0 || !write_window_held(rec, function) ||
        !write_window_record(rec, function, *ids)) {
        say(what + ": its window table, doorbell or window record failed");
        undo();
        return std::unexpected(mb::Status::internal_error);
    }
    Controller c{.tenant = vm_id, .windows = std::move(*table), .doorbell = std::move(doorbell)};
    if (!add(*r, function, c)) {
        say(what + ": the relay refused the controller");
        undo();
        return std::unexpected(mb::Status::internal_error);
    }
    r->controllers.emplace(function, std::move(c));
    _tenant_vm[vm_id] = r->number;
    say(what + ": attached, interrupts " + (direct(*r) ? "direct" : "relay"));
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
    unwire(*r, entry.ref.function, it->second);
    static_cast<void>(::unlink(socket(entry).c_str()));
    static_cast<void>(write_window_record(r->records.get(), entry.ref.function, {}));
    r->controllers.erase(it);
    // The windows stay until the storage VM has let go of them (helm
    // cleans the function, usually before this). Unreadable counts as held.
    if (r->vsock && window_held(r->records.get(), entry.ref.function).value_or(true)) {
        ++_stats.release_waits;
        r->releasing.emplace(entry.ref.function, vm_id);
        return;
    }
    finish_release(*r, vm_id);
}

auto StorageAttach::wire(Relay& r, const RelayReport& report) -> void {
    const auto it = r.controllers.find(static_cast<std::uint16_t>(report.controller));
    bool ok = it != r.controllers.end() && r.vsock.has_value() &&
              report.start + report.fds.size() <= proto::storage_vm_notify_vectors;
    for (std::size_t i = 0; ok && i < report.fds.size(); ++i) {
        const auto vector = static_cast<std::uint32_t>(report.start + i);
        ok = _storage_vms->notify_set(r.number, proto::storage_vm_notify_slot(it->first, vector),
                                      report.fds[i].get());
        if (ok) {
            it->second.wired.insert(vector);
            ++_stats.vectors_wired;
        }
    }
    const auto what =
        "storage VM " + std::to_string(r.number) + " function " + std::to_string(report.controller);
    if (!ok) {
        ++_stats.wire_failures;  // those vectors stay on notify frames
        say(what + ": wiring vectors " + std::to_string(report.start) + "+" +
            std::to_string(report.fds.size()) + " failed, they stay on the relay");
    } else {
        say(what + ": vectors " + std::to_string(report.start) + "+" +
            std::to_string(report.fds.size()) + " wired to the notify device");
    }
    if (r.host) {
        static_cast<void>(r.host->irqs_wired(report.controller, report.generation, ok));
    }
}

auto StorageAttach::unwire(Relay& r, std::uint16_t function, Controller& c) -> void {
    if (r.vsock) {
        for (const auto vector : c.wired) {
            static_cast<void>(_storage_vms->notify_set(
                r.number, proto::storage_vm_notify_slot(function, vector), -1));
        }
    }
    c.wired.clear();
}

auto StorageAttach::finish_release(Relay& r, VmId tenant) -> void {
    static_cast<void>(_storage_vms->close_window(r.number, tenant));
    if (_storage_vms->window_holders(r.number, tenant) == 0) {
        _tenant_vm.erase(tenant);
    }
}

auto StorageAttach::check_releases(Relay& r) -> void {
    for (auto it = r.releasing.begin(); it != r.releasing.end();) {
        // A storage VM that is down maps nothing.
        if (!r.vsock || !window_held(r.records.get(), it->first).value_or(true)) {
            const VmId tenant = it->second;
            it = r.releasing.erase(it);
            finish_release(r, tenant);
        } else {
            ++it;
        }
    }
}

auto StorageAttach::releasing() const -> std::size_t {
    std::size_t n = 0;
    for (const auto& r : _relays) {
        n += r.releasing.size();
    }
    return n;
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
    check_releases(*r);
    for (auto& [f, c] : r->controllers) {
        c.connected = false;
        c.backoff = std::chrono::milliseconds{0};
        c.wired.clear();  // the notify device went with the VM
        if (r->host) {
            static_cast<void>(r->host->storage_down(f));
        }
    }
}

auto StorageAttach::poll() -> void {
    for (auto& r : _relays) {
        check_releases(r);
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
                case sr::ControlType::irq_wire:
                    wire(r, report);
                    break;
                case sr::ControlType::storage_lost:
                    if (const auto c =
                            r.controllers.find(static_cast<std::uint16_t>(report.controller));
                        c != r.controllers.end()) {
                        c->second.backoff = std::chrono::milliseconds{0};
                        connect(r, c->first);
                    }
                    break;
                default:
                    break;
            }
        }
        if (!alive) {
            stop(r);
            continue;
        }
        if (r.vsock) {
            const auto now = _now();
            for (auto& [f, c] : r.controllers) {
                if (!c.connected && now >= c.next_try) {
                    connect(r, f);
                }
            }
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
