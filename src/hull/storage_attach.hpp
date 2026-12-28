// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A tenant's `vfio-user storage-vm` functions (.kiro/specs/storage-vm-nvme/
// task 5; design "Windows and the relay"). StorageAttach owns one relay
// per storage VM and joins the storage VM supervisor's windows, the
// relay's controllers and the storage VM's vsock ports:
//
//   attach   the tenant's RAM files get the storage VM VMM's group, the
//            supervisor adds them as windows (open_window), and the relay
//            gets the controller: a listener at socket(entry), the
//            function's doorbell file, and the window table; the
//            function's slot in the storage VM's record table gets the
//            window record the storage VM reads to know the tenant's
//            windows (never the doorbell file, which the tenant's VMM
//            holds and could rewrite). If the
//            storage VM is up, hull connects to the controller's vsock
//            port and hands the stream over (storage_up). VmSupervisor
//            then gives the socket to the tenant's VMM.
//   detach   the controller goes from the relay and its window record is
//            zeroed. The tenant's windows go with its last controller,
//            but only once the storage VM has let go of them: until it
//            clears the function's held word (helm cleaning the
//            function), the function is releasing, poll() checks it, and
//            a new attach of it is refused. A storage VM that goes away
//            lets go of everything.
//   storage VM up      a notify listener on "<vsock>_2049" for the relay,
//                      then storage_up for every controller.
//   storage VM lost    storage_down for every controller; the relay keeps
//                      the tenants' sessions and replays them on the next
//                      storage_up (docs/storage-vm-relay.md "Replay").
//   irq_wire           the relay offers a controller's MSI-X irqfds: hull
//                      wires each to the vector's slot of the storage VM's
//                      notify device and answers irqs_wired, after which
//                      the storage VM raises those vectors with a store
//                      (direct interrupts, task 12). A controller that
//                      detaches has its slots unwired; a storage VM that
//                      goes takes its wiring with it.
//   storage_lost       the relay dropped a stream (the storage VM's
//                      controller hung up): hull connects again while the
//                      storage VM is up.
//   reconnecting       a controller with no stream while its storage VM
//                      is up (a restarted storage VM has no controller
//                      until helm prepares the function again and
//                      delivers its key) is retried from poll(), backing
//                      off from connect_retry to connect_retry_max;
//                      next_connect() is when the agent's loop is due.
//
// A tenant uses one storage VM: a function on a second one is refused
// (conflict), since each window pins the tenant's whole RAM there.
//
// The relay process is started (RelayLauncher) when StorageAttach is
// made and again whenever it exits, with every controller re-added. The
// controllers' tenant sessions do not survive that: their VMMs see the
// socket close, as when a software board restarts.

#include <chrono>
#include <cstdint>
#include <deque>
#include <expected>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "hull/jail.hpp"
#include "hull/storage_relay_host.hpp"
#include "hull/storage_vm_supervisor.hpp"
#include "hull/vm_supervisor.hpp"

namespace ak::hull {

// Writes the window record (proto/storage_vm_layout.hpp) for `windows`
// into function `function`'s slot of a storage VM's record table, or
// zeroes it for none. False if the list breaks the record's rules or the
// write fails.
[[nodiscard]] auto write_window_record(int records, std::uint16_t function,
                                       std::span<const std::uint32_t> windows) -> bool;
// Sets function `function`'s held word (proto/storage_vm_layout.hpp), or
// reads whether the storage VM still holds its windows (nullopt if the
// read fails).
[[nodiscard]] auto write_window_held(int records, std::uint16_t function) -> bool;
[[nodiscard]] auto window_held(int records, std::uint16_t function) -> std::optional<bool>;

// One running relay process.
class RelayProcess {
public:
    RelayProcess() = default;
    RelayProcess(const RelayProcess&) = delete;
    auto operator=(const RelayProcess&) -> RelayProcess& = delete;
    RelayProcess(RelayProcess&&) = delete;
    auto operator=(RelayProcess&&) -> RelayProcess& = delete;
    // Kills and reaps a relay that is still running.
    virtual ~RelayProcess() = default;
    // Readable once it has exited; -1 if there is none to watch.
    [[nodiscard]] virtual auto pidfd() const noexcept -> int = 0;
};

class RelayLauncher {
public:
    RelayLauncher() = default;
    RelayLauncher(const RelayLauncher&) = delete;
    auto operator=(const RelayLauncher&) -> RelayLauncher& = delete;
    RelayLauncher(RelayLauncher&&) = delete;
    auto operator=(RelayLauncher&&) -> RelayLauncher& = delete;
    virtual ~RelayLauncher() = default;
    // Starts storage VM `number`'s relay, which connects to the
    // SOCK_SEQPACKET listener at `control_socket`.
    [[nodiscard]] virtual auto launch(std::uint8_t number,
                                      const std::filesystem::path& control_socket)
        -> std::expected<std::unique_ptr<RelayProcess>, int> = 0;
};

// The relay's UID: from the pool like a VMM's, under an ID no tenant or
// helm guest uses.
[[nodiscard]] constexpr auto storage_relay_vm_id(std::uint8_t number) noexcept -> VmId {
    return helm_guest_vm_id_base | (0x20U + number);
}

// ak-storage-relay in relay_jail_spec's jail.
class JailedRelayLauncher final : public RelayLauncher {
public:
    // The jail also opens the host's shared library paths: the relay is a
    // dynamic build.
    JailedRelayLauncher(UidPool& uids, std::filesystem::path executable, int stderr_fd = -1)
        : _uids{&uids},
          _executable{std::move(executable)},
          _stderr_fd{stderr_fd},
          _library_paths{shared_library_paths()} {}
    [[nodiscard]] auto launch(std::uint8_t number, const std::filesystem::path& control_socket)
        -> std::expected<std::unique_ptr<RelayProcess>, int> override;

private:
    UidPool* _uids;
    std::filesystem::path _executable;
    int _stderr_fd;
    std::vector<std::filesystem::path> _library_paths;
};

struct StorageAttachConfig {
    std::filesystem::path run_dir{"/run/hull/storage"};  // relay-<n>/ per storage VM
    std::filesystem::path doorbell_dir{default_doorbell_dir};
    std::chrono::milliseconds connect_timeout{std::chrono::seconds{2}};
    std::chrono::milliseconds connect_retry{100};
    std::chrono::milliseconds connect_retry_max{std::chrono::seconds{2}};
    // Offer the relay direct interrupts (the storage VM has a notify device).
    bool direct_interrupts{true};
    // Storage VMs whose controllers keep their interrupts on the relay
    // (hull.conf `interrupts relay`: phase 1, for harbor's comparison).
    std::set<std::uint8_t> relay_interrupts{};
    // The agent's log: a relay that will not start or a notify listener
    // that fails, each said once until it changes (default: silent).
    std::function<void(const std::string&)> log{};
};

struct StorageAttachStats {
    std::uint64_t relay_starts{0};
    std::uint64_t relay_failures{0};  // a launch, accept or control send that failed
    std::uint64_t connects{0};        // controller streams handed to a relay
    std::uint64_t connect_failures{0};
    std::uint64_t faults{0};  // relay fault reports
    std::uint64_t tenant_closes{0};
    std::uint64_t release_waits{0};  // detaches that waited for the storage VM to let go
    std::uint64_t vectors_wired{0};  // MSI-X vectors wired to the notify device
    std::uint64_t wire_failures{0};  // irq_wire offers that could not all be wired
};

class StorageAttach final : public StorageFunctions {
public:
    StorageAttach(StorageAttachConfig config, StorageVmSupervisor& storage_vms,
                  RelayLauncher& launcher, std::span<const std::uint8_t> numbers);
    StorageAttach(const StorageAttach&) = delete;
    auto operator=(const StorageAttach&) -> StorageAttach& = delete;
    StorageAttach(StorageAttach&&) = delete;
    auto operator=(StorageAttach&&) -> StorageAttach& = delete;
    ~StorageAttach() override = default;

    [[nodiscard]] auto open(const InventoryEntry& entry, VmId vm_id,
                            std::span<const MemoryZone> zones)
        -> std::expected<void, helm::mailbox::Status> override;
    auto close(const InventoryEntry& entry, VmId vm_id) -> void override;
    [[nodiscard]] auto socket(const InventoryEntry& entry) const -> std::filesystem::path override;
    [[nodiscard]] auto serving(const InventoryEntry& entry) const -> bool override;

    // Storage VM events, from StorageVmSupervisor::take_events().
    auto on_event(const StorageVmEvent& event) -> void;
    // Starts relays that are not running, reads their reports, reaps any
    // that exited. Call from the agent's loop when a relay fd is readable
    // or on its timer.
    auto poll() -> void;
    // The relays' control sockets and pidfds, for the agent's poll set.
    [[nodiscard]] auto fds() const -> std::vector<int>;

    [[nodiscard]] auto controllers(std::uint8_t number) const -> std::size_t;
    // Functions detached whose windows the storage VM still holds. While
    // any are, the agent should call poll() on a short timer.
    [[nodiscard]] auto releasing() const -> std::size_t;
    // Controllers of storage VM `number` with no stream to it.
    [[nodiscard]] auto disconnected(std::uint8_t number) const -> std::size_t;
    // When poll() should next retry a controller's connection, if any waits.
    [[nodiscard]] auto next_connect() const -> std::optional<std::chrono::steady_clock::time_point>;
    auto set_clock(std::function<std::chrono::steady_clock::time_point()> now) -> void {
        _now = std::move(now);
    }
    [[nodiscard]] auto stats() const noexcept -> const StorageAttachStats& { return _stats; }

private:
    struct Controller {
        VmId tenant{0};
        storage_relay::WindowTable windows;
        Fd doorbell;
        bool connected{false};  // the relay has its storage stream
        std::chrono::steady_clock::time_point next_try{};
        std::chrono::milliseconds backoff{0};
        std::set<std::uint32_t> wired{};  // MSI-X vectors wired in the storage VM
    };
    struct Relay {
        std::uint8_t number{0};
        std::filesystem::path dir;
        std::unique_ptr<RelayProcess> process;
        std::optional<StorageRelayHost> host;
        std::map<std::uint16_t, Controller> controllers;  // by function
        std::optional<std::filesystem::path> vsock;       // while the storage VM is up
        Fd notify;
        Fd records;  // the storage VM's record table, opened at first attach
        std::map<std::uint16_t, VmId> releasing;  // detached, windows still held; by function
        std::string last_failure;                 // the last one logged, said once
    };

    [[nodiscard]] auto socket_path(std::uint8_t number, std::uint16_t function) const
        -> std::filesystem::path;
    auto find(std::uint8_t number) -> Relay*;
    [[nodiscard]] auto find(std::uint8_t number) const -> const Relay*;
    auto start(Relay& r) -> bool;
    // Counts a relay failure and logs `what` (with errno `err`'s text when
    // non-zero) unless it is the one this relay logged last.
    auto fail(Relay& r, const std::string& what, int err) -> void;
    auto say(const std::string& line) const -> void;
    [[nodiscard]] auto direct(const Relay& r) const -> bool;
    auto stop(Relay& r) -> void;
    [[nodiscard]] auto records(Relay& r) -> int;
    auto add(Relay& r, std::uint16_t function, const Controller& c) -> bool;
    auto connect(Relay& r, std::uint16_t function) -> void;
    auto storage_up(Relay& r, const std::filesystem::path& vsock) -> void;
    auto finish_release(Relay& r, VmId tenant) -> void;
    auto check_releases(Relay& r) -> void;
    auto wire(Relay& r, const RelayReport& report) -> void;
    auto unwire(Relay& r, std::uint16_t function, Controller& c) -> void;

    StorageAttachConfig _config;
    StorageVmSupervisor* _storage_vms;
    RelayLauncher* _launcher;
    std::vector<Relay> _relays;
    std::map<VmId, std::uint8_t> _tenant_vm;  // the storage VM each tenant uses
    StorageAttachStats _stats;
    std::function<std::chrono::steady_clock::time_point()> _now{
        [] { return std::chrono::steady_clock::now(); }};
};

}  // namespace ak::hull
