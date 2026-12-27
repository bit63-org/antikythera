// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// hull's side of a storage VM's relay (.kiro/specs/storage-vm-nvme/ task 5,
// design "Windows and the relay"; docs/storage-vm-relay.md "The process").
// The relay opens nothing itself: hull makes every socket and file it
// serves and hands them over the SOCK_SEQPACKET control channel
// (storage_relay/control.hpp). This is that channel's hull end, and the
// Cloud Hypervisor hybrid-vsock work the relay must not do:
//
// - hybrid_vsock_connect: a host-to-guest vsock stream is a connection to
//   the VM's vsock UNIX socket, a "CONNECT <port>\n" line, and an
//   "OK <host port>\n" answer; after that the socket is the stream.
// - hybrid_vsock_listen: guest-to-host connections to port p arrive on
//   the UNIX socket "<vsock socket>_<p>", which hull listens on.
//
// StorageRelayHost frames requests and reads the relay's reports. Nothing
// blocks but hybrid_vsock_connect (bounded) and accept_relay.

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <span>
#include <vector>

#include "hull/ch_config.hpp"
#include "hull/storage_relay/control.hpp"
#include "hull/storage_relay/relay_session.hpp"
#include "hull/storage_relay/window_table.hpp"

namespace ak::hull {

using storage_relay::Fd;

// The longest "OK <port>\n" answer read; Cloud Hypervisor's is shorter.
inline constexpr std::size_t max_hybrid_vsock_reply = 32;

enum class VsockConnectError : std::uint8_t {
    socket,   // socket(2) or connect(2) to the VM's vsock socket failed
    io,       // writing CONNECT or reading the answer failed
    timeout,  // no answer in time
    refused,  // an answer other than OK (nothing listens on the port)
};

struct VsockConnectFailure {
    VsockConnectError error{};
    int sys_errno{0};
};

[[nodiscard]] auto to_string(VsockConnectError e) noexcept -> const char*;

[[nodiscard]] auto hybrid_vsock_connect(const std::filesystem::path& vsock_socket,
                                        std::uint32_t port, std::chrono::milliseconds timeout)
    -> std::expected<Fd, VsockConnectFailure>;

// "<vsock socket>_<port>"
[[nodiscard]] auto hybrid_vsock_port_path(const std::filesystem::path& vsock_socket,
                                          std::uint32_t port) -> std::filesystem::path;
// Listens (SOCK_STREAM, non-blocking) on hybrid_vsock_port_path; a stale
// socket file there is replaced. The errno on failure.
[[nodiscard]] auto hybrid_vsock_listen(const std::filesystem::path& vsock_socket,
                                       std::uint32_t port) -> std::expected<Fd, int>;

// A non-blocking UNIX listener at `path` (SOCK_STREAM or SOCK_SEQPACKET),
// mode 0600, replacing a stale socket file.
[[nodiscard]] auto listen_unix(const std::filesystem::path& path, int type)
    -> std::expected<Fd, int>;

// The relay's window table for a tenant's zones and their window IDs
// (StorageVmSupervisor::open_window), from each file's fstat identity.
[[nodiscard]] auto relay_window_table(std::span<const MemoryZone> zones,
                                      std::span<const std::uint32_t> ids)
    -> std::expected<storage_relay::WindowTable, int>;

struct RelayReport {
    storage_relay::ControlType type{};  // fault, tenant_closed, storage_lost or irq_wire
    std::uint32_t controller{0};
    storage_relay::Fault fault{};
    // irq_wire: wire MSI-X vector start + i of `controller` to fds[i], then
    // answer irqs_wired(controller, generation, ...).
    std::uint32_t generation{0};
    std::uint16_t start{0};
    std::vector<Fd> fds{};
};

class StorageRelayHost {
public:
    // Takes a connected SOCK_SEQPACKET socket to the relay.
    explicit StorageRelayHost(Fd control);

    // Waits up to `timeout` for the relay to connect to `listener` (as
    // listen_unix made it) and takes the connection.
    [[nodiscard]] static auto accept_relay(int listener, std::chrono::milliseconds timeout)
        -> std::expected<StorageRelayHost, int>;

    [[nodiscard]] auto fd() const noexcept -> int { return _control.get(); }

    // A controller served at `tenant_socket` (a fresh listener; hull then
    // grants it to the tenant's VMM) with `doorbell` as BAR0's file.
    [[nodiscard]] auto add_controller(std::uint32_t controller,
                                      const std::filesystem::path& tenant_socket, int doorbell,
                                      std::uint64_t doorbell_size,
                                      const storage_relay::WindowTable& windows,
                                      bool direct = false) -> std::expected<void, int>;
    [[nodiscard]] auto remove_controller(std::uint32_t controller) -> std::expected<void, int>;
    // `stream`: hybrid_vsock_connect to the storage VM's controller port.
    [[nodiscard]] auto storage_up(std::uint32_t controller, int stream) -> std::expected<void, int>;
    // The storage VM went (hull fenced or lost it): one per controller.
    [[nodiscard]] auto storage_down(std::uint32_t controller) -> std::expected<void, int>;
    [[nodiscard]] auto notify_listener(int listener) -> std::expected<void, int>;
    // The answer to an irq_wire report: its vectors are wired (`ok`) or not.
    [[nodiscard]] auto irqs_wired(std::uint32_t controller, std::uint32_t generation, bool ok)
        -> std::expected<void, int>;

    // Reads every report waiting. False once the relay hung up or sent
    // something that does not decode: it is then to be restarted.
    [[nodiscard]] auto poll(std::vector<RelayReport>& out) -> bool;

private:
    [[nodiscard]] auto send(const storage_relay::ControlFrame& frame, std::span<const int> fds)
        -> std::expected<void, int>;

    Fd _control;
};

}  // namespace ak::hull
