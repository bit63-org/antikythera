// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// ak-khold inside a storage host's khold service VM (.kiro/specs/
// hull-host-agent/ Requirement 11.3 and 11.5, task 12e-2).
//
// On a storage board ak-khold listens for helm's sideband on a Unix
// SOCK_SEQPACKET socket. In a service VM helm is in another VM: the
// active helm guest connects to vsock port 1057 on the host
// (proto::service_vm_sideband_vsock_port(khold)) and hull joins that
// stream to this VM's port 2050 (proto::service_vm_sideband_port), so
// `--sideband vsock:2050` listens there and reads VsockLink frames, as
// the storage VM's sideband does. helm.conf's slot for it is
// `slot S vsock:1057 HELM_ADDR ADDR HELM_EID EID`, with no ARGV: hull,
// not helm, runs the VM.
//
// hull fences a service VM that stops beating (three missed 5 s beats
// after 60 s of grace), so with `--heartbeat` ak-khold connects to the
// host's port 2051 and writes one byte per interval while the khold node
// is running: a VM whose node is down, not only one whose kernel is, gets
// restarted.

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace ak::khold {

// Where helm's sideband is: a Unix socket path, or a vsock port.
struct SidebandSpec {
    std::string path;  // set when vsock_port is not
    std::optional<std::uint32_t> vsock_port;
    friend auto operator==(const SidebandSpec&, const SidebandSpec&) -> bool = default;
};

enum class SidebandSpecError : std::uint8_t {
    empty,     // no value
    bad_port,  // vsock: without a port in 1 .. 0xFFFFFFFE
    not_absolute,
};

// "vsock:PORT" or an absolute path.
[[nodiscard]] auto parse_sideband(std::string_view value)
    -> std::expected<SidebandSpec, SidebandSpecError>;

// The listening socket for a vsock sideband (AF_VSOCK, any CID), or -1.
[[nodiscard]] auto listen_vsock(std::uint32_t port) -> int;

// A connected stream to `port` on the host (CID 2), or -1.
[[nodiscard]] auto dial_host_vsock(std::uint32_t port) -> int;

struct HeartbeatStats {
    std::uint64_t beats{0};
    std::uint64_t dials{0};
    std::uint64_t failures{0};  // a dial or a write that failed
};

// One byte per interval to the host's heartbeat port while healthy.
// tick() is called from the main loop; it dials only when a beat is due
// and the connection is down, and drops the connection on a failed
// write, so hull's restart or a fence is ridden over.
class Heartbeat {
public:
    using Clock = std::chrono::steady_clock;
    // Returns a connected descriptor, or -1.
    using Dial = std::function<int()>;

    explicit Heartbeat(Dial dial, std::chrono::milliseconds interval);
    Heartbeat(const Heartbeat&) = delete;
    auto operator=(const Heartbeat&) -> Heartbeat& = delete;
    Heartbeat(Heartbeat&&) = delete;
    auto operator=(Heartbeat&&) -> Heartbeat& = delete;
    ~Heartbeat();

    // `healthy`: the khold node is running. No beat while it is not.
    auto tick(Clock::time_point now, bool healthy) -> void;

    [[nodiscard]] auto stats() const noexcept -> const HeartbeatStats& { return _stats; }

private:
    Dial _dial;
    std::chrono::milliseconds _interval;
    std::optional<Clock::time_point> _next;
    int _fd{-1};
    HeartbeatStats _stats;
};

}  // namespace ak::khold
