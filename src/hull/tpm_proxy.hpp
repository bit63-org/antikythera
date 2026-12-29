// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The host TPM proxy (.kiro/specs/helm-kvm-guests/ Requirement 7, task 6).
//
// Cloud Hypervisor's virtual TPM (`"tpm": {"socket": ...}`) is a client of
// swtpm's control channel: it connects to a Unix socket, hands over the
// TPM data channel as a file descriptor (CMD_SET_DATAFD), asks for the
// capabilities it needs, sizes the buffer, initialises the TPM, sends
// TPM2_Startup(CLEAR), and from then on writes TPM commands to the data
// channel and reads their responses. hull plays swtpm's part:
//
//   - the control channel is answered here and never reaches the TPM:
//     init, stop, locality 0, the established bit (always clear) and
//     cancel are accepted and do nothing; state blobs, hashing (the TPM
//     1.2 DRTM commands that extend PCR 17), storing volatile state and
//     anything else end the session, and the capabilities it reports say
//     so, so Cloud Hypervisor never snapshots or migrates a host TPM;
//   - each command on the data channel goes through check_tpm_command()
//     (tpm_filter.hpp). A refused one gets its error response from hull;
//     an allowed one goes to the host's TPM unchanged and its response
//     back unchanged.
//
// Each session opens its own backend: /dev/tpmrm0, the kernel's resource
// manager, so every guest has its own object and session contexts and
// they are flushed when its VMM goes. A path that is a Unix socket is
// connected to instead (swtpm's `--server type=unixio`, for tests and
// harbor).
//
// Everything is non-blocking and polled from hull's loop, as the sideband
// relay is: /dev/tpmrm0 opened O_NONBLOCK queues a command on write and
// signals POLLIN when its response is ready, so a slow key generation
// does not stall the loop. One command is in flight per session.
//
// Control requests come from the VMM, which the jail treats as hostile;
// parse_tpm_ctrl() reads them with ak::wire.

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <span>
#include <vector>

#include "hull/tpm_filter.hpp"

namespace ak::hull {

// swtpm's control commands (swtpm's tpm_ioctl.h), big-endian u32 codes.
enum class TpmCtrl : std::uint32_t {
    get_capability = 1,
    init = 2,
    shutdown = 3,
    get_tpm_established = 4,
    set_locality = 5,
    cancel_tpm_cmd = 9,
    reset_tpm_established = 11,
    stop = 14,
    set_datafd = 16,
    set_buffersize = 17,
};

// The capabilities hull answers CMD_GET_CAPABILITY with: what Cloud
// Hypervisor requires, plus cancel. No state blobs, no hashing.
inline constexpr std::uint64_t tpm_proxy_capabilities = (1U << 0U)      // init
                                                        | (1U << 1U)    // shutdown
                                                        | (1U << 2U)    // get established
                                                        | (1U << 3U)    // set locality
                                                        | (1U << 5U)    // cancel
                                                        | (1U << 7U)    // reset established
                                                        | (1U << 10U)   // stop
                                                        | (1U << 12U)   // set data fd
                                                        | (1U << 13U);  // set buffer size

inline constexpr std::size_t min_tpm_buffer = 1024;
inline constexpr std::uint32_t tpm_ctrl_fail = 0x09;          // TPM_FAIL
inline constexpr std::uint32_t tpm_ctrl_bad_locality = 0x3D;  // TPM_BAD_LOCALITY

enum class TpmCtrlError : std::uint8_t {
    incomplete,  // more bytes needed
    unknown,     // not a command hull serves: the session ends
};

struct TpmCtrlRequest {
    TpmCtrl command{TpmCtrl::get_capability};
    std::uint32_t arg{0};  // init flags, locality or buffer size
    std::size_t size{0};   // bytes it took
};

// The first control request in `bytes`.
[[nodiscard]] auto parse_tpm_ctrl(std::span<const std::byte> bytes)
    -> std::expected<TpmCtrlRequest, TpmCtrlError>;

struct TpmProxyStats {
    std::uint64_t sessions{0};
    std::uint64_t control{0};    // control requests answered
    std::uint64_t forwarded{0};  // commands that went to the TPM
    std::uint64_t refused{0};    // commands answered with an error by hull
    std::uint64_t absorbed{0};   // Startup and Shutdown, answered by hull
    // Why sessions ended (for the log when a VM goes): its control
    // channel, the guest's data channel or the TPM; and the errno then.
    std::uint64_t ended_control{0};
    std::uint64_t ended_data{0};
    std::uint64_t ended_backend{0};
    int last_errno{0};
};

// One line for the log: "S session(s), F forwarded, R refused, ...".
[[nodiscard]] auto describe(const TpmProxyStats& s) -> std::string;

// One Cloud Hypervisor connection.
class TpmProxySession {
public:
    // Takes both descriptors.
    TpmProxySession(int ctrl_fd, int backend_fd, TpmPolicy policy, TpmProxyStats& stats);
    TpmProxySession(const TpmProxySession&) = delete;
    auto operator=(const TpmProxySession&) -> TpmProxySession& = delete;
    TpmProxySession(TpmProxySession&&) = delete;
    auto operator=(TpmProxySession&&) -> TpmProxySession& = delete;
    ~TpmProxySession();

    // Serves what is waiting on any of its descriptors. False once the
    // VMM closed either channel, broke the protocol, or the TPM failed;
    // the session is then done.
    auto pump() -> bool;

    // Control, data (-1 until the VMM sends it) and backend.
    [[nodiscard]] auto fds() const noexcept -> std::array<int, 3> {
        return {_ctrl, _data, _backend};
    }

private:
    auto pump_ctrl() -> bool;
    auto serve_ctrl(const TpmCtrlRequest& request) -> bool;
    auto pump_data() -> bool;
    auto pump_backend() -> bool;

    int _ctrl;
    int _data{-1};
    int _received{-1};  // a descriptor the VMM sent, until CMD_SET_DATAFD
    int _backend;
    bool _backend_device{false};  // a TPM character device, not a socket
    TpmPolicy _policy;
    TpmProxyStats* _stats;
    std::size_t _buffer_size{max_tpm_command};
    std::vector<std::byte> _ctrl_in;
    std::vector<std::byte> _command;
    std::vector<std::byte> _response;
    bool _in_flight{false};
};

// Opens a backend: a character device (O_RDWR | O_NONBLOCK), or a Unix
// stream socket. Returns the descriptor or an errno.
[[nodiscard]] auto open_tpm_backend(const std::filesystem::path& path) -> std::expected<int, int>;

// The listening socket a VMM's `tpm` names, and its session.
class TpmProxy {
public:
    using BackendOpener = std::function<std::expected<int, int>()>;

    // Binds `socket` (mode 0600; the caller grants it to the VMM's user).
    [[nodiscard]] static auto listen(const std::filesystem::path& socket, TpmPolicy policy,
                                     BackendOpener open)
        -> std::expected<std::unique_ptr<TpmProxy>, int>;
    TpmProxy(int listen_fd, std::filesystem::path socket, TpmPolicy policy, BackendOpener open);
    TpmProxy(const TpmProxy&) = delete;
    auto operator=(const TpmProxy&) -> TpmProxy& = delete;
    TpmProxy(TpmProxy&&) = delete;
    auto operator=(TpmProxy&&) -> TpmProxy& = delete;
    ~TpmProxy();  // closes and removes the socket

    // Accepts a new connection (it replaces the session: a VMM reconnects
    // when its VM reboots) and serves the session.
    auto pump() -> void;

    [[nodiscard]] auto fds() const -> std::vector<int>;
    [[nodiscard]] auto socket() const noexcept -> const std::filesystem::path& { return _socket; }
    [[nodiscard]] auto stats() const noexcept -> const TpmProxyStats& { return _stats; }
    [[nodiscard]] auto connected() const noexcept -> bool { return _session != nullptr; }

private:
    int _listen;
    std::filesystem::path _socket;
    TpmPolicy _policy;
    BackendOpener _open;
    TpmProxyStats _stats;
    std::unique_ptr<TpmProxySession> _session;
};

// Serves a proxy on a helper thread for as long as it lives. Hull calls
// the VMM's vm.boot synchronously, and the VMM builds its TPM device inside
// that call: it connects to the proxy and waits for the answers to its
// control commands before it answers vm.boot. With only the agent's own
// loop to pump the proxy the two wait on each other until the API call
// times out. The caller must not touch the proxy while this lives.
class TpmProxyServer {
public:
    explicit TpmProxyServer(TpmProxy* proxy);  // null serves nothing
    TpmProxyServer(const TpmProxyServer&) = delete;
    auto operator=(const TpmProxyServer&) -> TpmProxyServer& = delete;
    TpmProxyServer(TpmProxyServer&&) = delete;
    auto operator=(TpmProxyServer&&) -> TpmProxyServer& = delete;
    ~TpmProxyServer();  // stops and joins the thread

private:
    std::jthread _thread;
};

}  // namespace ak::hull
