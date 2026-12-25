// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// HTTP Boot from helm on a BlueField-2's host port
// (.kiro/specs/dpu-profiles/ Requirement 4, design "Host power and boot on
// a BlueField-2"; task 5).
//
// A BlueField-2 cannot emulate a boot disk without a SNAP license, so helm
// boots the host over the host port instead: the host's UEFI firmware does
// HTTP Boot, and helm is both its DHCP server and its HTTP server, on the
// host port's representor and nothing else.
//
//   HttpBootServer   the protocol, no sockets. armed with the boot's two
//                    objects (the assigned UKI and the provisioning frame,
//                    both exactly as the HostBooter chose and checked them
//                    from the image cache), it
//                      - answers DHCPv4 for one client only, the host
//                        port's MAC, and only when that client says it is
//                        an HTTP Boot client (vendor class "HTTPClient"):
//                        a lease on the /30 link and the UKI's URL;
//                      - serves GET and HEAD of exactly two paths,
//                        /hull.efi and /provisioning; anything else is 404
//                        (405 for other methods). A request with a body is
//                        refused.
//                    stop() is called when hull's first mailbox frame
//                    arrives (Requirement 4.3): from then on helm answers
//                    neither DHCP nor HTTP until the next boot arms it
//                    again.
//   http_boot_writer the HostBooter's BootDiskWriter for this profile: in
//                    place of writing the boot function, it arms the server
//                    with the chosen UKI and the encoded provisioning frame.
//   HttpBootRunner   owns a server and its sockets for ak-helm: they live
//                    on the runner's thread only, and host boots (the
//                    HostBooter's writer, on helm's loop thread) and
//                    hull's first frame (the mailbox thread) reach them
//                    as requests applied before the next poll.
//   HttpBootSockets  runs a server on real sockets: UDP port 67 and a TCP
//                    listener on the server's link address, both bound to
//                    the representor (SO_BINDTODEVICE), replies broadcast to
//                    port 68. It is driven by poll_once() from helm's loop
//                    and holds at most max_boot_connections clients, each
//                    closed after max_boot_idle without a byte. Ports and
//                    the reply address are configurable so tests run on
//                    loopback without privileges.
//
// parse_boot_http_request is strict and fuzzed with the DHCP parser
// (fuzz/fuzz_http_boot.cpp): a request line "METHOD SP path SP
// HTTP/1.0|1.1" of at most 2 KiB, header fields of at most 8 KiB in all,
// CRLF only, no folding, a field name a token; Content-Length must be 0 if
// present and Transfer-Encoding is refused.
//
// How hull-init reads the provisioning object is hull's side (the PCR 15
// measurement is unchanged once it has the bytes); helm serves it
// alongside the UKI exactly as the design names it.
//
// Not thread-safe: helm's loop thread owns both classes.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/boot_dhcp.hpp"
#include "helm/host_boot.hpp"

namespace ak::helm {

inline constexpr std::string_view boot_uki_path = "/hull.efi";
inline constexpr std::string_view boot_provisioning_path = "/provisioning";
inline constexpr std::size_t max_boot_request_line = 2048;
inline constexpr std::size_t max_boot_request_head = max_boot_request_line + 2 + 8192;

struct HttpBootConfig {
    MacAddress client_mac{};                 // the host port's MAC
    Ipv4Address server_ip{10, 255, 255, 1};  // the representor's end of the /30
    Ipv4Address client_ip{10, 255, 255, 2};  // the host port's end
    Ipv4Address subnet_mask{255, 255, 255, 252};
    std::uint16_t http_port{80};
    std::uint32_t lease_seconds{3600};
};

enum class BootHttpMethod : std::uint8_t {
    get,
    head,
    other,
};

struct BootHttpRequest {
    BootHttpMethod method{BootHttpMethod::other};
    std::string path;
    bool keep_alive{true};      // HTTP/1.1 without "Connection: close"
    std::size_t head_bytes{0};  // up to and including the blank line
};

enum class BootHttpError : std::uint8_t {
    incomplete,  // no blank line yet: read more
    too_large,
    bad_request_line,
    bad_header,
    has_body,  // a non-zero Content-Length, or any Transfer-Encoding
};

[[nodiscard]] auto to_string(BootHttpError e) noexcept -> const char*;

[[nodiscard]] auto parse_boot_http_request(std::span<const std::byte> bytes)
    -> std::expected<BootHttpRequest, BootHttpError>;

struct BootHttpResponse {
    std::string head;
    // The object served, shared so a reply in flight survives a re-arm.
    std::shared_ptr<const std::vector<std::byte>> body;
    bool close{false};
};

struct HttpBootStats {
    std::uint64_t offers{0};
    std::uint64_t acks{0};
    std::uint64_t naks{0};
    std::uint64_t dhcp_ignored{0};  // another MAC, not an HTTP Boot client, or malformed
    std::uint64_t uki_served{0};
    std::uint64_t provisioning_served{0};
    std::uint64_t http_refused{0};  // 4xx
};

class HttpBootServer {
public:
    explicit HttpBootServer(HttpBootConfig config) noexcept : _config{config} {}

    // Starts serving these objects (copied). A later arm() replaces them.
    auto arm(std::span<const std::byte> uki, std::span<const std::byte> provisioning) -> void;
    // hull is up: answer nothing until armed again, and drop the objects.
    auto stop() -> void;
    [[nodiscard]] auto serving() const noexcept -> bool { return _serving; }

    // A datagram to the DHCP server port; the reply to broadcast, if any.
    auto on_dhcp(std::span<const std::byte> payload) -> std::optional<std::vector<std::byte>>;
    // One parsed request (or the parse error); nullopt while not serving.
    auto on_http(const std::expected<BootHttpRequest, BootHttpError>& request)
        -> std::optional<BootHttpResponse>;

    [[nodiscard]] auto boot_url() const -> std::string;
    [[nodiscard]] auto config() const noexcept -> const HttpBootConfig& { return _config; }
    [[nodiscard]] auto stats() const noexcept -> const HttpBootStats& { return _stats; }

private:
    HttpBootConfig _config;
    bool _serving{false};
    std::shared_ptr<const std::vector<std::byte>> _uki;
    std::shared_ptr<const std::vector<std::byte>> _provisioning;
    HttpBootStats _stats;
};

// The HostBooter's writer on a bluefield2: arms `server` instead of writing
// a boot disk. `server` must outlive the returned function.
[[nodiscard]] auto http_boot_writer(HttpBootServer& server) -> BootDiskWriter;

inline constexpr std::size_t max_boot_connections = 4;
inline constexpr std::chrono::milliseconds max_boot_idle{std::chrono::seconds{30}};

struct HttpBootSocketsConfig {
    std::string interface;  // the representor; empty: not bound to one (tests)
    std::uint16_t dhcp_port{dhcp_server_port};
    Ipv4Address reply_address{255, 255, 255, 255};
    std::uint16_t reply_port{dhcp_client_port};
    // The TCP listener's address; nullopt: the server's server_ip. Port 0
    // in the server's config picks a free one (http_port() says which).
    std::optional<Ipv4Address> http_address;
    // Give the interface the server's end of the /30 (server_ip and
    // subnet_mask) and bring it up before binding: the representor is
    // helm's alone, so helm configures it (ak-helm sets this; tests on
    // loopback do not). Needs CAP_NET_ADMIN.
    bool assign_address{false};
};

class HttpBootSockets {
public:
    // Binds both sockets. An errno on failure.
    [[nodiscard]] static auto open(HttpBootSocketsConfig config, HttpBootServer& server)
        -> std::expected<std::unique_ptr<HttpBootSockets>, int>;

    HttpBootSockets(const HttpBootSockets&) = delete;
    auto operator=(const HttpBootSockets&) -> HttpBootSockets& = delete;
    HttpBootSockets(HttpBootSockets&&) = delete;
    auto operator=(HttpBootSockets&&) -> HttpBootSockets& = delete;
    ~HttpBootSockets();

    // Waits up to `timeout` for traffic and handles what arrived. Closes
    // every connection once the server stops serving.
    auto poll_once(std::chrono::milliseconds timeout) -> void;

    [[nodiscard]] auto dhcp_port() const noexcept -> std::uint16_t { return _dhcp_port; }
    [[nodiscard]] auto http_port() const noexcept -> std::uint16_t { return _http_port; }
    [[nodiscard]] auto connections() const noexcept -> std::size_t { return _conns.size(); }

private:
    struct Connection {
        int fd{-1};
        std::vector<std::byte> in;
        std::string out_head;
        std::shared_ptr<const std::vector<std::byte>> out_body;
        std::size_t out_sent{0};
        bool close_after{false};
        std::chrono::steady_clock::time_point last;
    };

    HttpBootSockets(HttpBootSocketsConfig config, HttpBootServer& server) noexcept;

    auto handle_dhcp() -> void;
    auto accept_all() -> void;
    // False when the connection is finished and must be closed.
    auto service(Connection& c, short revents) -> bool;
    auto close_all() -> void;

    HttpBootSocketsConfig _config;
    HttpBootServer* _server;
    int _udp{-1};
    int _tcp{-1};
    std::uint16_t _dhcp_port{0};
    std::uint16_t _http_port{0};
    std::vector<Connection> _conns;
};

// A server and its sockets on one thread (see above). step() is the only
// call that touches them; writer() and hull_up() may come from any thread.
class HttpBootRunner {
public:
    explicit HttpBootRunner(HttpBootConfig config) : _server{config} {}

    // Binds the sockets. An errno on failure.
    [[nodiscard]] auto open(HttpBootSocketsConfig config) -> std::expected<void, int>;

    // The HostBooter's writer: checks and encodes as http_boot_writer
    // does, then asks the runner thread to arm the server.
    [[nodiscard]] auto writer() -> BootDiskWriter;
    // A slot from hull this boot: asks the runner thread to stop serving
    // (Requirement 4.3). An arm asked for after it still applies.
    auto hull_up() -> void;

    // On the runner thread: applies what was asked (a stop, then an arm),
    // then polls the sockets once for up to `timeout`.
    auto step(std::chrono::milliseconds timeout) -> void;

    // On the runner thread only (and in tests).
    [[nodiscard]] auto server() const noexcept -> const HttpBootServer& { return _server; }
    [[nodiscard]] auto sockets() const noexcept -> const HttpBootSockets* { return _sockets.get(); }

private:
    struct Arm {
        std::vector<std::byte> uki;
        std::vector<std::byte> provisioning;
    };

    HttpBootServer _server;
    std::unique_ptr<HttpBootSockets> _sockets;
    std::mutex _lock;
    std::optional<Arm> _arm;  // guarded by _lock
    bool _stop{false};        // guarded by _lock
};

}  // namespace ak::helm
