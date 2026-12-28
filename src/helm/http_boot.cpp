// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/http_boot.hpp"

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <utility>

#include "proto/provisioning.hpp"

namespace ak::helm {

auto to_string(BootHttpError e) noexcept -> const char* {
    switch (e) {
        case BootHttpError::incomplete:
            return "incomplete";
        case BootHttpError::too_large:
            return "too large";
        case BootHttpError::bad_request_line:
            return "bad request line";
        case BootHttpError::bad_header:
            return "bad header";
        case BootHttpError::has_body:
            return "request has a body";
    }
    return "unknown";
}

namespace {

auto lower(char c) noexcept -> char {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

auto iequals(std::string_view a, std::string_view b) noexcept -> bool {
    return a.size() == b.size() &&
           std::ranges::equal(a, b, [](char x, char y) { return lower(x) == lower(y); });
}

auto is_tchar(char c) noexcept -> bool {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
        return true;
    }
    return std::string_view{"!#$%&'*+-.^_`|~"}.find(c) != std::string_view::npos;
}

auto is_ctl(char c) noexcept -> bool {
    const auto u = static_cast<unsigned char>(c);
    return (u < 0x20 && c != '\t') || u == 0x7f;
}

auto trim(std::string_view v) noexcept -> std::string_view {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
        v.remove_prefix(1);
    }
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) {
        v.remove_suffix(1);
    }
    return v;
}

auto ip_string(const Ipv4Address& a) -> std::string {
    return std::format("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
}

auto status_head(unsigned code, std::string_view reason, bool close, std::string_view extra = {})
    -> std::string {
    return std::format("HTTP/1.1 {} {}\r\nContent-Length: 0\r\n{}{}\r\n", code, reason, extra,
                       close ? "Connection: close\r\n" : "");
}

auto refusal(std::string head, bool close) -> BootHttpResponse {
    BootHttpResponse r;
    r.head = std::move(head);
    r.close = close;
    return r;
}

}  // namespace

auto parse_boot_http_request(std::span<const std::byte> bytes)
    -> std::expected<BootHttpRequest, BootHttpError> {
    const std::string_view text{reinterpret_cast<const char*>(bytes.data()),
                                std::min(bytes.size(), max_boot_request_head)};
    const auto end = text.find("\r\n\r\n");
    if (end == std::string_view::npos) {
        if (bytes.size() >= max_boot_request_head) {
            return std::unexpected(BootHttpError::too_large);
        }
        // A request line that is already too long need not wait for more.
        const auto eol = text.find("\r\n");
        if ((eol == std::string_view::npos ? text.size() : eol) > max_boot_request_line) {
            return std::unexpected(BootHttpError::too_large);
        }
        return std::unexpected(BootHttpError::incomplete);
    }
    const auto head = text.substr(0, end + 2);
    for (std::size_t i = 0; i < head.size(); ++i) {
        if ((head[i] == '\n' && (i == 0 || head[i - 1] != '\r')) ||
            (head[i] == '\r' && (i + 1 >= head.size() || head[i + 1] != '\n'))) {
            return std::unexpected(BootHttpError::bad_header);
        }
    }
    auto lines = head;
    const auto eol = lines.find("\r\n");
    const auto line = lines.substr(0, eol);
    lines.remove_prefix(eol + 2);
    if (line.size() > max_boot_request_line) {
        return std::unexpected(BootHttpError::too_large);
    }

    BootHttpRequest req;
    req.head_bytes = end + 4;
    const auto sp1 = line.find(' ');
    const auto sp2 = sp1 == std::string_view::npos ? sp1 : line.find(' ', sp1 + 1);
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos ||
        line.find(' ', sp2 + 1) != std::string_view::npos) {
        return std::unexpected(BootHttpError::bad_request_line);
    }
    const auto method = line.substr(0, sp1);
    const auto target = line.substr(sp1 + 1, sp2 - sp1 - 1);
    const auto version = line.substr(sp2 + 1);
    if (method.empty() || !std::ranges::all_of(method, is_tchar) || target.empty() ||
        target.front() != '/' ||
        std::ranges::any_of(target, [](char c) { return is_ctl(c) || c == '\t'; })) {
        return std::unexpected(BootHttpError::bad_request_line);
    }
    if (version == "HTTP/1.1") {
        req.keep_alive = true;
    } else if (version == "HTTP/1.0") {
        req.keep_alive = false;
    } else {
        return std::unexpected(BootHttpError::bad_request_line);
    }
    req.method = method == "GET"    ? BootHttpMethod::get
                 : method == "HEAD" ? BootHttpMethod::head
                                    : BootHttpMethod::other;
    req.path = std::string{target};

    while (!lines.empty()) {
        const auto e = lines.find("\r\n");
        const auto field = lines.substr(0, e);
        lines.remove_prefix(e + 2);
        if (field.empty()) {
            break;
        }
        if (field.front() == ' ' || field.front() == '\t') {
            return std::unexpected(BootHttpError::bad_header);
        }
        const auto colon = field.find(':');
        if (colon == 0 || colon == std::string_view::npos ||
            !std::ranges::all_of(field.substr(0, colon), is_tchar)) {
            return std::unexpected(BootHttpError::bad_header);
        }
        const auto name = field.substr(0, colon);
        const auto value = trim(field.substr(colon + 1));
        if (std::ranges::any_of(value, is_ctl)) {
            return std::unexpected(BootHttpError::bad_header);
        }
        if (iequals(name, "transfer-encoding")) {
            return std::unexpected(BootHttpError::has_body);
        }
        if (iequals(name, "content-length")) {
            if (value.empty() || !std::ranges::all_of(value, [](char c) { return c == '0'; })) {
                return std::unexpected(BootHttpError::has_body);
            }
        } else if (iequals(name, "connection")) {
            if (iequals(value, "close")) {
                req.keep_alive = false;
            } else if (iequals(value, "keep-alive")) {
                req.keep_alive = true;
            }
        }
    }
    return req;
}

// ---- HttpBootServer ----------------------------------------------------------

auto HttpBootServer::arm(std::span<const std::byte> uki, std::span<const std::byte> provisioning)
    -> void {
    _uki = std::make_shared<const std::vector<std::byte>>(uki.begin(), uki.end());
    _provisioning =
        std::make_shared<const std::vector<std::byte>>(provisioning.begin(), provisioning.end());
    _serving = true;
}

auto HttpBootServer::stop() -> void {
    _serving = false;
    _uki.reset();
    _provisioning.reset();
}

auto HttpBootServer::boot_url() const -> std::string {
    const auto host = ip_string(_config.server_ip);
    if (_config.http_port == 80) {
        return std::format("http://{}{}", host, boot_uki_path);
    }
    return std::format("http://{}:{}{}", host, _config.http_port, boot_uki_path);
}

auto HttpBootServer::on_dhcp(std::span<const std::byte> payload)
    -> std::optional<std::vector<std::byte>> {
    if (!_serving) {
        return std::nullopt;
    }
    const auto req = parse_boot_request(payload);
    // Only the host port, and only its HTTP Boot client: a PXE client, or
    // anything else on the link, gets no answer at all.
    if (!req || req->chaddr != _config.client_mac || !req->vendor_class ||
        !req->vendor_class->starts_with(http_client_class)) {
        ++_stats.dhcp_ignored;
        return std::nullopt;
    }
    BootDhcpReply reply{.type = DhcpType::offer,
                        .yiaddr = _config.client_ip,
                        .server = _config.server_ip,
                        .subnet_mask = _config.subnet_mask,
                        .lease_seconds = _config.lease_seconds,
                        .boot_url = boot_url()};
    switch (req->type) {
        case DhcpType::discover:
            ++_stats.offers;
            return build_boot_reply(*req, reply);
        case DhcpType::request: {
            // SELECTING names this server and the offered address;
            // INIT-REBOOT names the address only; RENEWING carries it in
            // ciaddr.
            const bool ours = !req->server_id || *req->server_id == _config.server_ip;
            const auto asked = req->requested_ip.value_or(req->ciaddr);
            if (!ours) {
                ++_stats.dhcp_ignored;  // the client chose another server
                return std::nullopt;
            }
            if (asked != _config.client_ip) {
                ++_stats.naks;
                reply.type = DhcpType::nak;
                reply.yiaddr = {};
                return build_boot_reply(*req, reply);
            }
            ++_stats.acks;
            reply.type = DhcpType::ack;
            return build_boot_reply(*req, reply);
        }
        default:
            ++_stats.dhcp_ignored;  // decline, release, inform: nothing to say
            return std::nullopt;
    }
}

auto HttpBootServer::on_http(const std::expected<BootHttpRequest, BootHttpError>& request)
    -> std::optional<BootHttpResponse> {
    if (!_serving) {
        return std::nullopt;
    }
    if (!request) {
        ++_stats.http_refused;
        if (request.error() == BootHttpError::too_large) {
            return refusal(status_head(431, "Request Header Fields Too Large", true), true);
        }
        return refusal(status_head(400, "Bad Request", true), true);
    }
    const bool close = !request->keep_alive;
    if (request->method == BootHttpMethod::other) {
        ++_stats.http_refused;
        return refusal(status_head(405, "Method Not Allowed", close, "Allow: GET, HEAD\r\n"),
                       close);
    }
    std::shared_ptr<const std::vector<std::byte>> object;
    std::string_view type;
    if (request->path == boot_uki_path) {
        object = _uki;
        type = "application/efi";
        ++_stats.uki_served;
    } else if (request->path == boot_provisioning_path) {
        object = _provisioning;
        type = "application/octet-stream";
        ++_stats.provisioning_served;
    } else {
        ++_stats.http_refused;
        return refusal(status_head(404, "Not Found", close), close);
    }
    BootHttpResponse r;
    r.head = std::format("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}\r\n",
                         type, object->size(), close ? "Connection: close\r\n" : "");
    if (request->method == BootHttpMethod::get) {
        r.body = std::move(object);
    }
    r.close = close;
    return r;
}

auto http_boot_writer(HttpBootServer& server) -> BootDiskWriter {
    return [&server](std::span<const std::byte> uki, const proto::Provisioning& provisioning,
                     std::span<const std::byte> profile) -> std::expected<void, BootDiskError> {
        if (uki.empty()) {
            return std::unexpected(BootDiskError::empty_uki);
        }
        // The provision answer carries one 64-byte frame; the profile
        // needs host-model-profiles task 7's chunks.
        if (!profile.empty() || provisioning.profile_sha256) {
            return std::unexpected(BootDiskError::no_profile_carrier);
        }
        const auto frame = proto::encode_provisioning(provisioning);
        if (!frame) {
            return std::unexpected(BootDiskError::bad_provisioning);
        }
        server.arm(uki, *frame);
        return {};
    };
}

// ---- HttpBootSockets ---------------------------------------------------------

namespace {

auto to_sockaddr(const Ipv4Address& a, std::uint16_t port) -> sockaddr_in {
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    std::memcpy(&sa.sin_addr, a.data(), a.size());
    return sa;
}

auto bound_port(int fd) -> std::uint16_t {
    sockaddr_in sa{};
    socklen_t len = sizeof(sa);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&sa), &len) != 0) {
        return 0;
    }
    return ntohs(sa.sin_port);
}

auto bind_device(int fd, const std::string& ifname) -> bool {
    return ifname.empty() || ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname.c_str(),
                                          static_cast<socklen_t>(ifname.size())) == 0;
}

}  // namespace

HttpBootSockets::HttpBootSockets(HttpBootSocketsConfig config, HttpBootServer& server) noexcept
    : _config{std::move(config)}, _server{&server} {}

HttpBootSockets::~HttpBootSockets() {
    close_all();
    if (_udp >= 0) {
        ::close(_udp);
    }
    if (_tcp >= 0) {
        ::close(_tcp);
    }
}

namespace {

// SIOCSIFADDR, SIOCSIFNETMASK and IFF_UP on `interface`: the representor
// takes the server's end of the link. 0 or an errno.
auto assign_link_address(const std::string& interface, Ipv4Address address, Ipv4Address mask)
    -> int {
    if (interface.empty() || interface.size() >= IFNAMSIZ) {
        return EINVAL;
    }
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return errno;
    }
    ifreq req{};
    std::memcpy(req.ifr_name, interface.data(), interface.size());
    const auto set = [&](unsigned long request, Ipv4Address a) {
        const auto sa = to_sockaddr(a, 0);
        std::memcpy(&req.ifr_addr, &sa, sizeof(sa));
        return ::ioctl(fd, request, &req) == 0;
    };
    int err = 0;
    if (!set(SIOCSIFADDR, address) || !set(SIOCSIFNETMASK, mask) ||
        ::ioctl(fd, SIOCGIFFLAGS, &req) != 0) {
        err = errno;
    } else if ((req.ifr_flags & IFF_UP) == 0) {
        req.ifr_flags = static_cast<short>(req.ifr_flags | IFF_UP);
        if (::ioctl(fd, SIOCSIFFLAGS, &req) != 0) {
            err = errno;
        }
    }
    ::close(fd);
    return err;
}

}  // namespace

auto HttpBootSockets::open(HttpBootSocketsConfig config, HttpBootServer& server)
    -> std::expected<std::unique_ptr<HttpBootSockets>, int> {
    std::unique_ptr<HttpBootSockets> s{new HttpBootSockets{std::move(config), server}};
    const int one = 1;
    if (s->_config.assign_address) {
        if (const int err = assign_link_address(s->_config.interface, server.config().server_ip,
                                                server.config().subnet_mask);
            err != 0) {
            return std::unexpected(err);
        }
    }

    s->_udp = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s->_udp < 0) {
        return std::unexpected(errno);
    }
    // The client has no address yet: requests arrive broadcast, so the
    // socket listens on the wildcard, held to the representor.
    const auto udp_addr = to_sockaddr(Ipv4Address{}, s->_config.dhcp_port);
    if (::setsockopt(s->_udp, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        ::setsockopt(s->_udp, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one)) != 0 ||
        !bind_device(s->_udp, s->_config.interface) ||
        ::bind(s->_udp, reinterpret_cast<const sockaddr*>(&udp_addr), sizeof(udp_addr)) != 0) {
        return std::unexpected(errno);
    }
    s->_dhcp_port = bound_port(s->_udp);

    s->_tcp = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s->_tcp < 0) {
        return std::unexpected(errno);
    }
    const auto tcp_addr = to_sockaddr(s->_config.http_address.value_or(server.config().server_ip),
                                      server.config().http_port);
    if (::setsockopt(s->_tcp, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        !bind_device(s->_tcp, s->_config.interface) ||
        ::bind(s->_tcp, reinterpret_cast<const sockaddr*>(&tcp_addr), sizeof(tcp_addr)) != 0 ||
        ::listen(s->_tcp, static_cast<int>(max_boot_connections)) != 0) {
        return std::unexpected(errno);
    }
    s->_http_port = bound_port(s->_tcp);
    return s;
}

auto HttpBootSockets::close_all() -> void {
    for (auto& c : _conns) {
        ::close(c.fd);
    }
    _conns.clear();
}

auto HttpBootSockets::handle_dhcp() -> void {
    std::array<std::byte, 2048> buf{};
    for (;;) {
        const ssize_t n = ::recv(_udp, buf.data(), buf.size(), 0);
        if (n < 0) {
            return;  // EAGAIN, or an error that the next poll reports again
        }
        auto reply = _server->on_dhcp(std::span{buf}.first(static_cast<std::size_t>(n)));
        if (!reply) {
            continue;
        }
        const auto to = to_sockaddr(_config.reply_address, _config.reply_port);
        (void)::sendto(_udp, reply->data(), reply->size(), 0,
                       reinterpret_cast<const sockaddr*>(&to), sizeof(to));
    }
}

auto HttpBootSockets::accept_all() -> void {
    for (;;) {
        const int fd = ::accept4(_tcp, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            return;
        }
        if (!_server->serving() || _conns.size() >= max_boot_connections) {
            ::close(fd);
            continue;
        }
        Connection c;
        c.fd = fd;
        c.last = std::chrono::steady_clock::now();
        _conns.push_back(std::move(c));
    }
}

auto HttpBootSockets::service(Connection& c, short revents) -> bool {
    if ((revents & (POLLERR | POLLNVAL)) != 0) {
        return false;
    }
    const auto now = std::chrono::steady_clock::now();
    if ((revents & POLLIN) != 0 && c.out_head.empty() && !c.out_body) {
        std::array<std::byte, 4096> buf{};
        const ssize_t n = ::recv(c.fd, buf.data(), buf.size(), 0);
        if (n == 0) {
            return false;
        }
        if (n > 0) {
            c.in.insert(c.in.end(), buf.begin(), buf.begin() + n);
            c.last = now;
        } else if (errno != EAGAIN && errno != EINTR) {
            return false;
        }
    } else if ((revents & POLLHUP) != 0 && c.out_head.empty() && !c.out_body) {
        return false;
    }
    // One request at a time: parse the next once the last reply is out,
    // and keep going while pipelined requests are already buffered.
    for (;;) {
        if (c.out_head.empty() && !c.out_body) {
            if (c.in.empty()) {
                break;
            }
            const auto req = parse_boot_http_request(c.in);
            if (!req && req.error() == BootHttpError::incomplete) {
                break;
            }
            auto resp = _server->on_http(req);
            if (!resp) {
                return false;
            }
            c.in.erase(c.in.begin(), c.in.begin() + static_cast<std::ptrdiff_t>(
                                                        req ? req->head_bytes : c.in.size()));
            c.out_head = std::move(resp->head);
            c.out_body = std::move(resp->body);
            c.out_sent = 0;
            c.close_after = resp->close;
        }
        const auto body_size = c.out_body ? c.out_body->size() : 0;
        const std::byte* data = nullptr;
        std::size_t left = 0;
        if (c.out_sent < c.out_head.size()) {
            data = reinterpret_cast<const std::byte*>(c.out_head.data()) + c.out_sent;
            left = c.out_head.size() - c.out_sent;
        } else if (c.out_sent < c.out_head.size() + body_size) {
            const auto off = c.out_sent - c.out_head.size();
            data = c.out_body->data() + off;
            left = body_size - off;
        } else {
            c.out_head.clear();
            c.out_body.reset();
            if (c.close_after) {
                return false;
            }
            continue;
        }
        const ssize_t n = ::send(c.fd, data, left, MSG_NOSIGNAL);
        if (n > 0) {
            c.out_sent += static_cast<std::size_t>(n);
            c.last = now;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            break;
        }
        return false;
    }
    return now - c.last < max_boot_idle;
}

auto HttpBootSockets::poll_once(std::chrono::milliseconds timeout) -> void {
    if (!_server->serving()) {
        close_all();
    }
    std::vector<pollfd> fds;
    fds.push_back({.fd = _udp, .events = POLLIN, .revents = 0});
    fds.push_back({.fd = _tcp, .events = POLLIN, .revents = 0});
    for (const auto& c : _conns) {
        const bool writing = !c.out_head.empty() || c.out_body;
        fds.push_back(
            {.fd = c.fd, .events = static_cast<short>(writing ? POLLOUT : POLLIN), .revents = 0});
    }
    const int n = ::poll(fds.data(), fds.size(), static_cast<int>(timeout.count()));
    if (n < 0) {
        return;
    }
    if ((fds[0].revents & POLLIN) != 0) {
        handle_dhcp();
    }
    // Connections first (their pollfds match _conns before any accept).
    std::vector<Connection> keep;
    keep.reserve(_conns.size());
    for (std::size_t i = 0; i < _conns.size(); ++i) {
        auto& c = _conns[i];
        if (_server->serving() && service(c, fds[i + 2].revents)) {
            keep.push_back(std::move(c));
        } else {
            ::close(c.fd);
        }
    }
    _conns = std::move(keep);
    if ((fds[1].revents & POLLIN) != 0) {
        accept_all();
    }
}

auto HttpBootRunner::open(HttpBootSocketsConfig config) -> std::expected<void, int> {
    auto s = HttpBootSockets::open(std::move(config), _server);
    if (!s) {
        return std::unexpected(s.error());
    }
    _sockets = std::move(*s);
    return {};
}

auto HttpBootRunner::writer() -> BootDiskWriter {
    return [this](std::span<const std::byte> uki, const proto::Provisioning& provisioning,
                  std::span<const std::byte> profile) -> std::expected<void, BootDiskError> {
        if (uki.empty()) {
            return std::unexpected(BootDiskError::empty_uki);
        }
        // As http_boot_writer: no profile until task 7.
        if (!profile.empty() || provisioning.profile_sha256) {
            return std::unexpected(BootDiskError::no_profile_carrier);
        }
        auto frame = proto::encode_provisioning(provisioning);
        if (!frame) {
            return std::unexpected(BootDiskError::bad_provisioning);
        }
        const std::scoped_lock hold{_lock};
        _arm = Arm{.uki = {uki.begin(), uki.end()}, .provisioning = std::move(*frame)};
        return {};
    };
}

auto HttpBootRunner::hull_up() -> void {
    const std::scoped_lock hold{_lock};
    _stop = true;
}

auto HttpBootRunner::step(std::chrono::milliseconds timeout) -> void {
    std::optional<Arm> arm;
    bool stop = false;
    {
        const std::scoped_lock hold{_lock};
        arm = std::exchange(_arm, std::nullopt);
        stop = std::exchange(_stop, false);
    }
    if (stop && _server.serving()) {
        _server.stop();
    }
    if (arm) {
        _server.arm(arm->uki, arm->provisioning);
    }
    if (_sockets) {
        _sockets->poll_once(timeout);
    }
}

}  // namespace ak::helm
