// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#include "helm/host_power.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <string>
#include <utility>

#include "common/wire.hpp"
#include "helm/scoped_key.hpp"

namespace ak::helm {

using Clock = std::chrono::steady_clock;

auto to_string(HostPowerState s) noexcept -> const char* {
    switch (s) {
        case HostPowerState::off:
            return "off";
        case HostPowerState::on:
            return "on";
        case HostPowerState::powering_on:
            return "powering on";
        case HostPowerState::powering_off:
            return "powering off";
        case HostPowerState::paused:
            return "paused";
    }
    return "unknown";
}

auto to_string(PowerError e) noexcept -> const char* {
    switch (e) {
        case PowerError::bad_config:
            return "bad configuration";
        case PowerError::unreachable:
            return "BMC unreachable";
        case PowerError::tls:
            return "TLS failure";
        case PowerError::timed_out:
            return "timed out";
        case PowerError::denied:
            return "denied";
        case PowerError::no_system:
            return "no system";
        case PowerError::refused:
            return "refused";
        case PowerError::bmc_error:
            return "BMC error";
        case PowerError::bad_response:
            return "bad response";
        case PowerError::no_http_boot:
            return "no UEFI HTTP boot";
        case PowerError::tool_failed:
            return "tool failed";
        case PowerError::no_boot_option:
            return "no such boot option";
    }
    return "unknown";
}

auto to_string(CredentialError e) noexcept -> const char* {
    switch (e) {
        case CredentialError::truncated:
            return "truncated";
        case CredentialError::bad_version:
            return "bad version";
        case CredentialError::too_long:
            return "too long";
        case CredentialError::bad_text:
            return "bad text";
        case CredentialError::trailing:
            return "trailing bytes";
        case CredentialError::store:
            return "sealed store failed";
        case CredentialError::file:
            return "credentials file unreadable";
    }
    return "unknown";
}

namespace {

auto is_on(HostPowerState s) noexcept -> bool {
    return s == HostPowerState::on || s == HostPowerState::powering_on ||
           s == HostPowerState::paused;
}

auto is_off(HostPowerState s) noexcept -> bool {
    return s == HostPowerState::off || s == HostPowerState::powering_off;
}

auto to_host(RedfishPowerState s) noexcept -> HostPowerState {
    switch (s) {
        case RedfishPowerState::off:
            return HostPowerState::off;
        case RedfishPowerState::on:
            return HostPowerState::on;
        case RedfishPowerState::powering_on:
            return HostPowerState::powering_on;
        case RedfishPowerState::powering_off:
            return HostPowerState::powering_off;
        case RedfishPowerState::paused:
            return HostPowerState::paused;
    }
    return HostPowerState::off;
}

auto has_ctl(std::string_view s) noexcept -> bool {
    return std::ranges::any_of(s, [](char c) {
        const auto u = static_cast<unsigned char>(c);
        return u < 0x20 || u == 0x7f;
    });
}

auto remaining(Clock::time_point deadline) noexcept -> int {
    const auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return left <= 0 ? 0 : static_cast<int>(std::min<long long>(left, 60'000));
}

// Waits for `events` on `fd`; false at the deadline or on a poll error.
auto wait_fd(int fd, short events, Clock::time_point deadline) noexcept -> bool {
    for (;;) {
        const int ms = remaining(deadline);
        if (ms == 0) {
            return false;
        }
        pollfd p{.fd = fd, .events = events, .revents = 0};
        const int n = ::poll(&p, 1, ms);
        if (n > 0) {
            return true;
        }
        if (n < 0 && errno != EINTR) {
            return false;
        }
    }
}

}  // namespace

// ---- BmcBackplane ------------------------------------------------------------

auto BmcBackplane::set_slot_power(SlotNumber /*slot*/, bool /*on*/) -> bool {
    return false;
}

auto BmcBackplane::link_ready(SlotNumber /*slot*/) -> bool {
    return false;
}

auto BmcBackplane::set_host_power(bool on) -> bool {
    if (!on && _hold == HostHold::park) {
        _last_error.reset();
        return true;
    }
    auto r = on ? _power->power_on() : _power->power_off();
    if (!r) {
        _last_error = r.error();
        return false;
    }
    _last_error.reset();
    return true;
}

// ---- credentials -------------------------------------------------------------

auto wipe_string(std::string& s) noexcept -> void {
    s.resize(s.capacity());
    secure_zero(std::as_writable_bytes(std::span{s.data(), s.size()}));
    s.clear();
}

// Copies on purpose (see the header): moving would leave the source's
// short-string bytes in place, unwiped.
// NOLINTBEGIN(performance-move-constructor-init)
BmcCredentials::BmcCredentials(BmcCredentials&& other) noexcept
    : username{other.username}, password{other.password} {
    other.username.clear();
    wipe_string(other.password);
}
// NOLINTEND(performance-move-constructor-init)

auto BmcCredentials::operator=(BmcCredentials&& other) noexcept -> BmcCredentials& {
    if (this != &other) {
        wipe_string(password);
        username = other.username;
        password = other.password;
        other.username.clear();
        wipe_string(other.password);
    }
    return *this;
}

namespace {

auto credentials_ok(std::string_view user, std::string_view pass) noexcept
    -> std::expected<void, CredentialError> {
    if (user.size() > max_bmc_username || pass.size() > max_bmc_password) {
        return std::unexpected(CredentialError::too_long);
    }
    if (user.empty() || has_ctl(user) || has_ctl(pass) ||
        user.find(':') != std::string_view::npos) {
        return std::unexpected(CredentialError::bad_text);
    }
    return {};
}

}  // namespace

auto encode_bmc_credentials(const BmcCredentials& c)
    -> std::expected<std::vector<std::byte>, CredentialError> {
    if (auto ok = credentials_ok(c.username, c.password); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::byte> out;
    out.reserve(4 + c.username.size() + c.password.size());
    wire::Writer w{out};
    w.u8(bmc_credentials_version);
    w.u8(static_cast<std::uint8_t>(c.username.size()));
    w.bytes(std::as_bytes(std::span{c.username}));
    w.be16(static_cast<std::uint16_t>(c.password.size()));
    w.bytes(std::as_bytes(std::span{c.password}));
    return out;
}

auto decode_bmc_credentials(std::span<const std::byte> bytes)
    -> std::expected<BmcCredentials, CredentialError> {
    wire::Reader r{bytes};
    const auto version = r.u8();
    if (!version) {
        return std::unexpected(CredentialError::truncated);
    }
    if (*version != bmc_credentials_version) {
        return std::unexpected(CredentialError::bad_version);
    }
    const auto user_len = r.u8();
    if (!user_len) {
        return std::unexpected(CredentialError::truncated);
    }
    if (*user_len > max_bmc_username) {
        return std::unexpected(CredentialError::too_long);
    }
    const auto user = r.bytes(*user_len);
    if (!user) {
        return std::unexpected(CredentialError::truncated);
    }
    const auto pass_len = r.be16();
    if (!pass_len) {
        return std::unexpected(CredentialError::truncated);
    }
    if (*pass_len > max_bmc_password) {
        return std::unexpected(CredentialError::too_long);
    }
    const auto pass = r.bytes(*pass_len);
    if (!pass) {
        return std::unexpected(CredentialError::truncated);
    }
    if (r.remaining() != 0) {
        return std::unexpected(CredentialError::trailing);
    }
    BmcCredentials c{std::string{reinterpret_cast<const char*>(user->data()), user->size()},
                     std::string{reinterpret_cast<const char*>(pass->data()), pass->size()}};
    if (auto ok = credentials_ok(c.username, c.password); !ok) {
        return std::unexpected(ok.error());
    }
    return c;
}

auto seal_bmc_credentials(SealedStore& store, const BmcCredentials& c)
    -> std::expected<void, CredentialError> {
    auto bytes = encode_bmc_credentials(c);
    if (!bytes) {
        return std::unexpected(bytes.error());
    }
    auto put = store.put(bmc_credentials_object, *bytes);
    secure_zero(*bytes);
    if (!put) {
        return std::unexpected(CredentialError::store);
    }
    return {};
}

auto load_bmc_credentials(SealedStore& store)
    -> std::expected<std::optional<BmcCredentials>, CredentialError> {
    auto bytes = store.get(bmc_credentials_object);
    if (!bytes) {
        return std::unexpected(CredentialError::store);
    }
    if (!*bytes) {
        return std::optional<BmcCredentials>{};
    }
    auto c = decode_bmc_credentials(**bytes);
    secure_zero(**bytes);
    if (!c) {
        return std::unexpected(c.error());
    }
    return std::optional<BmcCredentials>{std::move(*c)};
}

auto parse_bmc_credentials_file(std::string_view text)
    -> std::expected<BmcCredentials, CredentialError> {
    const auto nl = text.find('\n');
    if (nl == std::string_view::npos) {
        return std::unexpected(CredentialError::truncated);
    }
    const auto user = text.substr(0, nl);
    auto pass = text.substr(nl + 1);
    if (pass.ends_with('\n')) {
        pass.remove_suffix(1);
    }
    if (pass.find('\n') != std::string_view::npos) {
        return std::unexpected(CredentialError::trailing);
    }
    if (pass.empty()) {
        return std::unexpected(CredentialError::truncated);  // no password line
    }
    if (auto ok = credentials_ok(user, pass); !ok) {
        return std::unexpected(ok.error());
    }
    return BmcCredentials{std::string{user}, std::string{pass}};
}

auto import_bmc_credentials(SealedStore& store, const std::filesystem::path& path)
    -> std::expected<bool, CredentialError> {
    const int fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) {
            return false;
        }
        return std::unexpected(CredentialError::file);
    }
    // Small and read whole; a longer file cannot hold valid credentials.
    constexpr std::size_t limit = max_bmc_username + max_bmc_password + 4;
    std::string text(limit + 1, '\0');
    std::size_t got = 0;
    while (got < text.size()) {
        const auto n = ::read(fd, text.data() + got, text.size() - got);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        got += static_cast<std::size_t>(n);
    }
    const auto parsed = got > limit
                            ? std::expected<BmcCredentials, CredentialError>{std::unexpected(
                                  CredentialError::too_long)}
                            : parse_bmc_credentials_file({text.data(), got});
    wipe_string(text);
    if (!parsed) {
        (void)::close(fd);
        return std::unexpected(parsed.error());
    }
    if (auto sealed = seal_bmc_credentials(store, *parsed); !sealed) {
        (void)::close(fd);
        return std::unexpected(sealed.error());
    }
    // Overwrite before unlinking: a file system without discard keeps the
    // blocks until they are reused.
    std::vector<char> zeros(got, '\0');
    bool zeroed = ::lseek(fd, 0, SEEK_SET) == 0;
    std::size_t put = 0;
    while (zeroed && put < zeros.size()) {
        const auto n = ::write(fd, zeros.data() + put, zeros.size() - put);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            zeroed = false;
            break;
        }
        put += static_cast<std::size_t>(n);
    }
    zeroed = zeroed && ::fsync(fd) == 0;
    (void)::close(fd);
    if (::unlink(path.c_str()) != 0 || !zeroed) {
        return std::unexpected(CredentialError::file);
    }
    return true;
}

// ---- endpoint helpers --------------------------------------------------------

auto parse_certificate_pin(std::string_view text) -> std::optional<CertificatePin> {
    if (!text.starts_with("sha256:")) {
        return std::nullopt;
    }
    text.remove_prefix(7);
    CertificatePin pin{};
    std::size_t n = 0;
    int high = -1;
    for (const char c : text) {
        if (c == ':') {
            if (high >= 0) {
                return std::nullopt;  // a colon inside a byte
            }
            continue;
        }
        int v = -1;
        if (c >= '0' && c <= '9') {
            v = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            v = c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            v = c - 'A' + 10;
        }
        if (v < 0) {
            return std::nullopt;
        }
        if (high < 0) {
            high = v;
            continue;
        }
        if (n >= pin.size()) {
            return std::nullopt;
        }
        pin[n++] = static_cast<std::byte>((high << 4) | v);
        high = -1;
    }
    if (n != pin.size() || high >= 0) {
        return std::nullopt;
    }
    return pin;
}

auto host_header(const BmcEndpoint& e) -> std::string {
    std::string out = e.host.find(':') != std::string::npos ? "[" + e.host + "]" : e.host;
    if (e.port != 443) {
        out += ":" + std::to_string(e.port);
    }
    return out;
}

// ---- TlsTransport ------------------------------------------------------------

struct TlsTransport::Context {
    SSL_CTX* ctx{nullptr};
    Context() = default;
    Context(const Context&) = delete;
    auto operator=(const Context&) -> Context& = delete;
    Context(Context&&) = delete;
    auto operator=(Context&&) -> Context& = delete;
    ~Context() { SSL_CTX_free(ctx); }
};

TlsTransport::TlsTransport(BmcEndpoint endpoint, std::unique_ptr<Context> ctx) noexcept
    : _endpoint{std::move(endpoint)}, _ctx{std::move(ctx)} {}

TlsTransport::~TlsTransport() = default;

auto TlsTransport::create(BmcEndpoint endpoint)
    -> std::expected<std::unique_ptr<TlsTransport>, PowerError> {
    if (endpoint.host.empty() || has_ctl(endpoint.host) || endpoint.port == 0 ||
        (endpoint.ca_file.empty() && !endpoint.pin)) {
        return std::unexpected(PowerError::bad_config);
    }
    auto ctx = std::make_unique<Context>();
    ctx->ctx = SSL_CTX_new(TLS_client_method());
    if (ctx->ctx == nullptr || SSL_CTX_set_min_proto_version(ctx->ctx, TLS1_2_VERSION) != 1) {
        return std::unexpected(PowerError::bad_config);
    }
    // Many BMCs close without close_notify. Every reply is framed (length,
    // chunks, or JSON that must parse whole), so a cut reply still fails.
    SSL_CTX_set_options(ctx->ctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
    if (endpoint.pin) {
        // The pin is checked after the handshake, against the leaf alone.
        SSL_CTX_set_verify(ctx->ctx, SSL_VERIFY_NONE, nullptr);
    } else {
        if (SSL_CTX_load_verify_locations(ctx->ctx, endpoint.ca_file.c_str(), nullptr) != 1) {
            return std::unexpected(PowerError::bad_config);
        }
        SSL_CTX_set_verify(ctx->ctx, SSL_VERIFY_PEER, nullptr);
    }
    return std::unique_ptr<TlsTransport>{new TlsTransport{std::move(endpoint), std::move(ctx)}};
}

namespace {

struct Fd {
    int fd{-1};
    Fd() = default;
    explicit Fd(int f) noexcept : fd{f} {}
    Fd(const Fd&) = delete;
    auto operator=(const Fd&) -> Fd& = delete;
    Fd(Fd&& o) noexcept : fd{std::exchange(o.fd, -1)} {}
    auto operator=(Fd&& o) noexcept -> Fd& {
        if (this != &o) {
            if (fd >= 0) {
                ::close(fd);
            }
            fd = std::exchange(o.fd, -1);
        }
        return *this;
    }
    ~Fd() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
};

auto connect_tcp(const std::string& host, std::uint16_t port, Clock::time_point deadline)
    -> std::expected<Fd, PowerError> {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    addrinfo* res = nullptr;
    const auto service = std::to_string(port);
    if (::getaddrinfo(host.c_str(), service.c_str(), &hints, &res) != 0 || res == nullptr) {
        return std::unexpected(PowerError::unreachable);
    }
    std::expected<Fd, PowerError> result = std::unexpected(PowerError::unreachable);
    for (auto* ai = res; ai != nullptr; ai = ai->ai_next) {
        Fd s{::socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                      ai->ai_protocol)};
        if (s.fd < 0) {
            continue;
        }
        if (::connect(s.fd, ai->ai_addr, ai->ai_addrlen) != 0) {
            if (errno != EINPROGRESS) {
                continue;
            }
            if (!wait_fd(s.fd, POLLOUT, deadline)) {
                result = std::unexpected(PowerError::timed_out);
                break;
            }
            int err = 0;
            socklen_t len = sizeof(err);
            if (::getsockopt(s.fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
                continue;
            }
        }
        result = std::move(s);
        break;
    }
    ::freeaddrinfo(res);
    return result;
}

auto is_ip_literal(const std::string& host) noexcept -> bool {
    std::array<unsigned char, 16> buf{};
    return ::inet_pton(AF_INET, host.c_str(), buf.data()) == 1 ||
           ::inet_pton(AF_INET6, host.c_str(), buf.data()) == 1;
}

struct SslHandle {
    SSL* ssl{nullptr};
    SslHandle() = default;
    SslHandle(const SslHandle&) = delete;
    auto operator=(const SslHandle&) -> SslHandle& = delete;
    SslHandle(SslHandle&&) = delete;
    auto operator=(SslHandle&&) -> SslHandle& = delete;
    ~SslHandle() { SSL_free(ssl); }
};

// Runs an SSL call to completion against the deadline. 1: done, 0: the
// peer closed, -1: failed, -2: timed out.
template<typename F> auto ssl_io(SSL* ssl, int fd, Clock::time_point deadline, F&& op) -> int {
    for (;;) {
        ERR_clear_error();
        const int r = op();
        if (r > 0) {
            return 1;
        }
        const int err = SSL_get_error(ssl, r);
        if (err == SSL_ERROR_ZERO_RETURN) {
            return 0;
        }
        short events = 0;
        if (err == SSL_ERROR_WANT_READ) {
            events = POLLIN;
        } else if (err == SSL_ERROR_WANT_WRITE) {
            events = POLLOUT;
        } else {
            return -1;
        }
        if (!wait_fd(fd, events, deadline)) {
            return -2;
        }
    }
}

}  // namespace

auto TlsTransport::exchange(std::string_view request)
    -> std::expected<std::vector<std::byte>, PowerError> {
    const auto deadline = Clock::now() + _endpoint.timeout;
    auto sock = connect_tcp(_endpoint.host, _endpoint.port, deadline);
    if (!sock) {
        return std::unexpected(sock.error());
    }
    SslHandle h;
    h.ssl = SSL_new(_ctx->ctx);
    if (h.ssl == nullptr || SSL_set_fd(h.ssl, sock->fd) != 1) {
        return std::unexpected(PowerError::tls);
    }
    const bool ip = is_ip_literal(_endpoint.host);
    if (!ip) {
        // SSL_set_tlsext_host_name, without the macro's C cast.
        std::string sni = _endpoint.host;
        (void)SSL_ctrl(h.ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name, sni.data());
    }
    if (!_endpoint.pin) {
        auto* param = SSL_get0_param(h.ssl);
        const int ok = ip ? X509_VERIFY_PARAM_set1_ip_asc(param, _endpoint.host.c_str())
                          : X509_VERIFY_PARAM_set1_host(param, _endpoint.host.c_str(), 0);
        if (ok != 1) {
            return std::unexpected(PowerError::tls);
        }
    }
    const int hs = ssl_io(h.ssl, sock->fd, deadline, [&] { return SSL_connect(h.ssl); });
    if (hs == -2) {
        return std::unexpected(PowerError::timed_out);
    }
    if (hs != 1) {
        return std::unexpected(PowerError::tls);
    }
    if (_endpoint.pin) {
        X509* cert = SSL_get1_peer_certificate(h.ssl);
        if (cert == nullptr) {
            return std::unexpected(PowerError::tls);
        }
        CertificatePin got{};
        unsigned len = 0;
        const int ok =
            X509_digest(cert, EVP_sha256(), reinterpret_cast<unsigned char*>(got.data()), &len);
        X509_free(cert);
        if (ok != 1 || len != got.size() ||
            CRYPTO_memcmp(got.data(), _endpoint.pin->data(), got.size()) != 0) {
            return std::unexpected(PowerError::tls);
        }
    }

    std::size_t sent = 0;
    while (sent < request.size()) {
        std::size_t n = 0;
        const int w = ssl_io(h.ssl, sock->fd, deadline, [&] {
            return SSL_write_ex(h.ssl, request.data() + sent, request.size() - sent, &n);
        });
        if (w == -2) {
            return std::unexpected(PowerError::timed_out);
        }
        if (w != 1) {
            return std::unexpected(PowerError::unreachable);
        }
        sent += n;
    }

    std::vector<std::byte> reply;
    std::array<std::byte, 16384> buf{};
    for (;;) {
        std::size_t n = 0;
        const int r = ssl_io(h.ssl, sock->fd, deadline,
                             [&] { return SSL_read_ex(h.ssl, buf.data(), buf.size(), &n); });
        if (r == 0) {
            break;
        }
        if (r == -2) {
            return std::unexpected(PowerError::timed_out);
        }
        if (r != 1) {
            return std::unexpected(PowerError::unreachable);
        }
        if (reply.size() + n > max_reply_head + max_reply_bytes) {
            return std::unexpected(PowerError::bad_response);
        }
        reply.insert(reply.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
    }
    return reply;
}

// ---- RedfishPower ------------------------------------------------------------

namespace {

constexpr std::string_view systems_path = "/redfish/v1/Systems";
constexpr std::string_view boot_override_body =
    R"({"Boot":{"BootSourceOverrideEnabled":"Once","BootSourceOverrideTarget":"UefiHttp"}})";

auto map_status(unsigned status) noexcept -> std::expected<void, PowerError> {
    if (status >= 200 && status < 300) {
        return {};
    }
    if (status == 401 || status == 403) {
        return std::unexpected(PowerError::denied);
    }
    if (status == 404) {
        return std::unexpected(PowerError::no_system);
    }
    if (status >= 400 && status < 500) {
        return std::unexpected(PowerError::refused);
    }
    if (status >= 500 && status < 600) {
        return std::unexpected(PowerError::bmc_error);
    }
    return std::unexpected(PowerError::bad_response);
}

}  // namespace

RedfishPower::RedfishPower(RedfishConfig config, BmcCredentials credentials,
                           std::unique_ptr<HttpsTransport> transport) noexcept
    : _config{std::move(config)},
      _credentials{std::move(credentials)},
      _transport{std::move(transport)},
      _system{_config.system} {}

auto RedfishPower::call(HttpVerb verb, std::string_view path, std::string_view body,
                        std::string_view if_match) -> std::expected<HttpReply, PowerError> {
    auto request = build_request({.verb = verb,
                                  .host = _config.host,
                                  .path = path,
                                  .username = _credentials.username,
                                  .password = _credentials.password,
                                  .body = body,
                                  .if_match = if_match});
    if (request.empty()) {
        return std::unexpected(PowerError::bad_config);
    }
    auto raw = _transport->exchange(request);
    wipe_string(request);
    if (!raw) {
        return std::unexpected(raw.error());
    }
    auto reply = parse_http_reply(*raw);
    if (!reply) {
        return std::unexpected(PowerError::bad_response);
    }
    if (auto ok = map_status(reply->status); !ok) {
        return std::unexpected(ok.error());
    }
    return std::move(*reply);
}

auto RedfishPower::discover() -> std::expected<void, PowerError> {
    if (!_system.empty()) {
        return {};
    }
    auto reply = call(HttpVerb::get, systems_path, {});
    if (!reply) {
        return std::unexpected(reply.error());
    }
    auto members = parse_systems(reply->body);
    if (!members) {
        return std::unexpected(PowerError::bad_response);
    }
    // More than one system behind one BMC (a multi-node chassis) must be
    // configured: helm never guesses which host is its own.
    if (members->size() != 1) {
        return std::unexpected(PowerError::no_system);
    }
    _system = std::move(members->front());
    return {};
}

auto RedfishPower::fetch() -> std::expected<Fetched, PowerError> {
    if (auto d = discover(); !d) {
        return std::unexpected(d.error());
    }
    auto reply = call(HttpVerb::get, _system, {});
    if (!reply) {
        return std::unexpected(reply.error());
    }
    auto sys = parse_system(reply->body);
    if (!sys) {
        return std::unexpected(PowerError::bad_response);
    }
    _reset_target = sys->reset_target.value_or(_system + "/Actions/ComputerSystem.Reset");
    return Fetched{.system = std::move(*sys), .etag = std::move(reply->etag)};
}

auto RedfishPower::boot_from_helm(const Fetched& f) -> std::expected<void, PowerError> {
    if (!_config.http_boot) {
        return {};
    }
    if (f.system.uefi_http_allowed == false) {
        return std::unexpected(PowerError::no_http_boot);
    }
    auto reply = call(HttpVerb::patch, _system, boot_override_body, f.etag.value_or(""));
    if (!reply) {
        return std::unexpected(reply.error());
    }
    return {};
}

auto RedfishPower::reset(std::string_view type) -> std::expected<void, PowerError> {
    std::string body = R"({"ResetType":")";
    body.append(type).append(R"("})");
    auto reply = call(HttpVerb::post, _reset_target, body);
    if (!reply) {
        return std::unexpected(reply.error());
    }
    return {};
}

auto RedfishPower::read_bios() -> std::expected<RedfishBios, PowerError> {
    auto f = fetch();
    if (!f) {
        return std::unexpected(f.error());
    }
    _bios = f->system.bios.value_or(_system + "/Bios");
    auto reply = call(HttpVerb::get, _bios, {});
    if (!reply) {
        return std::unexpected(reply.error());
    }
    auto bios = parse_bios(reply->body);
    if (!bios) {
        return std::unexpected(PowerError::bad_response);
    }
    _bios_settings = bios->settings.value_or(_bios + "/Settings");
    return std::move(*bios);
}

auto RedfishPower::stage_bios(std::span<const BiosSetting> settings)
    -> std::expected<void, PowerError> {
    if (_bios_settings.empty()) {
        if (auto b = read_bios(); !b) {
            return std::unexpected(b.error());
        }
    }
    const auto body = bios_settings_body(settings);
    if (body.empty() || settings.empty()) {
        return std::unexpected(PowerError::bad_config);
    }
    auto reply = call(HttpVerb::patch, _bios_settings, body);
    if (!reply) {
        return std::unexpected(reply.error());
    }
    return {};
}

auto RedfishPower::put_first(std::span<const std::string_view> names)
    -> std::expected<bool, PowerError> {
    auto f = fetch();
    if (!f) {
        return std::unexpected(f.error());
    }
    if (!f->system.boot_order || !f->system.boot_options) {
        return std::unexpected(PowerError::no_boot_option);
    }
    auto list = call(HttpVerb::get, *f->system.boot_options, {});
    if (!list) {
        return std::unexpected(list.error());
    }
    const auto members = parse_systems(list->body);
    if (!members || members->size() > max_redfish_boot_order) {
        return std::unexpected(PowerError::bad_response);
    }
    std::vector<RedfishBootOption> options;
    options.reserve(members->size());
    for (const auto& path : *members) {
        auto reply = call(HttpVerb::get, path, {});
        if (!reply) {
            return std::unexpected(reply.error());
        }
        auto option = parse_boot_option(reply->body);
        if (!option) {
            return std::unexpected(PowerError::bad_response);
        }
        options.push_back(std::move(*option));
    }
    const auto& current = *f->system.boot_order;
    const auto wanted = helm_first_boot_order(current, options, names);
    if (!wanted) {
        return std::unexpected(PowerError::no_boot_option);
    }
    if (*wanted == current) {
        return false;
    }
    auto reply = call(HttpVerb::patch, _system, boot_order_body(*wanted), f->etag.value_or(""));
    if (!reply) {
        return std::unexpected(reply.error());
    }
    return true;
}

auto RedfishPower::power_on_reason() -> PowerOnReason {
    auto f = fetch();
    if (!f || !f->system.last_reset_cause) {
        return PowerOnReason::unknown;
    }
    const auto& cause = *f->system.last_reset_cause;
    if (cause == "PowerRestorePolicy") {
        return PowerOnReason::ac_restore;
    }
    return cause == "Unknown" ? PowerOnReason::unknown : PowerOnReason::other;
}

auto RedfishPower::state() -> std::expected<HostPowerState, PowerError> {
    auto f = fetch();
    if (!f) {
        return std::unexpected(f.error());
    }
    return to_host(f->system.power_state);
}

auto RedfishPower::power_on() -> std::expected<void, PowerError> {
    auto f = fetch();
    if (!f) {
        return std::unexpected(f.error());
    }
    if (is_on(to_host(f->system.power_state))) {
        return {};
    }
    if (auto b = boot_from_helm(*f); !b) {
        return b;
    }
    return reset("On");
}

auto RedfishPower::power_off() -> std::expected<void, PowerError> {
    auto f = fetch();
    if (!f) {
        return std::unexpected(f.error());
    }
    if (to_host(f->system.power_state) == HostPowerState::off) {
        return {};
    }
    // ForceOff also ends a graceful shutdown still in progress.
    return reset("ForceOff");
}

auto RedfishPower::restart() -> std::expected<void, PowerError> {
    auto f = fetch();
    if (!f) {
        return std::unexpected(f.error());
    }
    if (auto b = boot_from_helm(*f); !b) {
        return b;
    }
    return reset(is_off(to_host(f->system.power_state)) ? "On" : "ForceRestart");
}

auto RedfishPower::shutdown() -> std::expected<void, PowerError> {
    auto f = fetch();
    if (!f) {
        return std::unexpected(f.error());
    }
    if (is_off(to_host(f->system.power_state))) {
        return {};
    }
    return reset("GracefulShutdown");
}

// ---- SpawnRunner -------------------------------------------------------------

auto SpawnRunner::run(const std::vector<std::string>& argv,
                      const std::vector<std::pair<std::string, std::string>>& env,
                      std::chrono::milliseconds timeout) -> std::expected<ToolResult, PowerError> {
    if (argv.empty()) {
        return std::unexpected(PowerError::bad_config);
    }
    const auto deadline = Clock::now() + timeout;
    std::array<int, 2> pipe_fds{-1, -1};
    if (::pipe2(pipe_fds.data(), O_CLOEXEC) != 0) {
        return std::unexpected(PowerError::tool_failed);
    }
    Fd read_end{pipe_fds[0]};
    Fd write_end{pipe_fds[1]};

    std::vector<std::string> env_strings;
    env_strings.emplace_back("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    for (const auto& [k, v] : env) {
        env_strings.push_back(k + "=" + v);
    }
    std::vector<char*> envp;
    for (auto& s : env_strings) {
        envp.push_back(s.data());
    }
    envp.push_back(nullptr);
    std::vector<std::string> args = argv;
    std::vector<char*> argp;
    for (auto& a : args) {
        argp.push_back(a.data());
    }
    argp.push_back(nullptr);

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, write_end.fd, STDOUT_FILENO);
    posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    pid_t pid = -1;
    // posix_spawnp searches the PATH given above: setting it in envp alone
    // does not change the search, so look it up the same way here.
    const int rc = argv[0].find('/') != std::string::npos
                       ? ::posix_spawn(&pid, argp[0], &fa, nullptr, argp.data(), envp.data())
                       : ::posix_spawnp(&pid, argp[0], &fa, nullptr, argp.data(), envp.data());
    posix_spawn_file_actions_destroy(&fa);
    for (auto& s : env_strings) {
        wipe_string(s);
    }
    write_end = Fd{};
    if (rc != 0) {
        return std::unexpected(PowerError::tool_failed);
    }
    (void)::fcntl(read_end.fd, F_SETFL, O_NONBLOCK);

    ToolResult result;
    bool timed_out = false;
    std::array<char, 4096> buf{};
    for (;;) {
        const ssize_t n = ::read(read_end.fd, buf.data(), buf.size());
        if (n > 0) {
            const auto take =
                std::min(static_cast<std::size_t>(n), max_tool_output - result.output.size());
            result.output.append(buf.data(), take);
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno != EAGAIN) {
            break;
        }
        if (!wait_fd(read_end.fd, POLLIN, deadline)) {
            timed_out = true;
            break;
        }
    }
    int status = 0;
    for (;;) {
        const pid_t w = ::waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            break;
        }
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::unexpected(PowerError::tool_failed);
        }
        if (timed_out || Clock::now() >= deadline) {
            // A tool that closed stdout but hangs, or never closed it.
            timed_out = true;
            (void)::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
            break;
        }
        ::usleep(10'000);
    }
    if (timed_out) {
        return std::unexpected(PowerError::timed_out);
    }
    result.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    return result;
}

// ---- IpmiPower ---------------------------------------------------------------

auto parse_ipmi_power_status(std::string_view output) -> std::expected<HostPowerState, PowerError> {
    if (output.ends_with('\n')) {
        output.remove_suffix(1);
    }
    if (output == "Chassis Power is on") {
        return HostPowerState::on;
    }
    if (output == "Chassis Power is off") {
        return HostPowerState::off;
    }
    return std::unexpected(PowerError::bad_response);
}

IpmiPower::IpmiPower(IpmiConfig config, BmcCredentials credentials,
                     std::unique_ptr<CommandRunner> runner) noexcept
    : _config{std::move(config)},
      _credentials{std::move(credentials)},
      _runner{std::move(runner)} {}

auto IpmiPower::ipmi(std::initializer_list<std::string_view> args)
    -> std::expected<ToolResult, PowerError> {
    if (_config.host.empty() || _config.host.starts_with('-') || has_ctl(_config.host) ||
        _credentials.username.starts_with('-')) {
        return std::unexpected(PowerError::bad_config);
    }
    const auto secs = std::max<long long>(
        1, std::chrono::duration_cast<std::chrono::seconds>(_config.timeout).count() / 2);
    std::vector<std::string> argv{_config.tool,
                                  "-I",
                                  "lanplus",
                                  "-H",
                                  _config.host,
                                  "-p",
                                  std::to_string(_config.port),
                                  "-U",
                                  _credentials.username,
                                  "-E",
                                  "-N",
                                  std::to_string(secs),
                                  "-R",
                                  "1"};
    for (const auto a : args) {
        argv.emplace_back(a);
    }
    std::vector<std::pair<std::string, std::string>> env;
    env.emplace_back("IPMI_PASSWORD", _credentials.password);
    auto r = _runner->run(argv, env, _config.timeout);
    wipe_string(env.front().second);
    if (!r) {
        return r;
    }
    if (r->exit_code != 0) {
        return std::unexpected(PowerError::tool_failed);
    }
    return r;
}

auto IpmiPower::chassis_power(std::string_view what) -> std::expected<void, PowerError> {
    auto r = ipmi({"chassis", "power", what});
    if (!r) {
        return std::unexpected(r.error());
    }
    return {};
}

auto IpmiPower::boot_from_helm() -> std::expected<void, PowerError> {
    if (!_config.http_boot) {
        return {};
    }
    auto r = ipmi({"chassis", "bootdev", "pxe", "options=efiboot"});
    if (!r) {
        return std::unexpected(r.error());
    }
    return {};
}

auto IpmiPower::state() -> std::expected<HostPowerState, PowerError> {
    auto r = ipmi({"chassis", "power", "status"});
    if (!r) {
        return std::unexpected(r.error());
    }
    return parse_ipmi_power_status(r->output);
}

auto IpmiPower::power_on() -> std::expected<void, PowerError> {
    auto s = state();
    if (!s) {
        return std::unexpected(s.error());
    }
    if (is_on(*s)) {
        return {};
    }
    if (auto b = boot_from_helm(); !b) {
        return b;
    }
    return chassis_power("on");
}

auto IpmiPower::power_off() -> std::expected<void, PowerError> {
    auto s = state();
    if (!s) {
        return std::unexpected(s.error());
    }
    if (*s == HostPowerState::off) {
        return {};
    }
    return chassis_power("off");
}

auto IpmiPower::restart() -> std::expected<void, PowerError> {
    auto s = state();
    if (!s) {
        return std::unexpected(s.error());
    }
    if (auto b = boot_from_helm(); !b) {
        return b;
    }
    return chassis_power(is_off(*s) ? "on" : "reset");
}

auto IpmiPower::shutdown() -> std::expected<void, PowerError> {
    auto s = state();
    if (!s) {
        return std::unexpected(s.error());
    }
    if (is_off(*s)) {
        return {};
    }
    return chassis_power("soft");
}

}  // namespace ak::helm
