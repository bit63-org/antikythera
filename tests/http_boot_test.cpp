// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// .kiro/specs/dpu-profiles/ Requirement 4 (task 5): HTTP Boot from helm on
// a BlueField-2's host port. The DHCPv4 codec, the server's answers to its
// one client, the two-object HTTP server, the HostBooter writer that arms
// it, and the whole exchange over loopback sockets.

#define BOOST_TEST_MODULE http_boot_test
#include <boost/test/unit_test.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "helm/boot_dhcp.hpp"
#include "helm/http_boot.hpp"
#include "proto/provisioning.hpp"
#include "test_support.hpp"

namespace ak::helm {
auto operator<<(std::ostream& os, BootDhcpError e) -> std::ostream& {
    return os << to_string(e);
}
auto operator<<(std::ostream& os, BootHttpError e) -> std::ostream& {
    return os << to_string(e);
}
auto operator<<(std::ostream& os, BootDiskError e) -> std::ostream& {
    return os << to_string(e);
}
auto operator<<(std::ostream& os, DhcpType t) -> std::ostream& {
    return os << static_cast<int>(t);
}
auto operator<<(std::ostream& os, BootHttpMethod m) -> std::ostream& {
    return os << static_cast<int>(m);
}
}  // namespace ak::helm

namespace helm = ak::helm;
using helm::BootDhcpError;
using helm::BootHttpError;
using helm::DhcpType;
using namespace std::chrono_literals;

namespace {

constexpr helm::MacAddress host_mac{0x02, 0x00, 0x00, 0x00, 0x00, 0x2a};
constexpr helm::MacAddress other_mac{0x02, 0x00, 0x00, 0x00, 0x00, 0x2b};
constexpr std::string_view uefi_class = "HTTPClient:Arch:00016:UNDI:003001";

struct Opt {
    std::uint8_t code;
    std::vector<std::uint8_t> value;
};

auto str_opt(std::uint8_t code, std::string_view s) -> Opt {
    return {code, std::vector<std::uint8_t>(s.begin(), s.end())};
}

// A client message: the fixed header, the cookie, then `opts` and End.
auto client_message(DhcpType type, const helm::MacAddress& mac, std::vector<Opt> opts = {},
                    std::uint8_t op = 1) -> std::vector<std::byte> {
    std::vector<std::byte> m(helm::dhcp_fixed_size, std::byte{0});
    m[0] = std::byte{op};
    m[1] = std::byte{1};
    m[2] = std::byte{6};
    m[4] = std::byte{0xde};
    m[5] = std::byte{0xad};
    m[6] = std::byte{0xbe};
    m[7] = std::byte{0xef};
    for (std::size_t i = 0; i < mac.size(); ++i) {
        m[28 + i] = std::byte{mac[i]};
    }
    for (const auto b : {99, 130, 83, 99}) {
        m.push_back(static_cast<std::byte>(b));
    }
    opts.insert(opts.begin(), Opt{53, {static_cast<std::uint8_t>(type)}});
    for (const auto& o : opts) {
        m.push_back(std::byte{o.code});
        m.push_back(static_cast<std::byte>(o.value.size()));
        for (const auto v : o.value) {
            m.push_back(std::byte{v});
        }
    }
    m.push_back(std::byte{255});
    return m;
}

auto http_discover(const helm::MacAddress& mac = host_mac) {
    return client_message(DhcpType::discover, mac,
                          {str_opt(60, uefi_class), Opt{93, {0x00, 0x10}}});
}

// An option's value in a server reply, or nullopt.
auto reply_option(std::span<const std::byte> r, std::uint8_t code)
    -> std::optional<std::vector<std::uint8_t>> {
    std::size_t i = helm::dhcp_fixed_size + 4;
    while (i < r.size()) {
        const auto c = std::to_integer<std::uint8_t>(r[i]);
        if (c == 255) {
            break;
        }
        if (c == 0) {
            ++i;
            continue;
        }
        const auto len = std::to_integer<std::size_t>(r[i + 1]);
        if (c == code) {
            std::vector<std::uint8_t> v;
            for (std::size_t k = 0; k < len; ++k) {
                v.push_back(std::to_integer<std::uint8_t>(r[i + 2 + k]));
            }
            return v;
        }
        i += 2 + len;
    }
    return std::nullopt;
}

auto as_string(const std::vector<std::uint8_t>& v) -> std::string {
    return {v.begin(), v.end()};
}

auto bytes(std::string_view s) -> std::vector<std::byte> {
    const auto b = std::as_bytes(std::span{s.data(), s.size()});
    return {b.begin(), b.end()};
}

auto request(std::string_view s) {
    return helm::parse_boot_http_request(bytes(s));
}

const std::vector<std::byte> uki = bytes("MZ...a signed hull UKI...");
const std::vector<std::byte> prov = bytes("AKPV provisioning frame bytes!!!");

auto armed_server() -> helm::HttpBootServer {
    helm::HttpBootServer s{helm::HttpBootConfig{.client_mac = host_mac}};
    s.arm(uki, prov);
    return s;
}

}  // namespace

BOOST_AUTO_TEST_SUITE(dhcp_codec, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(parses_a_uefi_http_discover) {
    const auto m = helm::parse_boot_request(
        client_message(DhcpType::discover, host_mac,
                       {str_opt(60, uefi_class), Opt{93, {0x00, 0x10, 0x00, 0x07}},
                        Opt{50, {10, 255, 255, 2}}, Opt{12, {'h'}}}));
    BOOST_REQUIRE(m);
    BOOST_TEST(m->type == DhcpType::discover);
    BOOST_TEST(m->xid == 0xdeadbeefU);
    BOOST_TEST((m->chaddr == host_mac));
    BOOST_TEST(m->vendor_class.value_or("") == uefi_class);
    BOOST_TEST(m->client_arch.value_or(0) == 0x10);
    BOOST_TEST((m->requested_ip == helm::Ipv4Address{10, 255, 255, 2}));
}

BOOST_AUTO_TEST_CASE(refusals) {
    auto good = http_discover();
    BOOST_TEST(helm::parse_boot_request(std::span{good}.first(239)).error() ==
               BootDhcpError::truncated);
    BOOST_TEST(
        helm::parse_boot_request(client_message(DhcpType::discover, host_mac, {}, 2)).error() ==
        BootDhcpError::not_request);
    auto bad = good;
    bad[1] = std::byte{6};
    BOOST_TEST(helm::parse_boot_request(bad).error() == BootDhcpError::bad_hardware);
    bad = good;
    bad[236] = std::byte{0};
    BOOST_TEST(helm::parse_boot_request(bad).error() == BootDhcpError::bad_cookie);
    BOOST_TEST(
        helm::parse_boot_request(client_message(DhcpType::discover, host_mac, {Opt{53, {1}}}))
            .error() == BootDhcpError::duplicate_option);
    BOOST_TEST(helm::parse_boot_request(client_message(DhcpType::offer, host_mac)).error() ==
               BootDhcpError::unknown_type);
    BOOST_TEST(helm::parse_boot_request(client_message(DhcpType::discover, host_mac, {Opt{60, {}}}))
                   .error() == BootDhcpError::bad_option);
    BOOST_TEST(
        helm::parse_boot_request(client_message(DhcpType::discover, host_mac, {Opt{93, {0}}}))
            .error() == BootDhcpError::bad_option);
    BOOST_TEST(
        helm::parse_boot_request(client_message(DhcpType::discover, host_mac, {Opt{50, {1, 2, 3}}}))
            .error() == BootDhcpError::bad_option);
    // An option running past the end.
    bad = good;
    bad.back() = std::byte{12};
    bad.push_back(std::byte{9});
    BOOST_TEST(helm::parse_boot_request(bad).error() == BootDhcpError::truncated);
    // No type at all.
    bad = std::vector<std::byte>(good.begin(), good.begin() + 240);
    bad.push_back(std::byte{255});
    BOOST_TEST(helm::parse_boot_request(bad).error() == BootDhcpError::missing_type);
    bad = std::vector<std::byte>(good.begin(), good.begin() + 240);
    bad.resize(240 + helm::max_boot_options + 1, std::byte{0});
    BOOST_TEST(helm::parse_boot_request(bad).error() == BootDhcpError::options_too_long);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(dhcp_server, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(offers_the_link_and_the_boot_url) {
    auto s = armed_server();
    const auto r = s.on_dhcp(http_discover());
    BOOST_REQUIRE(r);
    BOOST_TEST(r->size() >= helm::dhcp_min_message);
    BOOST_TEST(std::to_integer<int>((*r)[0]) == 2);
    // yiaddr and siaddr.
    BOOST_TEST(std::to_integer<int>((*r)[16]) == 10);
    BOOST_TEST(std::to_integer<int>((*r)[19]) == 2);
    BOOST_TEST(std::to_integer<int>((*r)[23]) == 1);
    BOOST_TEST(reply_option(*r, 53).value() == (std::vector<std::uint8_t>{2}));
    BOOST_TEST(reply_option(*r, 54).value() == (std::vector<std::uint8_t>{10, 255, 255, 1}));
    BOOST_TEST(reply_option(*r, 1).value() == (std::vector<std::uint8_t>{255, 255, 255, 252}));
    BOOST_TEST(as_string(reply_option(*r, 60).value()) == "HTTPClient");
    BOOST_TEST(as_string(reply_option(*r, 67).value()) == "http://10.255.255.1/hull.efi");
    const std::string file{reinterpret_cast<const char*>(r->data()) + 108};
    BOOST_TEST(file == "http://10.255.255.1/hull.efi");
    BOOST_TEST(s.stats().offers == 1U);
}

BOOST_AUTO_TEST_CASE(acks_the_offered_address_and_naks_another) {
    auto s = armed_server();
    auto r = s.on_dhcp(client_message(
        DhcpType::request, host_mac,
        {str_opt(60, uefi_class), Opt{54, {10, 255, 255, 1}}, Opt{50, {10, 255, 255, 2}}}));
    BOOST_REQUIRE(r);
    BOOST_TEST(reply_option(*r, 53).value() == (std::vector<std::uint8_t>{5}));
    BOOST_TEST(reply_option(*r, 67).has_value());

    r = s.on_dhcp(client_message(DhcpType::request, host_mac,
                                 {str_opt(60, uefi_class), Opt{50, {10, 0, 0, 9}}}));
    BOOST_REQUIRE(r);
    BOOST_TEST(reply_option(*r, 53).value() == (std::vector<std::uint8_t>{6}));
    BOOST_TEST(!reply_option(*r, 67).has_value());
    BOOST_TEST(std::to_integer<int>((*r)[16]) == 0);  // no yiaddr in a nak

    // A client that chose another server hears nothing.
    BOOST_TEST(!s.on_dhcp(client_message(DhcpType::request, host_mac,
                                         {str_opt(60, uefi_class), Opt{54, {10, 0, 0, 1}},
                                          Opt{50, {10, 255, 255, 2}}}))
                    .has_value());
    BOOST_TEST(s.stats().acks == 1U);
    BOOST_TEST(s.stats().naks == 1U);
}

BOOST_AUTO_TEST_CASE(answers_only_its_http_boot_client) {
    auto s = armed_server();
    BOOST_TEST(!s.on_dhcp(http_discover(other_mac)).has_value());
    BOOST_TEST(!s.on_dhcp(client_message(DhcpType::discover, host_mac,
                                         {str_opt(60, "PXEClient:Arch:00007:UNDI:003016")}))
                    .has_value());
    BOOST_TEST(!s.on_dhcp(client_message(DhcpType::discover, host_mac)).has_value());
    BOOST_TEST(!s.on_dhcp(bytes("junk")).has_value());
    BOOST_TEST(!s.on_dhcp(client_message(DhcpType::release, host_mac, {str_opt(60, uefi_class)}))
                    .has_value());
    BOOST_TEST(s.stats().dhcp_ignored == 5U);
}

BOOST_AUTO_TEST_CASE(silent_until_armed_and_after_hull_starts) {
    helm::HttpBootServer s{helm::HttpBootConfig{.client_mac = host_mac}};
    BOOST_TEST(!s.on_dhcp(http_discover()).has_value());
    s.arm(uki, prov);
    BOOST_TEST(s.on_dhcp(http_discover()).has_value());
    s.stop();
    BOOST_TEST(!s.serving());
    BOOST_TEST(!s.on_dhcp(http_discover()).has_value());
    BOOST_TEST(!s.on_http(request("GET /hull.efi HTTP/1.1\r\n\r\n")).has_value());
}

BOOST_AUTO_TEST_CASE(boot_url_with_a_port) {
    helm::HttpBootServer s{helm::HttpBootConfig{.client_mac = host_mac,
                                                .server_ip = {192, 168, 254, 1},
                                                .client_ip = {192, 168, 254, 2},
                                                .subnet_mask = {255, 255, 255, 252},
                                                .http_port = 8080,
                                                .lease_seconds = 60}};
    BOOST_TEST(s.boot_url() == "http://192.168.254.1:8080/hull.efi");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(http, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

BOOST_AUTO_TEST_CASE(parses_requests) {
    auto r = request(
        "GET /hull.efi HTTP/1.1\r\nHost: 10.255.255.1\r\nUser-Agent: UefiHttpBoot/1.0\r\n\r\n");
    BOOST_REQUIRE(r);
    BOOST_TEST(r->method == helm::BootHttpMethod::get);
    BOOST_TEST(r->path == "/hull.efi");
    BOOST_TEST(r->keep_alive);
    r = request("HEAD /provisioning HTTP/1.0\r\n\r\nGET");
    BOOST_REQUIRE(r);
    BOOST_TEST(r->method == helm::BootHttpMethod::head);
    BOOST_TEST(!r->keep_alive);
    BOOST_TEST(r->head_bytes == 31U);
    r = request("GET / HTTP/1.1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    BOOST_REQUIRE(r);
    BOOST_TEST(!r->keep_alive);
    r = request("DELETE /hull.efi HTTP/1.1\r\n\r\n");
    BOOST_REQUIRE(r);
    BOOST_TEST(r->method == helm::BootHttpMethod::other);
}

BOOST_AUTO_TEST_CASE(refusals) {
    BOOST_TEST(request("GET /hull.efi HTTP/1.1\r\nHost: x\r\n").error() ==
               BootHttpError::incomplete);
    BOOST_TEST(request("GET /hull.efi HTTP/2\r\n\r\n").error() == BootHttpError::bad_request_line);
    BOOST_TEST(request("GET hull.efi HTTP/1.1\r\n\r\n").error() == BootHttpError::bad_request_line);
    BOOST_TEST(request("GET  /hull.efi HTTP/1.1\r\n\r\n").error() ==
               BootHttpError::bad_request_line);
    BOOST_TEST(request("GET /a b HTTP/1.1\r\n\r\n").error() == BootHttpError::bad_request_line);
    BOOST_TEST(request("GET / HTTP/1.1\nHost: x\r\n\r\n").error() == BootHttpError::bad_header);
    BOOST_TEST(request("GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n").error() ==
               BootHttpError::bad_header);
    BOOST_TEST(request("GET / HTTP/1.1\r\nBad Name: a\r\n\r\n").error() ==
               BootHttpError::bad_header);
    BOOST_TEST(request("POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody").error() ==
               BootHttpError::has_body);
    BOOST_TEST(request("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").error() ==
               BootHttpError::has_body);
    BOOST_TEST(request("GET /" + std::string(helm::max_boot_request_line, 'a')).error() ==
               BootHttpError::too_large);
    BOOST_TEST(
        request("GET / HTTP/1.1\r\n" + std::string(helm::max_boot_request_head, 'a')).error() ==
        BootHttpError::too_large);
}

BOOST_AUTO_TEST_CASE(serves_exactly_two_objects) {
    auto s = armed_server();
    auto r = s.on_http(request("GET /hull.efi HTTP/1.1\r\n\r\n"));
    BOOST_REQUIRE(r);
    BOOST_TEST(r->head.starts_with("HTTP/1.1 200 OK\r\n"));
    BOOST_TEST(r->head.find("Content-Type: application/efi\r\n") != std::string::npos);
    BOOST_TEST(r->head.find("Content-Length: " + std::to_string(uki.size()) + "\r\n") !=
               std::string::npos);
    BOOST_REQUIRE(r->body);
    BOOST_TEST((*r->body == uki));
    BOOST_TEST(!r->close);

    r = s.on_http(request("GET /provisioning HTTP/1.0\r\n\r\n"));
    BOOST_REQUIRE(r);
    BOOST_TEST((*r->body == prov));
    BOOST_TEST(r->close);
    BOOST_TEST(r->head.find("Connection: close\r\n") != std::string::npos);

    r = s.on_http(request("HEAD /hull.efi HTTP/1.1\r\n\r\n"));
    BOOST_REQUIRE(r);
    BOOST_TEST(r->head.find("Content-Length: " + std::to_string(uki.size())) != std::string::npos);
    BOOST_TEST(!r->body);

    for (const auto* path : {"/", "/hull.efi/", "/HULL.EFI", "/../hull.efi", "/hull.efi?x"}) {
        r = s.on_http(request(std::string{"GET "} + path + " HTTP/1.1\r\n\r\n"));
        BOOST_REQUIRE(r);
        BOOST_TEST(r->head.starts_with("HTTP/1.1 404 "));
        BOOST_TEST(!r->body);
    }
    r = s.on_http(request("PUT /hull.efi HTTP/1.1\r\n\r\n"));
    BOOST_REQUIRE(r);
    BOOST_TEST(r->head.starts_with("HTTP/1.1 405 "));
    BOOST_TEST(r->head.find("Allow: GET, HEAD\r\n") != std::string::npos);
    r = s.on_http(request("GET / HTTP/9\r\n\r\n"));
    BOOST_REQUIRE(r);
    BOOST_TEST(r->head.starts_with("HTTP/1.1 400 "));
    BOOST_TEST(r->close);
    BOOST_TEST(s.stats().uki_served == 2U);
    BOOST_TEST(s.stats().provisioning_served == 1U);
}

BOOST_AUTO_TEST_CASE(a_reply_in_flight_survives_a_rearm) {
    auto s = armed_server();
    auto r = s.on_http(request("GET /hull.efi HTTP/1.1\r\n\r\n"));
    BOOST_REQUIRE(r);
    s.arm(bytes("new"), prov);
    s.stop();
    BOOST_TEST((*r->body == uki));
}

BOOST_AUTO_TEST_CASE(the_host_booter_arms_the_server) {
    helm::HttpBootServer s{helm::HttpBootConfig{.client_mac = host_mac}};
    auto write = helm::http_boot_writer(s);
    const ak::proto::Provisioning p{.server_id = 7, .boot_epoch = 3, .sequence_floor = 11};
    BOOST_REQUIRE(write(uki, p, {}));
    BOOST_TEST(s.serving());
    const auto r = s.on_http(request("GET /provisioning HTTP/1.1\r\n\r\n"));
    BOOST_REQUIRE(r);
    const auto decoded = ak::proto::decode_provisioning(*r->body);
    BOOST_REQUIRE(decoded);
    BOOST_TEST(decoded->server_id == 7U);
    BOOST_TEST(decoded->boot_epoch == 3U);

    helm::HttpBootServer fresh{helm::HttpBootConfig{.client_mac = host_mac}};
    auto w2 = helm::http_boot_writer(fresh);
    BOOST_TEST(w2({}, p, {}).error() == helm::BootDiskError::empty_uki);
    BOOST_TEST(w2(uki, ak::proto::Provisioning{}, {}).error() ==
               helm::BootDiskError::bad_provisioning);
    // host-model-profiles task 7: the profile the frame names is served
    // after it, and one it does not name is refused.
    auto named = p;
    named.profile_sha256 = ak::proto::ImageDigest{};
    named.profile_sha256->fill(std::byte{1});
    const std::vector<std::byte> profile(300, std::byte{2});
    BOOST_TEST(w2(uki, named, profile).error() == helm::BootDiskError::bad_profile);
    BOOST_TEST(w2(uki, p, profile).error() == helm::BootDiskError::bad_profile);
    BOOST_TEST(!fresh.serving());
}

// ak-helm's runner: a boot arms the server and hull's first frame stops
// it, each applied on the runner's thread at its next step.
BOOST_AUTO_TEST_CASE(the_runner_applies_arms_and_stops_on_its_thread) {
    helm::HttpBootRunner runner{helm::HttpBootConfig{.client_mac = host_mac}};
    auto write = runner.writer();
    const ak::proto::Provisioning p{.server_id = 7, .boot_epoch = 3, .sequence_floor = 11};
    BOOST_REQUIRE(write(uki, p, {}));
    BOOST_TEST(!runner.server().serving());  // not until the runner steps
    runner.step(0ms);
    BOOST_TEST(runner.server().serving());

    runner.hull_up();
    runner.step(0ms);
    BOOST_TEST(!runner.server().serving());

    // A late frame from the last boot's hull and the next boot's arm, both
    // waiting: the stop goes first, so the new boot is served.
    runner.hull_up();
    BOOST_REQUIRE(write(uki, p, {}));
    runner.step(0ms);
    BOOST_TEST(runner.server().serving());

    BOOST_TEST(write({}, p, {}).error() == helm::BootDiskError::empty_uki);
    BOOST_TEST(write(uki, ak::proto::Provisioning{}, {}).error() ==
               helm::BootDiskError::bad_provisioning);
    BOOST_TEST(runner.sockets() == nullptr);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(sockets, *boost::unit_test::timeout(ak::test::unit_timeout_seconds))

namespace {

struct Fd {
    int fd;
    explicit Fd(int f) : fd{f} { BOOST_REQUIRE(fd >= 0); }
    Fd(const Fd&) = delete;
    auto operator=(const Fd&) -> Fd& = delete;
    Fd(Fd&&) = delete;
    auto operator=(Fd&&) -> Fd& = delete;
    ~Fd() { ::close(fd); }
};

auto loopback(std::uint16_t port) -> sockaddr_in {
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return sa;
}

auto port_of(int fd) -> std::uint16_t {
    sockaddr_in sa{};
    socklen_t len = sizeof(sa);
    BOOST_REQUIRE(::getsockname(fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0);
    return ntohs(sa.sin_port);
}

}  // namespace

BOOST_AUTO_TEST_CASE(dhcp_then_http_over_loopback) {
    // The "firmware": a UDP socket for DHCP replies.
    Fd client_udp{::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)};
    const auto any = loopback(0);
    BOOST_REQUIRE(::bind(client_udp.fd, reinterpret_cast<const sockaddr*>(&any), sizeof(any)) == 0);
    timeval tv{.tv_sec = 5, .tv_usec = 0};
    BOOST_REQUIRE(::setsockopt(client_udp.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);

    helm::HttpBootServer server{helm::HttpBootConfig{.client_mac = host_mac,
                                                     .server_ip = {127, 0, 0, 1},
                                                     .client_ip = {127, 0, 0, 2},
                                                     .subnet_mask = {255, 0, 0, 0},
                                                     .http_port = 0,
                                                     .lease_seconds = 60}};
    server.arm(uki, prov);
    auto sockets = helm::HttpBootSockets::open({.interface = {},
                                                .dhcp_port = 0,
                                                .reply_address = {127, 0, 0, 1},
                                                .reply_port = port_of(client_udp.fd),
                                                .http_address = helm::Ipv4Address{127, 0, 0, 1}},
                                               server);
    BOOST_REQUIRE(sockets);
    auto& s = **sockets;
    BOOST_TEST(s.dhcp_port() != 0);
    BOOST_TEST(s.http_port() != 0);

    const auto discover = http_discover();
    const auto to = loopback(s.dhcp_port());
    BOOST_REQUIRE(::sendto(client_udp.fd, discover.data(), discover.size(), 0,
                           reinterpret_cast<const sockaddr*>(&to),
                           sizeof(to)) == static_cast<ssize_t>(discover.size()));
    s.poll_once(1000ms);
    std::array<std::byte, 1500> buf{};
    const ssize_t n = ::recv(client_udp.fd, buf.data(), buf.size(), 0);
    BOOST_REQUIRE(n > 0);
    const auto offer = std::span{buf}.first(static_cast<std::size_t>(n));
    BOOST_TEST(reply_option(offer, 53).value() == (std::vector<std::uint8_t>{2}));

    // HTTP: a HEAD and a GET pipelined on one connection, then close.
    Fd tcp{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    const auto http = loopback(s.http_port());
    BOOST_REQUIRE(::connect(tcp.fd, reinterpret_cast<const sockaddr*>(&http), sizeof(http)) == 0);
    const std::string reqs =
        "HEAD /hull.efi HTTP/1.1\r\nHost: x\r\n\r\nGET /hull.efi HTTP/1.1\r\nHost: x\r\n\r\n"
        "GET /provisioning HTTP/1.1\r\nConnection: close\r\n\r\n";
    BOOST_REQUIRE(::send(tcp.fd, reqs.data(), reqs.size(), 0) == static_cast<ssize_t>(reqs.size()));
    std::string got;
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (std::chrono::steady_clock::now() < deadline) {
        s.poll_once(50ms);
        std::array<char, 4096> rb{};
        const ssize_t k = ::recv(tcp.fd, rb.data(), rb.size(), MSG_DONTWAIT);
        if (k == 0) {
            break;  // the server closed after the Connection: close request
        }
        if (k > 0) {
            got.append(rb.data(), static_cast<std::size_t>(k));
        }
    }
    const std::string uki_text{reinterpret_cast<const char*>(uki.data()), uki.size()};
    const std::string prov_text{reinterpret_cast<const char*>(prov.data()), prov.size()};
    const auto first = got.find("HTTP/1.1 200 OK");
    const auto second = got.find("HTTP/1.1 200 OK", first + 1);
    const auto third = got.find("HTTP/1.1 200 OK", second + 1);
    BOOST_TEST(first == 0U);
    BOOST_REQUIRE(second != std::string::npos);
    BOOST_REQUIRE(third != std::string::npos);
    BOOST_TEST(got.find(uki_text) > second);  // HEAD carried no body
    BOOST_TEST(got.ends_with(prov_text));
    BOOST_TEST(s.connections() == 0U);

    // hull is up: helm stops answering.
    Fd late{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    BOOST_REQUIRE(::connect(late.fd, reinterpret_cast<const sockaddr*>(&http), sizeof(http)) == 0);
    s.poll_once(100ms);
    BOOST_TEST(s.connections() == 1U);
    server.stop();
    s.poll_once(10ms);
    BOOST_TEST(s.connections() == 0U);
    std::array<char, 16> rb{};
    BOOST_TEST(::recv(late.fd, rb.data(), rb.size(), 0) <= 0);
    BOOST_REQUIRE(::sendto(client_udp.fd, discover.data(), discover.size(), 0,
                           reinterpret_cast<const sockaddr*>(&to), sizeof(to)) > 0);
    s.poll_once(100ms);
    BOOST_TEST(::recv(client_udp.fd, buf.data(), buf.size(), MSG_DONTWAIT) < 0);
}

BOOST_AUTO_TEST_CASE(the_runner_serves_over_loopback) {
    helm::HttpBootRunner runner{helm::HttpBootConfig{.client_mac = host_mac,
                                                     .server_ip = {127, 0, 0, 1},
                                                     .client_ip = {127, 0, 0, 2},
                                                     .subnet_mask = {255, 0, 0, 0},
                                                     .http_port = 0,
                                                     .lease_seconds = 60}};
    BOOST_REQUIRE(runner.open({.interface = {},
                               .dhcp_port = 0,
                               .reply_address = {127, 0, 0, 1},
                               .reply_port = 9,
                               .http_address = helm::Ipv4Address{127, 0, 0, 1}}));
    BOOST_REQUIRE(runner.sockets() != nullptr);
    const ak::proto::Provisioning p{.server_id = 7, .boot_epoch = 3, .sequence_floor = 11};
    BOOST_REQUIRE(runner.writer()(uki, p, {}));

    Fd tcp{::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)};
    const auto http = loopback(runner.sockets()->http_port());
    BOOST_REQUIRE(::connect(tcp.fd, reinterpret_cast<const sockaddr*>(&http), sizeof(http)) == 0);
    const std::string req = "GET /hull.efi HTTP/1.1\r\nConnection: close\r\n\r\n";
    BOOST_REQUIRE(::send(tcp.fd, req.data(), req.size(), 0) == static_cast<ssize_t>(req.size()));
    std::string got;
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (std::chrono::steady_clock::now() < deadline) {
        runner.step(50ms);
        std::array<char, 4096> rb{};
        const ssize_t k = ::recv(tcp.fd, rb.data(), rb.size(), MSG_DONTWAIT);
        if (k == 0) {
            break;
        }
        if (k > 0) {
            got.append(rb.data(), static_cast<std::size_t>(k));
        }
    }
    const std::string uki_text{reinterpret_cast<const char*>(uki.data()), uki.size()};
    BOOST_TEST(got.starts_with("HTTP/1.1 200 OK"));
    BOOST_TEST(got.ends_with(uki_text));
}

BOOST_AUTO_TEST_SUITE_END()
